import {createTeamProject,testDb} from '@n8n/backend-test-utils';
import {DatabaseConfig,SsrfProtectionConfig} from '@n8n/config';
import {DataSource} from '@n8n/db';
import {Container} from '@n8n/di';
import {
	createNrj8nQueryExecutor,NativeOAuthRefreshBroker,Nrj8nMutationCoordinator,qualifyNrj8nTable,
} from 'n8n-core';
import {vi} from 'vitest';
import {randomUUID} from 'node:crypto';

import {Nrj8nOAuthBrokerHost} from '@/credentials/nrj8n-oauth-broker-host';
import {OauthService} from '@/oauth/oauth.service';
import {decryptCredentialData,getCredentialById,saveCredential} from './shared/db/credentials';
import {createOwner} from './shared/db/users';
import {setupTestServer} from './shared/utils';

const server=setupTestServer({endpointGroups:['nrj8n-credential-vault'],enabledFeatures:['feat:advancedPermissions','feat:projectRole:admin'],quotas:{'quota:maxTeamProjects':-1}});
beforeEach(async()=>await testDb.truncate(['User','Project']));
afterEach(()=>{vi.restoreAllMocks();vi.unstubAllEnvs();});
function dbFor(source:DataSource){
	const prefix=Container.get(DatabaseConfig).tablePrefix;
	return createNrj8nQueryExecutor({async query(sql,params,structured){const runner=source.createQueryRunner();try{return await runner.query(sql,params,structured);}finally{await runner.release();}}},prefix);
}

describe('F07 durable OAuth persistence and lost-outcome recovery',()=>{
	it('atomically persists a real native token plus metadata-only receipt, and rolls both back on receipt failure',async()=>{
		const owner=await createOwner(),project=await createTeamProject(undefined,owner);
		const initial={access_token:'native-initial-token',refresh_token:'native-initial-refresh',n8n_expires_at:2_000_000_000_000};
		const make=async(name:string)=>await saveCredential({name,type:'oAuth2Api',isResolvable:false,data:{clientId:'fixture-client',clientSecret:'fixture-secret',accessTokenUrl:'https://oauth.example.test/token',oauthTokenData:initial}},{project,role:'credential:owner'});
		const credential=await make('receipt commit'),second=await make('receipt rollback');
		const path=(id:string)=>'/api/v2/nrj8n/credential-vault-oauth-broker/'+project.id+'/oauth/'+id;
		const agent=server.authAgentFor(owner,{noRest:true}),source=Container.get(DataSource),ssrf=Container.get(SsrfProtectionConfig),prior=ssrf.enabled;
		vi.stubEnv('NRJ8N_F07_OAUTH_BROKER','true');ssrf.enabled=true;
		try{
			if(source.options.type!=='postgres'){expect((await agent.post(path(credential.id)+'/refresh').set('Idempotency-Key','sqlite').send({schemaVersion:1})).status).toBe(503);return;}
			const oauth=Container.get(OauthService),expiresAt=2_001_000_000_000;
			// Simulate loss of the broker adapter response after the actual native
			// encrypted persistence transaction. No external OAuth account is used.
			const refresh=vi.spyOn(oauth,'refreshOAuth2CredentialById').mockImplementation(async(id,_project,_revision,guard)=>{
				expect(await guard?.authorize()).toBe(true);expect(guard?.persistReceipt).toBeTypeOf('function');
				const previous=await getCredentialById(id);if(!previous||!guard?.persistReceipt)throw new Error('Fixture unavailable.');
				await oauth.encryptAndSaveData(previous,{oauthTokenData:{access_token:'native-replacement-token',refresh_token:'native-replacement-refresh',n8n_expires_at:expiresAt}},[],true,async manager=>{
					await guard.persistReceipt!(manager,expiresAt,'stored');
					if(id===second.id)throw new Error('Fixture rollback after receipt insert.');
				});
				throw new Error('Fixture lost outcome after commit.');
			});
			const actor={tenantId:project.id,actorId:owner.id},broker=Container.get(Nrj8nOAuthBrokerHost).context().broker;
			const enqueue=async(id:string,key:string)=>await agent.post(path(id)+'/refresh').set('Idempotency-Key',key).send({schemaVersion:1});
			const first=await enqueue(credential.id,'receipt');expect(first.status).toBe(202);
			const jobId=String(first.body.data.id);
			await broker.dispatch(actor,credential.id,jobId);
			const result=await agent.get(path(credential.id)+'/jobs/'+jobId);
			expect(result.body.data).toMatchObject({status:'succeeded',version:3,expiresAt});
			expect(JSON.stringify(result.body)).not.toContain('native-replacement-token');
			const current=await getCredentialById(credential.id);expect(current).not.toBeNull();
			expect(await decryptCredentialData(current!)).toMatchObject({oauthTokenData:{access_token:'native-replacement-token',refresh_token:'native-replacement-refresh'}});
			const db=dbFor(source),receipts=qualifyNrj8nTable(db,'nrj8n_f07_oauth_receipts');
			const receipt=await db.query<{mode:string;receipt_checksum:string}>(`SELECT mode,receipt_checksum FROM ${receipts} WHERE job_id=$1`,[jobId]);
			expect(receipt.rows[0].mode).toBe('stored');expect(receipt.rows[0].receipt_checksum).toMatch(/^[a-f0-9]{64}$/);
			expect(JSON.stringify(receipt.rows[0])).not.toContain('native-replacement-token');
			await expect(db.query(`UPDATE ${receipts} SET mode='observed' WHERE job_id=$1`,[jobId])).rejects.toThrow('Native OAuth receipts are immutable');
			const before=await getCredentialById(second.id);
			const queued=await enqueue(second.id,'rollback');expect(queued.status).toBe(202);const rollbackId=String(queued.body.data.id);
			await broker.dispatch(actor,second.id,rollbackId);
			const held=await agent.get(path(second.id)+'/jobs/'+rollbackId);
			expect(held.body.data).toMatchObject({status:'unknown',version:3});
			const after=await getCredentialById(second.id);expect(after?.data).toBe(before?.data);
			expect((await db.query(`SELECT job_id FROM ${receipts} WHERE job_id=$1`,[rollbackId])).rowCount).toBe(0);
			expect((await enqueue(second.id,'no-blind-retry')).status).toBe(409);
			await broker.tick();expect(refresh).toHaveBeenCalledTimes(2);
			expect((await agent.get(path(second.id)+'/jobs/'+rollbackId)).body.data.status).toBe('unknown');
		}finally{ssrf.enabled=prior;}
	},90000);

	it('durably backs off only queued pre-dispatch errors, never repeats an ambiguous exchange',async()=>{
		const source=Container.get(DataSource);
		if(source.options.type!=='postgres'){expect(['sqlite','sqlite-pooled']).toContain(source.options.type);return;}
		const db=dbFor(source),prefix=Container.get(DatabaseConfig).tablePrefix,p={tenantId:randomUUID(),actorId:'actor'},credentialId=randomUUID();
		const coordinator=new Nrj8nMutationCoordinator({databaseType:source.options.type,tablePrefix:prefix,createRunner:()=>source.createQueryRunner()});
		let unavailable=false,refreshes=0;
		const broker=new NativeOAuthRefreshBroker(db,coordinator,async()=>{if(unavailable)throw new Error('Pre-dispatch authority unavailable');return true;},async()=>{refreshes++;return null;});
		const queued=await broker.enqueue(p,credentialId,'queued');const id=queued.result.id;
		unavailable=true;await expect(broker.tick()).rejects.toThrow('held or deferred');
		const backoff=qualifyNrj8nTable(db,'nrj8n_f07_oauth_backoff');
		const delayed=await db.query<{attempts:number}>(`SELECT attempts FROM ${backoff} WHERE job_id=$1 AND available_at>clock_timestamp()`,[id]);expect(delayed.rows[0].attempts).toBe(1);
		await broker.tick();expect(refreshes).toBe(0);
		unavailable=false;await db.query(`UPDATE ${backoff} SET available_at=clock_timestamp()-interval '1 second' WHERE job_id=$1`,[id]);
		await broker.tick();expect(refreshes).toBe(1);
		expect(await broker.get(p,credentialId,id)).toMatchObject({status:'unknown'});
		await broker.tick();expect(refreshes).toBe(1);
	});
});
