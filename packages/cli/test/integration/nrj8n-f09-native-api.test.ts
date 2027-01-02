import { createTeamProject, createWorkflow, linkUserToProject, testDb } from '@n8n/backend-test-utils';
import { DataSource, ProjectRelation } from '@n8n/db';
import { Container } from '@n8n/di';
import { Server, ServerCredentials, status, type ServerUnaryCall, type sendUnaryData } from '@grpc/grpc-js';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildScopedRebacRequest } from 'n8n-core';
import { vi } from 'vitest';

import { Nrj8nRebacHost } from '@/services/nrj8n-rebac-host';
import { serializeSpiceDbCheck } from '@/services/nrj8n-spicedb-wire';
import { createMember,createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const server=setupTestServer({
	endpointGroups:['nrj8n-rebac'],
	enabledFeatures:['feat:advancedPermissions','feat:projectRole:admin'],
	quotas:{'quota:maxTeamProjects':-1},
});
beforeEach(async()=>await testDb.truncate(['WorkflowEntity','User','Project']));
afterEach(()=>vi.unstubAllEnvs());

describe('F09 mounted native ReBAC and real TLS gRPC transport',()=>{
	test('native resource/tenant ACL, immutable restrictive policy, real protobuf transport and durable failure circuit',async()=>{
		const owner=await createOwner();
		const [member,foreignMember]=await Promise.all([createMember(),createMember()]);
		const project=await createTeamProject(undefined,owner),foreign=await createTeamProject(undefined,foreignMember);
		await linkUserToProject(member,project,'project:editor');
		const workflow=await createWorkflow({},project),outside=await createWorkflow({},foreign);
		const root='/api/v2/nrj8n/r22-authzed-rebac-tenant-isolation/',path=root+project.id;
		const admin=server.authAgentFor(owner,{noRest:true}),actor=server.authAgentFor(member,{noRest:true});
		const target={resourceType:'workflow',resourceId:workflow.id,relation:'read'};
		const policy={...target,subjectId:member.id,effect:'allow'};
		const create=async(key:string,value:unknown=policy)=>await admin.post(path).set('Idempotency-Key',key).send({schemaVersion:1,policy:value});
		const check=async(value:unknown=target)=>await actor.post(path+'/check').send({schemaVersion:1,target:value});
		expect((await server.restlessAgent.get(path)).status).toBe(401);
		expect((await check({...target,subjectId:owner.id})).status).toBe(Container.get(DataSource).options.type==='postgres'?400:503);
		expect((await admin.get(path).set('x-actor-id','spoof')).status).toBe(403);
		if(Container.get(DataSource).options.type!=='postgres'){
			expect((await create('sqlite')).status).toBe(503);return;
		}
		const directory=mkdtempSync(join(tmpdir(),'nrj8n-f09-tls-')),keyPath=join(directory,'key.pem'),certPath=join(directory,'cert.pem');
		const grpc=new Server();
		let calls=0,mode:'allow'|'conditional'|'outage'='allow';
		const expected=serializeSpiceDbCheck(buildScopedRebacRequest({tenantId:project.id,actorId:member.id},target));
		try{
			execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=127.0.0.1',
				'-addext','subjectAltName=IP:127.0.0.1','-keyout',keyPath,'-out',certPath],{stdio:'ignore'});
			const key=readFileSync(keyPath),cert=readFileSync(certPath);
			const passthrough=(value:Buffer)=>value;
			grpc.addService({checkPermission:{
				path:'/authzed.api.v1.PermissionsService/CheckPermission',requestStream:false,responseStream:false,
				requestSerialize:passthrough,requestDeserialize:passthrough,responseSerialize:passthrough,responseDeserialize:passthrough,
			}},{checkPermission:(call:ServerUnaryCall<Buffer,Buffer>,callback:sendUnaryData<Buffer>)=>{
				calls++;
				if(!call.request.equals(expected)||call.metadata.get('authorization')[0]!=='Bearer f09-test-provider-token'){
					callback({code:status.PERMISSION_DENIED,message:'Unexpected request or missing credential.'},null);return;
				}
				if(mode==='outage'){callback({code:status.UNAVAILABLE,message:'Fixture outage.'},null);return;}
				callback(null,Buffer.from(mode==='allow'?'0a030a01741002':'0a030a017410031a00','hex'));
			}});
			const port=await new Promise<number>((resolve,reject)=>grpc.bindAsync('127.0.0.1:0',
				ServerCredentials.createSsl(null,[{private_key:key,cert_chain:cert}],false),(error,value)=>error?reject(error):resolve(value)));
			vi.stubEnv('NRJ8N_F09_TOKEN_TEST','f09-test-provider-token');
			vi.stubEnv('NRJ8N_F09_CA_TEST',cert.toString('utf8'));
			vi.stubEnv('NRJ8N_F09_AUTHORITY',JSON.stringify({schemaVersion:1,bindings:[
				{tenantId:project.id,endpoint:'127.0.0.1:'+port,tokenEnv:'NRJ8N_F09_TOKEN_TEST',caEnv:'NRJ8N_F09_CA_TEST'},
			]}));
			expect((await check()).body.data.decision).toBe('DENY');
			expect(calls).toBe(0);
			expect((await actor.post(path).set('Idempotency-Key','member').send({schemaVersion:1,policy})).status).toBe(403);
			expect((await create('foreign',{...policy,resourceId:outside.id})).status).toBe(403);
			expect((await create('subject',{...policy,subjectId:foreignMember.id})).status).toBe(403);
			const created=await Promise.all([create('one'),create('one')]);
			expect(created.map(res=>res.status).sort()).toEqual([200,201]);
			const id=String(created[0].body.data.id);
			expect(created[1].body.data.id).toBe(id);
			expect((await create('one',{...policy,effect:'deny'})).status).toBe(409);
			expect((await admin.get(path)).body.data.items).toHaveLength(1);
			expect((await admin.get(root+foreign.id+'/'+id)).status).toBe(403);
			expect((await check({...target,resourceId:outside.id})).body.data.decision).toBe('DENY');
			expect(calls).toBe(0);
			expect((await check()).body.data).toMatchObject({decision:'ALLOW',zedToken:'t',degradedFallbackUsed:false});
			expect(calls).toBe(1);
			mode='conditional';
			expect((await check()).body.data).toMatchObject({decision:'DENY',reason:'remote_denied',zedToken:null});
			expect(calls).toBe(2);
			mode='outage';
			for(let attempt=0;attempt<5;attempt++){
				const result=await check();
				expect(result.body.data).toMatchObject({decision:'DENY',reason:'remote_unavailable',degradedFallbackUsed:true});
				expect(result.headers['x-degraded-fallback']).toBe('true');
			}
			const before=calls;
			expect(before).toBe(7);
			mode='allow';
			expect((await check()).body.data.decision).toBe('DENY');
			expect(calls).toBe(before);
			const revoked=await admin.delete(path+'/'+id).set('Idempotency-Key','revoke').send({schemaVersion:1,version:1});
			expect(revoked.body.data).toMatchObject({status:'DENIED',version:2});
			expect((await check()).body.data).toMatchObject({decision:'DENY',reason:'local_denied'});
			expect(calls).toBe(before);
			expect((await admin.patch(path+'/'+id).set('Idempotency-Key','stale').send({schemaVersion:1,change:{version:1,effect:'allow'}})).status).toBe(409);
			await Container.get(DataSource).manager.delete(ProjectRelation,{projectId:project.id,userId:member.id});
			expect((await check()).status).toBe(403);
		}finally{
			Container.get(Nrj8nRebacHost).close();
			grpc.forceShutdown();rmSync(directory,{recursive:true,force:true});
		}
	},90000);
});
