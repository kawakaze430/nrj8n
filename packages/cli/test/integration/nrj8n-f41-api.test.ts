import {createTeamProject,createWorkflow,testDb} from '@n8n/backend-test-utils';
import {DataSource} from '@n8n/db';
import {Container} from '@n8n/di';
import {ErrorReporter,durableJournalRunId,durableJournalRegistrationId,journalHash,stepSigningBytes,type DurablePlan,type StepReceipt} from 'n8n-core';
import {createHash,generateKeyPairSync,sign,verify,type KeyObject} from 'node:crypto';
import {setTimeout as sleep} from 'node:timers/promises';
import {vi} from 'vitest';
import {createMember,createOwner} from './shared/db/users';
import {setupTestServer} from './shared/utils';
const server=setupTestServer({endpointGroups:['nrj8n-foundation'],enabledFeatures:['feat:advancedPermissions','feat:projectRole:admin'],quotas:{'quota:maxTeamProjects':-1}});
const envs=['NRJ8N_F41_AUTHORITY','F41_TEST_JOURNAL_KEY','F41_TEST_SOURCE_TOKEN','F41_TEST_REGISTER_TOKEN','F41_TEST_RUNTIME_TOKEN','F41_TEST_REPLAY_TOKEN'] as const,original=new Map(envs.map(n=>[n,process.env[n]]));
function canonical(v:unknown):string{if(v===null||typeof v!=='object')return JSON.stringify(v);if(Array.isArray(v))return '['+v.map(canonical).join(',')+']';const r=v as Record<string,unknown>;return '{'+Object.keys(r).sort().map(k=>JSON.stringify(k)+':'+canonical(r[k])).join(',')+'}';}
const publicId=(k:KeyObject)=>createHash('sha256').update(k.export({format:'der',type:'spki'})).digest('hex');
const publicRecord=(k:KeyObject)=>({keyId:publicId(k),pem:k.export({format:'pem',type:'spki'}).toString(),expiresAtMs:Date.now()+3600000});
beforeEach(async()=>{for(const k of envs)delete process.env[k];await testDb.truncate(['WorkflowEntity','User','Project']);});
afterEach(()=>{vi.restoreAllMocks();for(const k of envs){const v=original.get(k);if(v===undefined)delete process.env[k];else process.env[k]=v;}});
describe('F41 actual authenticated journal and F01 registration protocol',()=>{
	test('registers only signed immutable F01 plans; resumes lost receipt without a duplicate effect and signs exact progress',async()=>{
		await createOwner();const [member,stranger]=await Promise.all([createMember(),createMember()]),project=await createTeamProject(undefined,member),workflow=await createWorkflow({},project),p={tenantId:project.id,actorId:member.id},revision='a'.repeat(64),executionId='f01-execution-1',initial={input:'private-checkpoint'};
		const root='/api/v2/nrj8n/event-sourced-durable-execution-step-checkpointing',path=root+'/'+project.id,agent=server.authAgentFor(member,{noRest:true});
		expect((await agent.post(path+'/runs').set('Idempotency-Key','one').send({workflowId:workflow.id,executionId,revision})).status).toBe(503);
		if(Container.get(DataSource).options.type!=='postgres')return;
		const source=generateKeyPairSync('ed25519'),journal=generateKeyPairSync('ed25519'),runtime=generateKeyPairSync('ed25519'),receiptSigner=generateKeyPairSync('ed25519');
		process.env.F41_TEST_JOURNAL_KEY=journal.privateKey.export({format:'pem',type:'pkcs8'}).toString();process.env.F41_TEST_SOURCE_TOKEN='source-fixture-token-'.repeat(3);process.env.F41_TEST_REGISTER_TOKEN='register-fixture-token-'.repeat(3);process.env.F41_TEST_RUNTIME_TOKEN='runtime-fixture-token-'.repeat(3);process.env.F41_TEST_REPLAY_TOKEN='replay-fixture-token-'.repeat(3);
		process.env.NRJ8N_F41_AUTHORITY=JSON.stringify({journalPrivateKeyEnv:'F41_TEST_JOURNAL_KEY',source:{base:'https://source.example.test/bridge',keys:[publicRecord(source.publicKey)]},runtime:{base:'https://runtime.example.test',tokenEnv:'F41_TEST_RUNTIME_TOKEN',keys:[publicRecord(runtime.publicKey)],receiptKeys:[publicRecord(receiptSigner.publicKey)]},bindings:[{tenantId:project.id,workflowId:workflow.id,revisions:[revision],sourceTokenEnv:'F41_TEST_SOURCE_TOKEN',registrationTokenEnv:'F41_TEST_REGISTER_TOKEN',replayTokenEnv:'F41_TEST_REPLAY_TOKEN',grants:[{actorId:member.id,actions:['start','execute','read']}]}]});
		const plan:DurablePlan={tenantId:project.id,workflowId:workflow.id,executionId,revision,initialInputRef:'f01:'+executionId+':initial',initialInputDigest:journalHash(initial),steps:[{stepId:'a',kind:'external',adapterRef:'fixture/stripe',dependsOn:[]},{stepId:'b',kind:'external',adapterRef:'fixture/email',dependsOn:['a']}]};
		const request={executionId,revision,planDigest:journalHash(plan),operationId:durableJournalRegistrationId(p,workflow.id,executionId,revision)},runId=durableJournalRunId(p,workflow.id,executionId),wire={principal:p,workflowId:workflow.id,request};
		const effects=new Map<string,number>(),receipts=new Map<string,StepReceipt>(),inputResolutions=new Map<string,number>();
		let lost=true,forgedSource=false;
		vi.spyOn(globalThis,'fetch').mockImplementation(async(url,init)=>{
			const u=new URL(typeof url==='string'?url:url instanceof URL?url.href:url.url);expect(init?.redirect).toBe('error');if(typeof init?.body!=='string')throw Error('Expected provider JSON request.');
			const req=JSON.parse(init.body) as {principal:unknown;workflowId:string;request:unknown};expect(req.principal).toEqual(p);expect(req.workflowId).toBe(workflow.id);
			const sourceCall=u.hostname==='source.example.test',purpose=u.pathname.replace(/^\/(?:bridge\/)?/,''),signer=sourceCall?source:runtime;let result:unknown;
			if(purpose==='plan/read'){expect(req.request).toEqual({executionId,revision});result=plan;}
			else if(purpose==='input/read'){expect(req.request).toEqual({executionId,revision,inputRef:plan.initialInputRef,inputDigest:plan.initialInputDigest});result={inputRef:plan.initialInputRef,inputDigest:plan.initialInputDigest,input:initial};}
			else if(purpose==='step/resolve-input'){
				const r=req.request as {step:{stepId:string};initial:unknown;dependencies:Array<{stepId:string;outputRef:string;outputDigest:string}>};const id=r.step.stepId;
				inputResolutions.set(id,(inputResolutions.get(id)??0)+1);
				if(id==='a')expect(r.initial).toEqual({inputRef:plan.initialInputRef,inputDigest:plan.initialInputDigest,input:initial});
				else expect(r.dependencies).toEqual([{stepId:'a',outputRef:'fixture/output/a',outputDigest:journalHash('a-output')}]);
				result={inputRef:'fixture/input/'+id,inputDigest:journalHash(id+'-input')};
			}else if(purpose==='step/idempotency'){result={idempotent:true};}
			else if(purpose==='step/lookup'){const r=req.request as {operationId:string},existing=receipts.get(r.operationId);result=existing?{state:'found',receipt:existing}:{state:'absent'};}
			else if(purpose==='step/execute'){
				const r=req.request as Pick<StepReceipt,'tenantId'|'workflowId'|'executionId'|'revision'|'runId'|'stepId'|'kind'|'operationId'|'inputDigest'>;
				const existing=receipts.get(r.operationId);if(existing)throw Error('External mutation invoked twice.');
				effects.set(r.stepId,(effects.get(r.stepId)??0)+1);
				const unsigned:Omit<StepReceipt,'signatureHex'>={tenantId:r.tenantId,workflowId:r.workflowId,executionId:r.executionId,revision:r.revision,runId:r.runId,stepId:r.stepId,kind:r.kind,operationId:r.operationId,inputDigest:r.inputDigest,outputRef:'fixture/output/'+r.stepId,outputDigest:journalHash(r.stepId+'-output'),outcome:'completed',receiptId:'fixture-receipt-'+r.stepId,keyId:publicId(receiptSigner.publicKey)};
				const measured:StepReceipt={...unsigned,signatureHex:sign(null,stepSigningBytes(unsigned),receiptSigner.privateKey).toString('hex')};receipts.set(r.operationId,measured);result=measured;
				if(r.stepId==='a'&&lost){lost=false;throw new Error('Fixture provider effect completed but connection lost.');}
			}else throw Error('Unexpected protocol purpose '+purpose);
			const body={principal:p,workflowId:workflow.id,purpose,requestDigest:journalHash(req.request),keyId:publicId(signer.publicKey),expiresAtMs:Date.now()+60000,result};
			const signature=sign(null,Buffer.from(canonical([sourceCall?'nrj8n-f01-source-v1':'nrj8n-f41-runtime-v1',body])),sourceCall&&forgedSource?runtime.privateKey:signer.privateKey).toString('hex');
			return await Promise.resolve(new Response(JSON.stringify({body,signature})));
		});
		const token='Bearer '+process.env.F41_TEST_REGISTER_TOKEN;
		expect((await server.restlessAgent.post(root+'/bridge/plan/register').set('Authorization','Bearer '+'wrong'.repeat(10)).send(wire)).status).toBe(403);
		expect((await server.authAgentFor(stranger,{noRest:true}).get(path+'/runs/'+runId)).status).toBe(403);
		forgedSource=true;expect((await server.restlessAgent.post(root+'/bridge/plan/register').set('Authorization',token).send(wire)).status).toBe(403);forgedSource=false;
		expect((await server.restlessAgent.post(root+'/bridge/plan/register').set('Authorization',token).send({...wire,request:{...request,planDigest:'0'.repeat(64)}})).status).toBe(403);
		const reported=vi.spyOn(Container.get(ErrorReporter),'error'),diagnostic=(body:unknown)=>JSON.stringify({body,errors:reported.mock.calls.map(([e])=>e instanceof Error?e.stack:String(e))});
		const created=await server.restlessAgent.post(root+'/bridge/plan/register').set('Authorization',token).send(wire);expect(created.status,diagnostic(created.body)).toBe(200);
		const signed=created.body as {body:{result:unknown;requestDigest:string};signature:string};expect(verify(null,Buffer.from(canonical(['nrj8n-f41-journal-v1',signed.body])),journal.publicKey,Buffer.from(signed.signature,'hex'))).toBe(true);expect(signed.body.requestDigest).toBe(journalHash(request));expect(signed.body.result).toMatchObject({runId,planDigest:request.planDigest,revision,sequence:1,status:'running',completedStepIds:[]});
		expect((await server.restlessAgent.post(root+'/bridge/plan/register').set('Authorization',token).send(wire)).body.body.result.runId).toBe(runId);
		const replayToken='Bearer '+process.env.F41_TEST_REPLAY_TOKEN,replayWire={...wire,request:{...request,runId}};
		expect((await server.restlessAgent.post(root+'/bridge/replay/journal').set('Authorization',token).send(replayWire)).status).toBe(403);
		expect((await server.restlessAgent.post(root+'/bridge/replay/journal').set('Authorization',replayToken).send(replayWire)).status).toBe(409);
		const failed=await agent.post(path+'/dispatch').send({});expect(failed.status,diagnostic(failed.body)).toBe(503);expect(effects.get('a')).toBe(1);
		await sleep(5200);const recovered=await agent.post(path+'/dispatch').send({});expect(recovered.status,diagnostic(recovered.body)).toBe(200);expect(recovered.body.data).toMatchObject({completedStepIds:['a'],status:'running'});
		await sleep(1200);const finished=await agent.post(path+'/dispatch').send({});expect(finished.status,diagnostic(finished.body)).toBe(200);expect(finished.body.data).toMatchObject({completedStepIds:['a','b'],status:'completed'});expect([...effects.entries()]).toEqual([['a',1],['b',1]]);expect([...inputResolutions.values()]).toEqual([1,1]);
		const statusRequest={...request,runId},status=await server.restlessAgent.post(root+'/bridge/run/status').set('Authorization',token).send({...wire,request:statusRequest});expect(status.status,diagnostic(status.body)).toBe(200);
		expect(verify(null,Buffer.from(canonical(['nrj8n-f41-journal-v1',status.body.body])),journal.publicKey,Buffer.from(status.body.signature,'hex'))).toBe(true);
		expect(status.body.body.result).toMatchObject({runId,planDigest:request.planDigest,revision,sequence:6,status:'completed',completedStepIds:['a','b']});
		const replay=await server.restlessAgent.post(root+'/bridge/replay/journal').set('Authorization',replayToken).send(replayWire);
		expect(replay.status,diagnostic(replay.body)).toBe(200);
		expect(verify(null,Buffer.from(canonical(['nrj8n-f41-journal-v1',replay.body.body])),journal.publicKey,Buffer.from(replay.body.signature,'hex'))).toBe(true);
		expect(replay.body.body).toMatchObject({purpose:'replay/journal',requestDigest:journalHash(replayWire.request),result:{runId,tailHash:status.body.body.result.tailHash,checkpoints:['a','b'].map((nodeId,stepIndex)=>({nodeId,stepIndex,inputDigest:journalHash(nodeId+'-input'),outputDigest:journalHash(nodeId+'-output')}))}});
		expect(JSON.stringify(replay.body)).not.toContain('private-checkpoint');
		expect(JSON.stringify(replay.body)).not.toContain('fixture/output');
		const evidence=await agent.get(path+'/runs/'+runId+'/journal');expect(evidence.status).toBe(200);expect(evidence.body.data.events).toHaveLength(6);expect(JSON.stringify(evidence.body.data)).not.toContain('fixture/output');expect(JSON.stringify(evidence.body.data)).not.toContain('private-checkpoint');
	},60000);
});
