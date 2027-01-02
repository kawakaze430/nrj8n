import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import type {IWebhookFunctions} from 'n8n-workflow';
import {describe,expect,it} from 'vitest';
import {mockDeep} from 'vitest-mock-extended';
import {Nrj8nBrowserActuation} from '../Nrj8nBrowserActuation.node';
function canonical(v:unknown):string{if(v===null||typeof v!=='object')return JSON.stringify(v);if(Array.isArray(v))return '['+v.map(canonical).join(',')+']';const r=v as Record<string,unknown>;return '{'+Object.keys(r).sort().map(k=>JSON.stringify(k)+':'+canonical(r[k])).join(',')+'}';}
const digest=(v:unknown)=>createHash('sha256').update(canonical(v)).digest('hex');
describe('Native R15 waiting webhook',()=>{
	it('only resumes exact signed execution with preserved JSON and verified screenshot, denies forged callback',async()=>{
		const keys=generateKeyPairSync('ed25519'),context=mockDeep<IWebhookFunctions>(),node=new Nrj8nBrowserActuation(),data=[{original:'preserved'}],bytes=Buffer.from('89504e470d0a1a0a','hex');
		context.getCredentials.mockResolvedValue({projectId:'project',callbackPublicKey:keys.publicKey.export({type:'spki',format:'pem'}).toString()});
		context.getWorkflow.mockReturnValue({id:'workflow',name:'test',active:true} as ReturnType<IWebhookFunctions['getWorkflow']>);
		context.getNode.mockReturnValue({id:'node',name:'R15'} as ReturnType<IWebhookFunctions['getNode']>);
		const req=mockDeep<ReturnType<IWebhookFunctions['getRequestObject']>>();req.originalUrl='/webhook-waiting/execution?signature=opaque';context.getRequestObject.mockReturnValue(req);
		const res=mockDeep<ReturnType<IWebhookFunctions['getResponseObject']>>();res.status.mockReturnValue(res);context.getResponseObject.mockReturnValue(res);
		context.helpers.prepareBinaryData.mockResolvedValue({data:'binary-ref',mimeType:'image/png'});
		const body={tenantId:'project',workspaceId:'project',workflowId:'workflow',nodeId:'node',executionId:'execution',operationId:digest('operation'),eventDigest:digest('event'),checkpointDigest:digest('checkpoint'),inputDigest:digest(data),status:'succeeded',initialInput:data,outputs:[{artifact:{id:'screenshot',ordinal:1,kind:'screenshot',mime:'image/png',size:bytes.length,sha256:createHash('sha256').update(bytes).digest('hex')},encodedBytes:bytes.toString('base64')}]};
		const signature=sign(null,Buffer.from(canonical(['nrj8n-r15-node-completion-v1',body])),keys.privateKey).toString('hex');
		context.getBodyData.mockReturnValue({body:{...body,executionId:'other'},signature});
		expect(await node.webhook(context)).toEqual({noWebhookResponse:true});expect(res.status).toHaveBeenCalledWith(403);
		context.getBodyData.mockReturnValue({body,signature});
		const result=await node.webhook(context);expect(result.workflowData?.[0]?.[0]).toMatchObject({json:{initialInput:data,status:'succeeded'},binary:{screenshot_1:{data:'binary-ref',mimeType:'image/png'}}});expect(result.workflowData?.[1]).toEqual([]);
	});
});
