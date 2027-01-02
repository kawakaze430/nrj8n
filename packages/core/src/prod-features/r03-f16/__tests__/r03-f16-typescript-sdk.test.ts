import { stripTypeScriptTypes } from 'node:module';
import { generateFrozenTypescriptSdk } from '../../../prod-batch-4/features/r03-f16-typescript-sdk';
import { vi } from 'vitest';

const document={openapi:'3.1.0',components:{schemas:{Run:{type:'object',required:['id'],additionalProperties:false,properties:{id:{type:'string'},count:{type:'integer'}}}}},paths:{'/runs/{id}':{post:{operationId:'createRun',parameters:[{name:'id',in:'path',required:true,schema:{type:'string'}},{name:'limit',in:'query',schema:{type:'integer'}}],requestBody:{required:true,content:{'application/json':{schema:{'$ref':'#/components/schemas/Run'}}}},responses:{'201':{content:{'application/json':{schema:{'$ref':'#/components/schemas/Run'}}}},'204':{description:'No content'}}}}}};
describe('F16 local schema-first TypeScript generation',()=>{
	it('generates deterministic typed source and executes its actual client against an injected transport',async()=>{
		const source=generateFrozenTypescriptSdk(document);
		expect(source).toBe(generateFrozenTypescriptSdk(document));
		expect(source).toContain('"id": string;');
		expect(source).toContain('SchemaTypes["Run"]');
		const js=stripTypeScriptTypes(source,{mode:'transform'}).replace('export class FrozenClient','class FrozenClient');
		type Client={request(name:string,input:unknown):Promise<unknown>};
		const factory=new Function(js+';return FrozenClient;')() as new (base:string,key:string,transport:typeof fetch)=>Client;
		const transport=vi.fn<typeof fetch>().mockResolvedValue(new Response(JSON.stringify({id:'abc'}),{status:201}));
		const c=new factory('https://example.test/api','test-token',transport);
		expect(await c.request('createRun',{path:{id:'abc'},query:{limit:2},body:{id:'abc'}})).toEqual({id:'abc'});
		const [url,init]=transport.mock.calls[0];
		expect(String(url)).toBe('https://example.test/api/runs/abc?limit=2');
		expect(init?.redirect).toBe('error');
		expect(new Headers(init?.headers).get('Authorization')).toBe('Bearer test-token');
		expect(init?.body).toBe('{"id":"abc"}');
		await expect(c.request('createRun',{path:{id:'..'}})).rejects.toThrow('Invalid path parameter');
		expect(transport).toHaveBeenCalledTimes(1);
	});
	it('rejects unresolved external schemas, unsafe operation paths and unsupported schema composition',()=>{
		const external=structuredClone(document);
		external.paths['/runs/{id}'].post.requestBody.content['application/json'].schema.$ref='https://evil.test/schema';
		expect(()=>generateFrozenTypescriptSdk(external)).toThrow('Only local');
		expect(()=>generateFrozenTypescriptSdk({...document,paths:{'/../secret':document.paths['/runs/{id}']}})).toThrow('Unsafe');
		expect(()=>generateFrozenTypescriptSdk({...document,components:{schemas:{Run:{oneOf:[{type:'string'},{type:'number'}]}}}})).toThrow('Complex JSON Schema');
	});
});
