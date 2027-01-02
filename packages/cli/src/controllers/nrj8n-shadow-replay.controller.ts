import {DatabaseConfig} from '@n8n/config';
import {DataSource,SharedWorkflowRepository,type AuthenticatedRequest} from '@n8n/db';
import {Get,Post,Param,ProjectScope,RootLevelController} from '@n8n/decorators';
import {BadRequestError,ConflictError,ForbiddenError,NotFoundError,ServiceUnavailableError,TooManyRequestsError} from '@n8n/errors';
import type {Response} from 'express';
import {z} from 'zod';
import {ConfiguredShadowEvalAuthority,ShadowEvalService,ShadowEvalError,CreateShadowEvalSchema,UpdateShadowEvalSchema,Nrj8nMutationCoordinator,Nrj8nIdempotencyConflict,PostgresTenantRateLimiter,createNrj8nQueryExecutor,SPOOFABLE_IDENTITY_HEADERS} from 'n8n-core';
import {userHasScopes} from '@/permissions.ee/check-access';
const Key=z.string().min(1).max(255),CaseQuery=z.object({after:z.string().max(160).optional(),limit:z.coerce.number().int().min(1).max(100).optional()}).strict(),Process=z.object({limit:z.number().int().min(1).max(20).default(10)}).strict();
const Revision=z.string().regex(/^[a-f0-9]{64}$/);
function key(req:AuthenticatedRequest){const value=Key.safeParse(req.get('Idempotency-Key'));if(!value.success)throw new BadRequestError('Idempotency-Key is required.');return value.data;}
type Principal={tenantId:string;actorId:string};
@RootLevelController('/api/v2/nrj8n/shadow-mode-production-replay')
export class Nrj8nShadowReplayController{
	constructor(private readonly dataSource:DataSource,private readonly databaseConfig:DatabaseConfig,private readonly sharedWorkflowRepository:SharedWorkflowRepository){}
	private async service(req:AuthenticatedRequest,res:Response,projectId:string,workflowId:string,work:(svc:ShadowEvalService,p:Principal)=>Promise<unknown>){
		for(const [header,value] of Object.entries(req.headers)){if(value!==undefined&&SPOOFABLE_IDENTITY_HEADERS.some(h=>h===header.toLowerCase()))throw new ForbiddenError('Spoofed identity headers are forbidden.');}
		if(!await this.sharedWorkflowRepository.existsBy({projectId,workflowId})||!await userHasScopes(req.user,['workflow:read'],false,{workflowId}))throw new NotFoundError('Workflow not found.');
		if(!this.dataSource.isInitialized||this.dataSource.options.type!=='postgres')throw new ServiceUnavailableError('Native shadow evidence requires PostgreSQL.');
		let authority:ConfiguredShadowEvalAuthority;
		try{authority=new ConfiguredShadowEvalAuthority(process.env.NRJ8N_F46_AUTHORITY??'',name=>process.env[name],async(p,w,a)=>{
			if(p.tenantId!==projectId||p.actorId!==req.user.id||w!==workflowId)return false;
			const scope=a==='read'?'workflow:read':a==='promote'?'workflow:publish':'workflow:update';
			return await userHasScopes(req.user,[scope],false,{workflowId});
		});}catch{throw new ServiceUnavailableError('Native shadow capture and sandbox authority are not configured.');}
		const source=this.dataSource,db=createNrj8nQueryExecutor({
			async query(sql,params,useStructuredResult){const runner=source.createQueryRunner();try{return await runner.query(sql,params,useStructuredResult);}finally{await runner.release();}}
		},this.databaseConfig.tablePrefix);
		try{
			const rate=await new PostgresTenantRateLimiter(db,{capacity:90,refillPerSecond:1.5}).consume(projectId,'f46:'+req.user.id);if(!rate.allowed){res.setHeader('Retry-After',String(rate.retryAfterSeconds));throw new TooManyRequestsError('Shadow replay API rate exceeded.');}
			res.setHeader('Cache-Control','no-store');
			return await work(new ShadowEvalService(db,new Nrj8nMutationCoordinator({databaseType:source.options.type,tablePrefix:this.databaseConfig.tablePrefix,createRunner:()=>source.createQueryRunner()}),authority),{tenantId:projectId,actorId:req.user.id});
		}catch(error){
			if(error instanceof ShadowEvalError){if(error.statusCode===403)throw new ForbiddenError(error.message);if(error.statusCode===404)throw new NotFoundError(error.message);if(error.statusCode===503)throw new ServiceUnavailableError(error.message);if(error.statusCode===400)throw new BadRequestError(error.message);throw new ConflictError(error.message);}
			if(error instanceof Nrj8nIdempotencyConflict)throw new ConflictError(error.message);if(error instanceof z.ZodError)throw new BadRequestError('Invalid shadow replay request or provider evidence.');throw error;
		}
	}
	private async exact(svc:ShadowEvalService,p:Principal,workflowId:string,id:string){const run=await svc.getById(p,id);if(run.workflowId!==workflowId)throw new NotFoundError('Shadow run not found.');return run;}
	@Post('/:projectId/:workflowId/runs')
	@ProjectScope('project:update')
	async create(req:AuthenticatedRequest,res:Response,@Param('projectId')projectId:string,@Param('workflowId')workflowId:string):Promise<unknown>{
		const input=CreateShadowEvalSchema.safeParse(req.body);if(!input.success||input.data.workflowId!==workflowId||!Revision.safeParse(input.data.candidateRevision).success)throw new BadRequestError('An immutable candidate revision is required.');
		const idempotencyKey=key(req);return await this.service(req,res,projectId,workflowId,async(svc,p)=>await svc.create(p,idempotencyKey,input.data));
	}
	@Get('/:projectId/:workflowId/runs/:id')
	@ProjectScope('project:read')
	async get(req:AuthenticatedRequest,res:Response,@Param('projectId')projectId:string,@Param('workflowId')workflowId:string,@Param('id')id:string):Promise<unknown>{
		return await this.service(req,res,projectId,workflowId,async(svc,p)=>await this.exact(svc,p,workflowId,id));
	}
	@Get('/:projectId/:workflowId/runs/:id/cases')
	@ProjectScope('project:read')
	async cases(req:AuthenticatedRequest,res:Response,@Param('projectId')projectId:string,@Param('workflowId')workflowId:string,@Param('id')id:string):Promise<unknown>{
		const query=CaseQuery.safeParse(req.query);if(!query.success)throw new BadRequestError('Invalid case page.');
		return await this.service(req,res,projectId,workflowId,async(svc,p)=>{await this.exact(svc,p,workflowId,id);return await svc.listCases(p,id,query.data.after,query.data.limit);});
	}
	@Post('/:projectId/:workflowId/runs/:id/process')
	@ProjectScope('project:update')
	async process(req:AuthenticatedRequest,res:Response,@Param('projectId')projectId:string,@Param('workflowId')workflowId:string,@Param('id')id:string):Promise<unknown>{
		const input=Process.safeParse(req.body);if(!input.success)throw new BadRequestError('Invalid replay batch.');
		return await this.service(req,res,projectId,workflowId,async(svc,p)=>{await this.exact(svc,p,workflowId,id);return await svc.processBatch(p,id,input.data.limit);});
	}
	@Post('/:projectId/:workflowId/runs/:id/finalize')
	@ProjectScope('project:update')
	async finalize(req:AuthenticatedRequest,res:Response,@Param('projectId')projectId:string,@Param('workflowId')workflowId:string,@Param('id')id:string):Promise<unknown>{
		return await this.service(req,res,projectId,workflowId,async(svc,p)=>{await this.exact(svc,p,workflowId,id);return await svc.finalize(p,id);});
	}
	@Post('/:projectId/:workflowId/runs/:id/decision')
	@ProjectScope('project:update')
	async decision(req:AuthenticatedRequest,res:Response,@Param('projectId')projectId:string,@Param('workflowId')workflowId:string,@Param('id')id:string):Promise<unknown>{
		const input=UpdateShadowEvalSchema.safeParse(req.body);if(!input.success)throw new BadRequestError('Invalid evaluation decision.');
		const idempotencyKey=key(req);return await this.service(req,res,projectId,workflowId,async(svc,p)=>{await this.exact(svc,p,workflowId,id);return await svc.update(p,id,idempotencyKey,input.data);});
	}
}
