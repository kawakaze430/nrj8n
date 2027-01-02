import { Logger } from '@n8n/backend-common';
import { OutboundHttp } from '@n8n/backend-network';
import { DatabaseConfig } from '@n8n/config';
import { DataSource, ProjectRepository } from '@n8n/db';
import { OnShutdown } from '@n8n/decorators';
import { Service } from '@n8n/di';
import { createHmac, createHash, timingSafeEqual } from 'node:crypto';
import { z } from 'zod';
import {
	createNrj8nQueryExecutor,
	dispatchCloudEventsBatch,
	InstanceSettings,
	Nrj8nMutationCoordinator,
	type CloudEventsBusPayload,
} from 'n8n-core';

const Tenant = z.strictObject({
	tenantId: z.string().min(1).max(255),
	webhook: z.strictObject({
		url: z.string().url().max(2048),
		secretEnv: z.string().regex(/^NRJ8N_F02_WEBHOOK_SECRET_[A-Z0-9_]{1,80}$/),
	}).optional(),
});
const Config = z.strictObject({schemaVersion:z.literal(1), tenants:z.array(Tenant).min(1).max(512)});
type Route = z.infer<typeof Tenant>;

export function parseCloudEventsWorkerConfig(raw: string): Route[] {
	if (Buffer.byteLength(raw,'utf8')>262144) throw Error('CloudEvents worker policy exceeds bound.');
	const config=Config.parse(JSON.parse(raw) as unknown);
	if(new Set(config.tenants.map(t=>t.tenantId)).size!==config.tenants.length)
		throw Error('Duplicate CloudEvents tenant route.');
	const secrets=new Set<string>();
	for(const row of config.tenants) {
		if (!row.webhook) continue;
		const url=new URL(row.webhook.url);
		if(url.protocol!=='https:'||url.username||url.password||url.hash||url.search||url.port)
			throw Error('CloudEvents webhook requires a fixed HTTPS destination.');
		if(secrets.has(row.webhook.secretEnv)) throw Error('CloudEvents webhook secret cannot be shared across tenants.');
		secrets.add(row.webhook.secretEnv);
	}
	return config.tenants;
}

type Envelope = CloudEventsBusPayload['envelope'];
type DeliveryContext = {tenantId:string;jobId:string;targetChannel:CloudEventsBusPayload['targetChannel'];attempt:number};
type NativeFetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export async function sendCloudEventWebhook(
	fetcher: NativeFetch,
	route: Route,
	secretHex: string,
	envelope: Envelope,
	context: DeliveryContext,
) {
	if (!route.webhook || context.targetChannel!=='webhook' || context.tenantId!==route.tenantId ||
		envelope.tenantid!==route.tenantId || !/^[a-f0-9]{64}$/i.test(secretHex))
		throw Error('CloudEvents transport scope or secret unavailable.');
	const body=JSON.stringify(envelope);
	if(Buffer.byteLength(body,'utf8')>1056768)throw Error('CloudEvents transport payload too large.');
	const digest=createHash('sha256').update(body).digest('hex');
	const identity=[context.tenantId,context.jobId,envelope.id,context.attempt,digest];
	const secret=Buffer.from(secretHex,'hex');
	try {
		const sign=(domain:string)=>createHmac('sha256',secret).update(JSON.stringify([domain,...identity])).digest('hex');
		const response=await fetcher(route.webhook.url,{
			method:'POST',redirect:'error',signal:AbortSignal.timeout(5000),
			headers:{
				'content-type':'application/cloudevents+json',
				'idempotency-key':envelope.id,
				'x-nrj8n-tenant':context.tenantId,
				'x-nrj8n-job':context.jobId,
				'x-nrj8n-attempt':String(context.attempt),
				'x-nrj8n-digest':digest,
				'x-nrj8n-signature':sign('nrj8n.cloudevents.webhook.v1'),
			},
			body,
		});
		try{
			const receipt=response.headers.get('x-nrj8n-receipt');
			const expected=sign('nrj8n.cloudevents.receipt.v1');
			if(!response.ok||!receipt||!/^[a-f0-9]{64}$/.test(receipt)||
				!timingSafeEqual(Buffer.from(receipt,'hex'),Buffer.from(expected,'hex')))
				throw Error('CloudEvents webhook did not return verified delivery receipt.');
			return receipt;
		}finally{
			await response.body?.cancel();
		}
	}finally{
		secret.fill(0);
	}
}

/** Native leader-only worker, with per-project routes and bounded concurrency.
 * The shared PostgreSQL outbox remains the sole dispatch/lease authority. */
@Service()
export class Nrj8nCloudEventsWorker {
	private timer: ReturnType<typeof setTimeout> | undefined;
	private stopped=true;
	private routes: Route[]=[];
	private cursor=0;
	private lastWarning=0;
	private readonly fetcher: NativeFetch;

	constructor(
		private readonly source: DataSource,
		private readonly config: DatabaseConfig,
		private readonly projects: ProjectRepository,
		private readonly instance: InstanceSettings,
		private readonly logger: Logger,
		outbound: OutboundHttp,
	) {
		this.fetcher=outbound.transport({proxy:false,useDefaultSsrfPolicy:'enforced'}).asCustomFetch();
	}

	start() {
		if(!this.stopped)return;
		const raw=process.env.NRJ8N_F02_BUS_CONFIG;
		if(!raw)return;
		if(!this.source.isInitialized||this.source.options.type!=='postgres')
			throw Error('CloudEvents worker requires PostgreSQL.');
		this.routes=parseCloudEventsWorkerConfig(raw);
		this.stopped=false;
		this.schedule(0);
	}

	@OnShutdown()
	stop(){
		this.stopped=true;
		if(this.timer!==undefined)clearTimeout(this.timer);
		this.timer=undefined;
	}

	private schedule(delay:number){
		if(this.stopped)return;
		this.timer=setTimeout(()=>{void this.tick();},delay);
		this.timer.unref();
	}

	private async tick(){
		try{
			if(this.stopped||!this.instance.isLeader)return;
			const source=this.source;
			const db=createNrj8nQueryExecutor({
				async query(sql,params,structured){
					const runner=source.createQueryRunner();
					try{return await runner.query(sql,params,structured);}
					finally{await runner.release();}
				},
			},this.config.tablePrefix);
			const coordinator=new Nrj8nMutationCoordinator({
				databaseType:source.options.type,tablePrefix:this.config.tablePrefix,
				createRunner:()=>source.createQueryRunner(),
			});
			const signingSecret=createHmac('sha256',this.instance.encryptionKey)
				.update('nrj8n-cloudevents-signing-v1').digest('hex');
			const batch=Array.from({length:Math.min(8,this.routes.length)},()=>this.routes[(this.cursor++) % this.routes.length]);
			const results=await Promise.allSettled(batch.map(async route=>{
				if(this.stopped||!this.instance.isLeader||!await this.projects.existsBy({id:route.tenantId}))return;
				const channels:CloudEventsBusPayload['targetChannel'][]=['internal-bus'];
				const secret=route.webhook?process.env[route.webhook.secretEnv]:undefined;
				if(route.webhook&&secret&&/^[a-f0-9]{64}$/i.test(secret))channels.push('webhook');
				await dispatchCloudEventsBatch(db,coordinator,{tenantId:route.tenantId,actorId:'f02-native-worker'},signingSecret,
					async(envelope,_signature,context)=>{
						if(this.stopped||!this.instance.isLeader)throw Error('CloudEvents worker leadership changed.');
						if(context.targetChannel==='internal-bus')return; // actual inbox insert is part of the atomic settlement
						if(!secret)throw Error('CloudEvents webhook credential unavailable.');
						return await sendCloudEventWebhook(this.fetcher,route,secret,envelope,context);
					},1,30,channels);
			}));
			if(results.some(r=>r.status==='rejected'))throw Error('CloudEvents dispatch held.');
		}catch{
			if(Date.now()-this.lastWarning>=60000){
				this.lastWarning=Date.now();
				this.logger.warn('CloudEvents dispatch held; inspect tenant-scoped queue state.');
			}
		}finally{this.schedule(250);}
	}
}
