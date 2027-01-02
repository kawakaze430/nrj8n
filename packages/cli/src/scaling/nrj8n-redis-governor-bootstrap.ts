import { RedisClientService } from '@n8n/backend-services';
import { installOutboundQuotaGovernor } from '@n8n/backend-network';
import { OnShutdown } from '@n8n/decorators';
import { Service } from '@n8n/di';
import { DataSource } from '@n8n/db';
import { DatabaseConfig } from '@n8n/config';
import { RedisRuntimeQuotaGovernor, activateRedisQuotaMode, createNrj8nQueryExecutor } from 'n8n-core';

/** Installed once in the native main/worker/CLI execution process. No key
 * material or workflow-supplied policy crosses into Redis or logs. */
@Service()
export class Nrj8nRedisGovernorBootstrap {
	private client:ReturnType<RedisClientService['createClient']>|undefined;
	private uninstall:(()=>void)|undefined;
	constructor(private readonly redis:RedisClientService,private readonly source:DataSource,private readonly database:DatabaseConfig){}
	async start(){
		const raw=process.env.NRJ8N_F58_REDIS_POLICY;
		if(!raw||this.uninstall)return;
		const hex=process.env.NRJ8N_F58_QUOTA_PEPPER;
		if(!hex||!/^[a-f0-9]{64}$/i.test(hex))throw Error('F58 quota pepper must contain 32 persistent bytes.');
		const pepper=Buffer.from(hex,'hex');
		try{
			const governor=new RedisRuntimeQuotaGovernor(raw,pepper,async(script,keys,args)=>{
				const client=this.client;
				if(!client)throw Error('F58 Redis unavailable.');
				return await client.eval(script,keys.length,...keys,...args);
			});
			this.client=this.redis.createClient({type:'rate-limit(n8n)',extraOptions:{enableOfflineQueue:false,maxRetriesPerRequest:1,commandTimeout:2500}});
			const client=this.client;
			const ready=()=>client.status==='ready';
			if(!ready())await new Promise<void>((resolve,reject)=>{
				const done=()=>{clearTimeout(timer);client.off('ready',done);resolve();};
				const timer=setTimeout(()=>{client.off('ready',done);reject(Error('F58 Redis not ready.'));},5000);
				client.once('ready',done);if(ready())done();
			});
			await governor.verifyEpoch();
			if(this.source.options.type==='postgres'){
				if(!this.source.isInitialized)throw Error('F58 PostgreSQL authority unavailable.');
				const runner=this.source.createQueryRunner();
				try{await runner.connect();await runner.startTransaction('READ COMMITTED');await activateRedisQuotaMode(createNrj8nQueryExecutor(runner,this.database.tablePrefix),governor.modeMarker);await runner.commitTransaction();}
				catch(error){if(runner.isTransactionActive)await runner.rollbackTransaction();throw error;}
				finally{await runner.release();}
			}
			this.uninstall=installOutboundQuotaGovernor(governor);
		}catch(error){this.client?.disconnect();this.client=undefined;throw error;}finally{pepper.fill(0);}
	}
	@OnShutdown()
	stop(){
		// Do not unregister while a worker could still initiate network traffic:
		// configured targets must fail closed until the process exits.
		this.client?.disconnect();
		this.client=undefined;
	}
}
