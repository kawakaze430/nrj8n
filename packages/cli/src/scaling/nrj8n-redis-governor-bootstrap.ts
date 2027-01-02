import { RedisClientService } from '@n8n/backend-services';
import { installOutboundQuotaGovernor } from '@n8n/backend-network';
import { OnShutdown } from '@n8n/decorators';
import { Service } from '@n8n/di';
import { RedisRuntimeQuotaGovernor } from 'n8n-core';

/** Installed once in the native main/worker/CLI execution process. No key
 * material or workflow-supplied policy crosses into Redis or logs. */
@Service()
export class Nrj8nRedisGovernorBootstrap {
	private client:ReturnType<RedisClientService['createClient']>|undefined;
	private uninstall:(()=>void)|undefined;
	constructor(private readonly redis:RedisClientService){}
	start(){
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
			this.uninstall=installOutboundQuotaGovernor(governor);
		}finally{pepper.fill(0);}
	}
	@OnShutdown()
	stop(){
		// Do not unregister while a worker could still initiate network traffic:
		// configured targets must fail closed until the process exits.
		this.client?.disconnect();
		this.client=undefined;
	}
}
