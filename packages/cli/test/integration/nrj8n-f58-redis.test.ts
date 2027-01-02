import Redis from 'ioredis';
import nock from 'nock';
import { randomBytes, randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { Container } from '@n8n/di';
import { DataSource } from '@n8n/db';
import { testDb } from '@n8n/backend-test-utils';
import { OutboundHttp, beginOutboundQuota, installOutboundQuotaGovernor, settleQuota, withOutboundQuotaCredential } from '@n8n/backend-network';
import { RedisRuntimeQuotaGovernor, redisQuotaEpochKey, redisQuotaEpochValue } from 'n8n-core';

const prefix='nrj8n:f58:';
describe('F58 real Redis distributed runtime quota',()=>{
	beforeAll(async()=>await testDb.init());
	afterAll(async()=>await testDb.terminate());
	it('shares actual rolling window across 50 independent Redis connections, priority and Retry-After; holds uncertain completions',async()=>{
		if(Container.get(DataSource).options.type!=='postgres')return;
		const url=process.env.NRJ8N_F58_REAL_REDIS;
		if(!url)throw Error('Required F58 real Redis service unavailable.');
		const redis=Array.from({length:50},()=>new Redis(url,{maxRetriesPerRequest:1,commandTimeout:5000}));
		const namespace='f58-'+randomUUID().slice(0,12),epoch=randomBytes(16).toString('hex'),pepper=randomBytes(32),key=redisQuotaEpochKey(namespace);
		const rawKey='fixture-shared-api-key-not-for-storage';
		const shared={target:'stripe',origin:'https://api.stripe.test',identityMode:'api-key',revision:1,rps:10,maxConcurrency:50,maxQueued:100,startSlackMs:100,agePriorityMs:1000,maxWaitMs:30000};
		const priority={...shared,origin:'https://priority.test',target:'custom',maxConcurrency:1,rps:100,bindings:[{credentialRef:'high',groupId:'unused',priority:'high'},{credentialRef:'low',groupId:'unused',priority:'low'}]};
		const cooldown={...shared,origin:'https://cooldown.test',target:'openai',rps:10,maxConcurrency:10};
		const unknown={...shared,origin:'https://unknown.test',target:'custom',identityMode:'credential-group',maxConcurrency:1,maxWaitMs:500,bindings:[{credentialRef:'a',groupId:'same-account'},{credentialRef:'b',groupId:'same-account'}]};
		const config=JSON.stringify({namespace,epoch,policies:[shared,priority,cooldown,unknown]});
		const governors=redis.map(client=>new RedisRuntimeQuotaGovernor(config,pepper,async(script,keys,argv)=>await client.eval(script,keys.length,...keys,...argv)));
		try{
			await Promise.all(redis.map(async client=>await client.ping()));
			expect(await redis[0].set(key,redisQuotaEpochValue(epoch,pepper),'NX')).toBe('OK');
			// Each represents an independent worker/pod: same API key via bearer
			// and Basic username is one global quota, not 50 local limiters.
			const wrongPepper=new RedisRuntimeQuotaGovernor(config,randomBytes(32),async(script,keys,argv)=>await redis[0].eval(script,keys.length,...keys,...argv));
			await expect(wrongPepper.begin({origin:shared.origin,authorization:'Bearer '+rawKey})).rejects.toThrow('epoch_mismatch');
			const timestamps:number[]=[];
			let nextWorker=0;
			const uninstallNative=installOutboundQuotaGovernor({matches:origin=>governors[0].matches(origin),begin:async request=>await governors[nextWorker++%governors.length].begin(request)});
			try{
				const mockUpstream=nock(shared.origin).get('/native-fixture').times(50).reply(200,()=>{timestamps.push(performance.now());return {ok:true};});
				const client=Container.get(OutboundHttp).requests();
				const results=await Promise.all(governors.map(async(_governor,index)=>await client.request({url:shared.origin+'/native-fixture',...(index%2===0?{headers:{Authorization:'Bearer '+rawKey}}:{auth:{username:rawKey,password:''}})})));
				expect(results).toEqual(Array.from({length:50},()=>({ok:true})));
				expect(mockUpstream.isDone()).toBe(true);
				expect(nextWorker).toBe(50);
			}finally{uninstallNative();}
			timestamps.sort((a,b)=>a-b);
			expect(timestamps).toHaveLength(50);
			for(const time of timestamps)expect(timestamps.filter(t=>t>=time&&t<time+1000).length).toBeLessThanOrEqual(10);
			expect(timestamps[49]-timestamps[0]).toBeGreaterThanOrEqual(3900);
			const storedKeys=await redis[0].keys(prefix+'{'+namespace+'}:*');
			expect(storedKeys.every(k=>!k.includes(rawKey))).toBe(true);
			for(const k of storedKeys){const type=await redis[0].type(k);if(type==='hash')expect(JSON.stringify(await redis[0].hgetall(k))).not.toContain(rawKey);}
			// Priority queue does not reserve a second start while one real slot
			// is occupied. A high-priority arrival beats a younger low head.
			const credential='priority-key',first=await governors[0].begin({origin:priority.origin,authorization:'Bearer '+credential});
			if(!first)throw Error('First permit missing.');
			const order:string[]=[];
			const low=governors[1].begin({origin:priority.origin,credentialRef:'low',authorization:'Bearer '+credential}).then(async permit=>{if(!permit)throw Error('Low permit');order.push('low');await permit.complete(200,null);});
			await sleep(50);
			const high=governors[2].begin({origin:priority.origin,credentialRef:'high',authorization:'Bearer '+credential}).then(async permit=>{if(!permit)throw Error('High permit');order.push('high');await permit.complete(200,null);});
			await sleep(75);expect(order).toEqual([]);
			await first.complete(200,null);await Promise.all([low,high]);expect(order).toEqual(['high','low']);
			// Native hook path stores Retry-After before releasing the slot.
			const uninstall=installOutboundQuotaGovernor(governors[0]);
			try{
				const permit=await beginOutboundQuota(cooldown.origin,{Authorization:'Bearer cooldown-key'});
				if(!permit)throw Error('Cooldown permit missing.');
				await permit.observeHeaders(429,'1');
				const before=performance.now();
				await settleQuota(permit,429,{'retry-after':'1'},true);
				const next=await governors[3].begin({origin:cooldown.origin,authorization:'Bearer cooldown-key'});
				if(!next)throw Error('Post-cooldown permit missing.');
				expect(performance.now()-before).toBeGreaterThanOrEqual(950);
				await next.complete(200,null);
				// Stable OAuth account binding, not rotating bearer, determines
				// the same concurrency group. A lost response retains its slot.
				const lost=await withOutboundQuotaCredential('a',async()=>await beginOutboundQuota(unknown.origin,{Authorization:'Bearer first-token'}));
				if(!lost)throw Error('Lost permit missing.');
				await lost.unknown();
				await expect(governors[4].begin({origin:unknown.origin,credentialRef:'b',authorization:'Bearer rotated-token'})).rejects.toThrow(/queue[_ ]timeout/);
				await expect(governors[4].begin({origin:unknown.origin,authorization:'Bearer rotated-token'})).rejects.toThrow('credential scope');
				await expect(governors[4].begin({origin:'http://api.stripe.test',authorization:'Bearer '+rawKey})).rejects.toThrow('origin not allowed');
			}finally{uninstall();}
			// Loss of an active/rolling-window data structure cannot silently reset limits.
			const rolling=storedKeys.find(k=>k.endsWith(':starts'));
			if(!rolling)throw Error('Missing rolling quota state.');
			await redis[0].del(rolling);
			await expect(governors[0].begin({origin:shared.origin,authorization:'Bearer '+rawKey})).rejects.toThrow('state_lost');
			// Loss of the deployment epoch is fail-closed, not a fresh bucket.
			await redis[0].del(key);
			await expect(governors[0].begin({origin:shared.origin,authorization:'Bearer '+rawKey})).rejects.toThrow('epoch_mismatch');
		}finally{
			nock.cleanAll();
			try{const keys=await redis[0].keys(prefix+'{'+namespace+'}:*');if(keys.length)await redis[0].del(...keys);}finally{for(const client of redis)client.disconnect();pepper.fill(0);}
		}
	},90000);
});
