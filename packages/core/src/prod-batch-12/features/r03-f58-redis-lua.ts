/** All thirteen keys share an operator namespace Redis Cluster hash tag. Redis TIME and a single atomic script are the admission authority.
 * Never expire consumed/unknown permits; only unsent reservations can reap. */
export const F58_REDIS_QUOTA_LUA = `
local state,starts,entries,active=KEYS[1],KEYS[2],KEYS[3],KEYS[4]
local op,id,revision,signature=ARGV[1],ARGV[2],tonumber(ARGV[3]),ARGV[4]
local rps,concurrency,maxQueued,slack,age,maxWait=tonumber(ARGV[5]),tonumber(ARGV[6]),tonumber(ARGV[7]),tonumber(ARGV[8]),tonumber(ARGV[9]),tonumber(ARGV[10])
local rank=tonumber(ARGV[11])
if redis.call('GET',KEYS[9])~=ARGV[16] then return {'epoch_mismatch',0} end
if redis.call('GET',KEYS[11])~=ARGV[18] then return {'config_mismatch',0} end
local pending=tonumber(redis.call('GET',KEYS[13]) or '-1')
local streamLength=redis.pcall('XLEN',KEYS[12])
if not pending or pending<0 or pending~=math.floor(pending) or type(streamLength)~='number' or pending~=streamLength then return {'audit_state_lost',0} end
local registered=redis.call('HEXISTS',KEYS[10],ARGV[17])
if registered==1 and redis.call('EXISTS',state)==0 then return {'state_lost',0} end
if registered==0 then
  for i=1,8 do if redis.call('EXISTS',KEYS[i])==1 then return {'state_lost',0} end end
end
if registered==1 then
  local activeCount=tonumber(redis.call('HGET',state,'activeCount') or '-1')
  local startCount=tonumber(redis.call('HGET',state,'startCount') or '-1')
  if activeCount~=redis.call('ZCARD',active) or startCount~=redis.call('ZCARD',starts) or not redis.call('HGET',state,'revision') then return {'state_lost',0} end
end
local server=redis.call('TIME')
local now=tonumber(server[1])*1000+math.floor(tonumber(server[2])/1000)
local prior=tonumber(redis.call('HGET',state,'revision') or '0')
local last=tonumber(redis.call('HGET',state,'last') or '0')
local function emitReceipt(kind,x,status)
  redis.call('XADD',KEYS[12],'*','group',ARGV[17],'permit',id,'kind',kind,'revision',string.format('%.0f',x.revision),'observedAt',string.format('%.0f',math.max(now,last)),'status',string.format('%.0f',status),'cooldownUntil',string.format('%.0f',tonumber(redis.call('HGET',state,'cooldown') or '0')))
  redis.call('INCR',KEYS[13])
end
local function entry(k)
  local x=redis.call('HGET',entries,k)
  if x then return cjson.decode(x) else return nil end
end
local function save(k,x)
  redis.call('HSET',entries,k,cjson.encode(x))
end
local function remove(k,x)
  if x.phase=='queued' then redis.call('ZREM',KEYS[5+x.rank],k) end
  if x.phase=='reserved' then redis.call('ZREM',active,k);redis.call('HSET',state,'activeCount',redis.call('ZCARD',active)) end
  redis.call('HDEL',entries,k)
end
local function cleanup()
  local old=redis.call('ZRANGEBYSCORE',active,'-inf',now-1,'LIMIT',0,256)
  for _,k in ipairs(old) do
    local x=entry(k)
    if x and x.phase=='reserved' and x.startBy<now then remove(k,x)
    elseif not x then redis.call('HSET',state,'manualHold',1);return false end
  end
  for r=0,3 do
    for i=1,256 do
      local k=redis.call('ZRANGE',KEYS[5+r],0,0)[1]
      if not k then break end
      local x=entry(k)
      if not x then redis.call('ZREM',KEYS[5+r],k)
      elseif x.phase~='queued' then redis.call('ZREM',KEYS[5+r],k)
      elseif x.deadline<now then remove(k,x)
      else break end
    end
  end
  return true
end
-- cleanup must succeed before admitting another request
local function observe429(x)
  if x.seen429 then return end
  x.seen429=true
  local n=redis.call('HINCRBY',state,'consecutive429',1)
  redis.call('HINCRBY',state,'observed429',1)
  local kind,requested,jitter=ARGV[12],tonumber(ARGV[13]) or 0,tonumber(ARGV[14]) or 0
  local effectiveNow=math.max(now,last)
  local untilMs=effectiveNow+math.min(60000,1000*2^math.min(n-1,6))+jitter
  if kind=='hold' then redis.call('HSET',state,'manualHold',1)
  elseif kind=='relative' then untilMs=math.max(untilMs,effectiveNow+requested)
  elseif kind=='absolute' then
    if requested-effectiveNow>2592000000 then redis.call('HSET',state,'manualHold',1)
    else untilMs=math.max(untilMs,requested) end
  end
  redis.call('HSET',state,'cooldown',math.max(untilMs,tonumber(redis.call('HGET',state,'cooldown') or '0')))
end
-- Known completion/cancellation of existing records must be possible even
-- after clock regression or config revision changes; no such path starts work.
if op=='finish' or op=='unknown' or op=='headers429' or op=='cancel' then
  local x=entry(id)
  if not x then if redis.call('ZSCORE',active,id) then return {'state_lost',0} end;return {'absent',0} end
  if op=='cancel' then
    if x.phase=='queued' or x.phase=='reserved' then remove(id,x);return {'cancelled',0} end
    return {'held_unknown',0}
  end
  if x.phase~='consumed' and x.phase~='unknown' then return {'not_consumed',0} end
  if op=='headers429' then
    local already=x.seen429
    observe429(x);save(id,x)
    if not already then emitReceipt('headers429',x,429) end
    return {'observed',0}
  end
  if op=='unknown' then
    if x.phase~='unknown' then
      redis.call('HINCRBY',state,'unknownCount',1)
      x.phase='unknown';save(id,x);emitReceipt('unknown',x,0)
    end
    return {'held_unknown',0}
  end
  local status=tonumber(ARGV[15])
  if not status or status<100 or status>599 then return {'invalid_receipt',0} end
  if status==429 then observe429(x)
  elseif not x.seen429 and now>=tonumber(redis.call('HGET',state,'cooldown') or '0') then redis.call('HSET',state,'consecutive429',0) end
  emitReceipt('completed',x,status)
  if x.phase=='unknown' then redis.call('HINCRBY',state,'unknownCount',-1) end
  redis.call('ZREM',active,id);redis.call('HDEL',entries,id);redis.call('HSET',state,'activeCount',redis.call('ZCARD',active))
  redis.call('HSET',state,'last',math.max(now,last))
  redis.call('HINCRBY',state,'completed',1)
  return {'completed',0}
end
-- Do not start new provider work if durable evidence is not being drained.
if pending>=100000 then return {'audit_backlog',0} end
if now<last then return {'clock_regression',math.min(last-now,60000)} end
if revision<prior or (revision==prior and redis.call('HGET',state,'signature')~=signature) then return {'stale_policy',0} end
if revision>prior then redis.call('HSET',state,'revision',revision,'signature',signature) end
if registered==0 then redis.call('HSET',KEYS[10],ARGV[17],1);redis.call('HSET',state,'activeCount',0,'startCount',0) end
redis.call('HSET',state,'last',now)
if not cleanup() then return {'state_lost',0} end
local x=entry(id)
if op=='consume' then
  if not x or x.phase~='reserved' then return {'not_reserved',0} end
  if x.startBy<now or x.revision~=revision or redis.call('HGET',state,'manualHold')=='1' or now<tonumber(redis.call('HGET',state,'cooldown') or '0') then
    remove(id,x);return {'expired_or_held',0}
  end
  x.phase='consumed';save(id,x)
  redis.call('ZADD',active,9007199254740991,id)
  emitReceipt('consumed',x,0)
  return {'consumed',x.startBy-now}
end
if op~='poll' then return {'invalid_operation',0} end
if redis.call('HGET',state,'manualHold')=='1' then return {'manual_hold',0} end
if x and x.phase=='reserved' then return {'reserved',math.max(0,x.startBy-now)} end
if x and x.phase~='queued' then return {'not_queued',0} end
if not x then
  local queued=0
  for r=0,3 do queued=queued+redis.call('ZCARD',KEYS[5+r]) end
  if queued>=maxQueued then return {'queue_full',0} end
  local seq=redis.call('HINCRBY',state,'sequence',1)
  x={phase='queued',rank=rank,queuedAt=now,deadline=now+maxWait,seq=seq}
  save(id,x);redis.call('ZADD',KEYS[5+rank],seq,id)
end
if x.deadline<now then remove(id,x);return {'queue_timeout',0} end
local cooldown=tonumber(redis.call('HGET',state,'cooldown') or '0')
if now<cooldown then return {'wait',math.min(cooldown-now,500)} end
if redis.call('ZCARD',active)>=concurrency then return {'wait',50} end
redis.call('ZREMRANGEBYSCORE',starts,'-inf',now-1100)
redis.call('HSET',state,'startCount',redis.call('ZCARD',starts))
if redis.call('ZCARD',starts)>=rps then
  local oldest=redis.call('ZRANGE',starts,0,0,'WITHSCORES')
  return {'wait',math.max(1,math.min(500,tonumber(oldest[2])+1100-now))}
end
local winner,bestRank,bestSeq=nil,4,9007199254740991
for r=0,3 do
  local k=redis.call('ZRANGE',KEYS[5+r],0,0)[1]
  if k then
    local q=entry(k)
    if not q or q.phase~='queued' or q.deadline<now then return {'wait',10} end
    local effective=math.max(0,r-math.floor(math.max(0,now-q.queuedAt)/age))
    if effective<bestRank or (effective==bestRank and q.seq<bestSeq) then winner,bestRank,bestSeq=k,effective,q.seq end
  end
end
if winner~=id then return {'wait',50} end
if redis.call('ZREM',KEYS[5+x.rank],id)~=1 then return {'not_queued',0} end
x.phase='reserved';x.startBy=now+slack;x.revision=revision;save(id,x)
redis.call('ZADD',starts,now,id);redis.call('ZADD',active,x.startBy,id)
redis.call('HSET',state,'activeCount',redis.call('ZCARD',active),'startCount',redis.call('ZCARD',starts))
redis.call('HINCRBY',state,'admitted',1)
return {'reserved',slack}
`;
