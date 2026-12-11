import { currentUser } from "./auth";
import { evaluateSecurityEvent } from "./detections";
import { normalizeEventTimestamp, normalizeIpAddress } from "./normalization.mjs";
import { WINDOWS_ARCHIVE_EVENT_FILTER_SQL } from "./eventFilters.mjs";
import { decodeEventBatch, encodeEventBatches } from "./eventBatch.mjs";
import { eventRetryDelay } from "./orchestration.mjs";
import { shouldIngestWazuhArchiveEvent } from "./archiveFilters.mjs";

export type NormalizedSecurityEvent = {
  organizationId: string; collectorId: string | null; eventId: string; dedupKey: string;
  source: string; eventType: string; severity: "critical"|"high"|"medium"|"low"|"info"|"unknown";
  observedAt: string; receivedAt: string; host: string|null; sourceIp: string|null;
  destinationIp: string|null; username: string|null; message: string;
  normalized: Record<string,unknown>; raw: Record<string,unknown>;
};
type CompressedEventBatch = { kind:"sentinelx.event_batch.v1"; encoding:"gzip+base64"; count:number; payload:string };
export type EventQueueMessage = NormalizedSecurityEvent | CompressedEventBatch | { kind:"sentinelx.event_batch.v1"; events:NormalizedSecurityEvent[] };
type EventEnv = { DB:D1Database; EVENTS_QUEUE:Queue<EventQueueMessage>; AP_BRIDGE_KEY:string; ALLOWED_ORIGIN:string };
type CollectorRow = { id:string; org_id:string; is_paused:number };
const json=(body:unknown,status=200)=>new Response(JSON.stringify(body),{status,headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}});
const enc=new TextEncoder();
const b64=(b:Uint8Array)=>btoa(String.fromCharCode(...b)).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/g,"");
async function hash(v:string){return b64(new Uint8Array(await crypto.subtle.digest("SHA-256",enc.encode(v))));}
function str(v:unknown,max=4000):string{return typeof v==="string"?v.trim().slice(0,max):v==null?"":String(v).slice(0,max);}
function scrub(v:unknown,depth=0):unknown{
 if(depth>8)return "[depth-limited]";
 if(Array.isArray(v))return v.slice(0,100).map(x=>scrub(x,depth+1));
 if(!v||typeof v!=="object")return typeof v==="string"?v.slice(0,4000):v;
 const out:Record<string,unknown>={};
 for(const [k,x] of Object.entries(v as Record<string,unknown>).slice(0,100)){
  if(/(password|secret|token|api.?key|authorization|cookie|private.?key|credential)/i.test(k))continue;
  out[k.slice(0,100)]=scrub(x,depth+1);
 }
 return out;
}
function severity(v:unknown):NormalizedSecurityEvent["severity"]{
 const s=str(v,24).toLowerCase();
 if(["critical","fatal","emergency"].includes(s))return "critical";
 if(["high","error","alert"].includes(s))return "high";
 if(["medium","warning","warn"].includes(s))return "medium";
 if(s==="low")return "low";
 if(["info","informational","notice"].includes(s))return "info";
 return "unknown";
}
async function normalize(org:string,collectorId:string|null,source:string,value:unknown):Promise<NormalizedSecurityEvent>{
 if(!value||typeof value!=="object"||Array.isArray(value))throw new Error("Each event must be a JSON object.");
 const outer=value as Record<string,unknown>;
 const nested=outer.payload&&typeof outer.payload==="object"&&!Array.isArray(outer.payload)?outer.payload as Record<string,unknown>:{};
 // Accept both flat collector events and the legacy { payload: {...} } envelope.
 const e={...outer,...nested};
 const raw=scrub(outer) as Record<string,unknown>;
 const eventData=e.eventData??e.event_data??e.EventData??{};
 const eventDetails=eventData&&typeof eventData==="object"?eventData as Record<string,unknown>:{};
 const wazuhData=eventDetails.data&&typeof eventDetails.data==="object"?eventDetails.data as Record<string,unknown>:{};
 const wazuhAgent=eventDetails.agent&&typeof eventDetails.agent==="object"?eventDetails.agent as Record<string,unknown>:{};
 const observedValue=e.observedAt??outer.observedAt??e.timestamp??e.timeCreated??outer.timestamp??e["@timestamp"];
 const normalizedTime=normalizeEventTimestamp(observedValue);
 const observedAt=normalizedTime.iso;
 const rule=(e.rule??eventDetails.rule)&&typeof (e.rule??eventDetails.rule)==="object"?(e.rule??eventDetails.rule) as Record<string,unknown>:{};
 const user=e.user&&typeof e.user==="object"?(e.user as Record<string,unknown>).name:e.user;
 const eventId=str(e.eventId??outer.eventId??e.id??e._id,180)||await hash(source+":"+observedAt+":"+JSON.stringify(raw));
 const dedupKey=await hash(org+":"+source+":"+eventId);
 const host=e.host&&typeof e.host==="object"?(e.host as Record<string,unknown>).name:e.host??wazuhAgent.name??wazuhAgent.id;
 const eventType=str(e.eventType??e.event_type??e.type??rule.description??e.category??"security_event",120);
 const eventNumber=str(eventDetails.EventID??eventDetails.event_id??e.eventCode??e.event_code,12);
 const severityValue=e.severity??e.level??e.risk??(eventNumber==="1102"||eventNumber==="4697"?"high":eventNumber==="4625"?"medium":"info");
 const sev=severity(severityValue);
 // Windows Security fields often arrive nested in EventData. For 4625, group
 // by the attempted target account, not the subject/service account.
 const targetUser=eventDetails.TargetUserName??eventDetails.targetUserName??e.TargetUserName??e.targetUserName;
 const subjectUser=eventDetails.SubjectUserName??e.SubjectUserName;
 const usernameValue=eventNumber==="4625" ? targetUser : targetUser??e.username??user??subjectUser??wazuhData.dstuser??wazuhData.srcuser??wazuhData.user;
 const usernameText=str(usernameValue,255);
 const username=usernameText&&usernameText!=="-"&&usernameText.toLowerCase()!=="n/a"?usernameText:null;
 const sourceIpValue=e.sourceIp??e.srcIp??e.src_ip??e.source_ip??e.ipAddress??e.IpAddress??eventDetails.IpAddress??eventDetails.SourceAddress??wazuhData.srcip??wazuhData.src_ip??wazuhData.source_ip;
 const srcIp=normalizeIpAddress(sourceIpValue);
 const sourceIpText=str(sourceIpValue,80);
 const sourceIpStatus=sourceIpValue===null||sourceIpValue===undefined||!sourceIpText||["-","unknown","n/a","null"].includes(sourceIpText.toLowerCase())?"missing":srcIp?"valid":"invalid";
 const destinationIpValue=e.destinationIp??e.dstIp??e.dest_ip??e.destination_ip??e.DestinationIp??eventDetails.DestinationIp??wazuhData.dstip??wazuhData.dst_ip??wazuhData.destination_ip;
 const dstIp=normalizeIpAddress(destinationIpValue);
 const destinationIpText=str(destinationIpValue,80);
 const destinationIpStatus=destinationIpValue===null||destinationIpValue===undefined||!destinationIpText||["-","unknown","n/a","null"].includes(destinationIpText.toLowerCase())?"missing":dstIp?"valid":"invalid";
 const details=eventData&&typeof eventData==="object"?Object.entries(eventData as Record<string,unknown>).slice(0,24).map(([k,v])=>k+"="+str(v,180)).join(" "):"";
 const message=str(e.message??e.description??e.summary??[eventType,details].filter(Boolean).join(" | "),4000);
 const normalized:Record<string,unknown>={schemaVersion:"1.2",source,eventId,eventType,eventCode:eventNumber||null,severity:sev,observedAt,observedAtSource:normalizedTime.source,sourceIpStatus,destinationIpStatus,host:str(host,255)||null,sourceIp:srcIp,destinationIp:dstIp,username,message,sourceIntegration:str(e.sourceIntegration??e.source_integration??source,160),dataOrigin:str(e.dataOrigin??e.data_origin??"UNVERIFIED",40),eventData:scrub(eventData)};
 return {organizationId:org,collectorId,eventId,dedupKey,source,eventType,severity:sev,observedAt,receivedAt:new Date().toISOString(),host:normalized.host as string|null,sourceIp:srcIp,destinationIp:dstIp,username,message,normalized,raw};
}
async function collector(req:Request,env:EventEnv,header="Authorization"):Promise<CollectorRow|null>{
 const h=req.headers.get(header)||"",token=header==="Authorization"?(h.startsWith("Bearer ")?h.slice(7):""):h;
 if(token.length<40||token.length>256)return null;
 return env.DB.prepare("SELECT id,org_id,is_paused FROM host_collectors WHERE token_hash=? AND revoked_at IS NULL").bind(await hash(token)).first<CollectorRow>();
}
async function enqueue(env:EventEnv,org:string,cid:string|null,source:string,events:unknown[]){
 if(!env.EVENTS_QUEUE)throw new Error("Event queue binding is unavailable.");
 if(!Array.isArray(events)||events.length<1||events.length>100)throw new Error("Provide between 1 and 100 events.");
 const normalized=await Promise.all(events.map(body=>normalize(org,cid,source,body)));
 const messages=await encodeEventBatches(normalized);
 await env.EVENTS_QUEUE.sendBatch(messages.map(body=>({body})));
 return normalized.length;
}
async function collectorIngest(req:Request,env:EventEnv){
 const c=await collector(req,env);if(!c)return json({error:"Invalid or revoked collector token."},401);
 if(c.is_paused)return json({error:"Collector is paused."},423);
 const raw=await req.text();if(raw.length>524288)return json({error:"Event batch exceeds 512 KB."},413);
 let body:Record<string,unknown>;try{body=JSON.parse(raw) as Record<string,unknown>;}catch{return json({error:"Invalid JSON."},400);}
 const source=str(body.integrationId??body.source,64).toLowerCase();
 if(!/^[a-z0-9_-]{2,64}$/.test(source))return json({error:"A valid integrationId/source is required."},400);
 try{
  const incoming=Array.isArray(body.events)?body.events:[];
  // Wazuh alerts are always retained. For the raw archive, retain security-relevant
  // Windows/Sysmon and Linux authentication/audit events; discard routine OS noise
  // before it consumes Queue and D1 Free-tier capacity.
  const events=source==="wazuh"?incoming.filter(shouldIngestWazuhArchiveEvent):incoming;
  const filtered=incoming.length-events.length;
  const accepted=events.length?await enqueue(env,c.org_id,c.id,source,events):0;
  await env.DB.prepare("UPDATE host_collectors SET last_seen_at=? WHERE id=? AND org_id=?").bind(new Date().toISOString(),c.id,c.org_id).run();
  return json({accepted,filtered,delivery:"queued",organizationScoped:true},202);
 }catch(e){return json({error:e instanceof Error?e.message:"Could not queue events."},400);}
}
async function webhookIngest(req:Request,env:EventEnv){
 const bridgeKey=req.headers.get("X-SentinelX-Bridge-Key")||req.headers.get("X-SentinelX-Key")||"";
 if(!env.AP_BRIDGE_KEY||bridgeKey!==env.AP_BRIDGE_KEY)return json({error:"Invalid bridge authentication."},401);
 const c=await collector(req,env,"X-SentinelX-Org-Key");if(!c)return json({error:"A valid organization collector token is required."},401);
 if(c.is_paused)return json({error:"Collector is paused."},423);
 const raw=await req.text();if(raw.length>524288)return json({error:"Event batch exceeds 512 KB."},413);
 let body:Record<string,unknown>;try{body=JSON.parse(raw) as Record<string,unknown>;}catch{return json({error:"Invalid JSON."},400);}
 const source=str(body.integrationId??body.source??"activepieces",64).toLowerCase();
 if(!/^[a-z0-9_-]{2,64}$/.test(source))return json({error:"A valid source is required."},400);
 const incoming=Array.isArray(body.events)?body.events:body.event?[body.event]:[];
 const items=source==="wazuh"?incoming.filter(shouldIngestWazuhArchiveEvent):incoming;
 const filtered=incoming.length-items.length;
 try{return json({accepted:items.length?await enqueue(env,c.org_id,c.id,source,items):0,filtered,delivery:"queued",organizationScoped:true},202);}
 catch(e){return json({error:e instanceof Error?e.message:"Could not queue events."},400);}
}
export async function handleEventRoute(req:Request,env:EventEnv,path:string):Promise<Response|null>{
 if(path==="/api/collector/events"&&req.method==="POST")return collectorIngest(req,env);
 if(path==="/api/events/ingest"&&req.method==="POST")return webhookIngest(req,env);
 if(path==="/api/events/summary"&&req.method==="GET"){
  const actor=await currentUser(req,env as Parameters<typeof currentUser>[1]);if(!actor)return json({error:"Authentication required."},401);
  const params=new URL(req.url).searchParams;
  const range=(params.get("range")||"24h").toLowerCase();
  const source=str(params.get("source"),64).toLowerCase();
  const config=range==="24h"?{format:"%Y-%m-%d %H:00",modifier:"-24 hours"}:range==="7d"?{format:"%Y-%m-%d",modifier:"-7 days"}:range==="30d"?{format:"%Y-%m-%d",modifier:"-30 days"}:null;
  if(!config)return json({error:"range must be 24h, 7d or 30d."},400);
  const rows=await env.DB.prepare("SELECT strftime(?,received_at) AS bucket,severity,COUNT(*) AS total FROM security_events WHERE org_id=? AND julianday(received_at)>=julianday('now',?) AND (?='' OR lower(source)=?) GROUP BY bucket,severity ORDER BY bucket")
   .bind(config.format,actor.organization_id,config.modifier,source,source).all<{bucket:string;severity:string;total:number}>();
  const buckets=new Map<string,Record<string,number>>();
  for(const row of rows.results){if(!row.bucket)continue;const item=buckets.get(row.bucket)||{critical:0,high:0,medium:0,low:0,info:0};const key=["critical","high","medium","low","info"].includes(row.severity)?row.severity:"info";item[key]+=Number(row.total||0);buckets.set(row.bucket,item);}
  const data=[...buckets.entries()].map(([label,counts])=>({label,...counts}));
  return json({data,range,source:source||"all"});
 }
 if(path==="/api/events"&&req.method==="GET"){
  const actor=await currentUser(req,env as Parameters<typeof currentUser>[1]);if(!actor)return json({error:"Authentication required."},401);
  const params=new URL(req.url).searchParams;
  const limit=Math.min(200,Math.max(1,Number(params.get("limit")||100)||100));
  const status=(params.get("status")||"active").toLowerCase();
  const source=str(params.get("source"),64).toLowerCase();
  if(!["active","archived","all"].includes(status))return json({error:"status must be active, archived or all."},400);
  const ageFilter=status==="active"?"julianday(received_at)>=julianday('now','-24 hours')":
   status==="archived"?"julianday(received_at)<julianday('now','-24 hours') AND julianday(received_at)>=julianday('now','-30 days')":
   "julianday(received_at)>=julianday('now','-30 days')";
  const windowsArchive=WINDOWS_ARCHIVE_EVENT_FILTER_SQL;
  const rows=await env.DB.prepare("SELECT event_id,source,event_type,severity,observed_at,received_at,host,source_ip,destination_ip,username,message,normalized_json FROM security_events WHERE org_id=? AND ("+ageFilter+") AND (?='all' OR (?='windows' AND (lower(source) IN ('windows_security','sysmon') OR (lower(source)='wazuh' AND "+windowsArchive+"))) OR (?='wazuh_windows' AND lower(source)='wazuh' AND "+windowsArchive+") OR lower(source)=?) ORDER BY received_at DESC LIMIT ?")
   .bind(actor.organization_id,source,source,source,source,limit).all<Record<string,unknown>>();
  return json({data:rows.results.map(r=>{let normalized:unknown={};try{normalized=JSON.parse(String(r.normalized_json));}catch{}return {...r,normalized};}),retention:{view:status,activeHours:24,totalDays:30,source:source||"all"}});
 }
 return null;
}
async function processQueuedEvent(env:EventEnv,e:NormalizedSecurityEvent,maxDetectionAttempts:number):Promise<"done"|"retry">{
 if(!e?.organizationId||!e.dedupKey||!e.eventId||!e.source)throw new Error("Malformed queued event.");
 await env.DB.prepare("INSERT INTO security_events(id,org_id,event_id,dedup_key,source,collector_id,event_type,severity,observed_at,received_at,host,source_ip,destination_ip,username,message,normalized_json,raw_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(org_id,dedup_key) DO NOTHING")
  .bind(crypto.randomUUID(),e.organizationId,e.eventId,e.dedupKey,e.source,e.collectorId,e.eventType,e.severity,e.observedAt,e.receivedAt,e.host,e.sourceIp,e.destinationIp,e.username,e.message,JSON.stringify(e.normalized),JSON.stringify(e.raw)).run();
 const row=await env.DB.prepare("SELECT id,detection_status,detection_attempts FROM security_events WHERE org_id=? AND dedup_key=?")
  .bind(e.organizationId,e.dedupKey).first<{id:string;detection_status:string;detection_attempts:number}>();
 if(!row)throw new Error("Persisted event could not be read back.");
 if(row.detection_status==="COMPLETED")return "done";
 const claimedAt=new Date().toISOString();
 const staleBefore=new Date(Date.now()-2*60_000).toISOString();
 const claimed=await env.DB.prepare(
  "UPDATE security_events SET detection_status='PROCESSING',detection_attempts=detection_attempts+1,detection_started_at=?,detection_last_error=NULL " +
  "WHERE id=? AND org_id=? AND detection_attempts<? AND (detection_status='PENDING' OR detection_status='FAILED' OR (detection_status='PROCESSING' AND (detection_started_at IS NULL OR detection_started_at<?)))"
 ).bind(claimedAt,row.id,e.organizationId,maxDetectionAttempts,staleBefore).run();
 if((claimed.meta?.changes??0)!==1){
  const latest=await env.DB.prepare("SELECT detection_status,detection_attempts,detection_started_at FROM security_events WHERE id=? AND org_id=?")
   .bind(row.id,e.organizationId).first<{detection_status:string;detection_attempts:number;detection_started_at:string|null}>();
  if(latest?.detection_status==="COMPLETED")return "done";
  const attemptsExhausted=(latest?.detection_attempts??0)>=maxDetectionAttempts;
  if(latest?.detection_status==="PROCESSING"){
   const startedAt=Date.parse(latest.detection_started_at??"");
   const stale=!Number.isFinite(startedAt)||startedAt<Date.now()-2*60_000;
   if(attemptsExhausted&&stale){
    await env.DB.prepare("UPDATE security_events SET detection_status='FAILED',detection_started_at=NULL,detection_last_error=? WHERE id=? AND org_id=? AND detection_status='PROCESSING'")
     .bind("Detection retry budget exhausted after a stale processing lease.",row.id,e.organizationId).run();
    throw new Error("Detection retry budget exhausted; message will be sent to the configured dead-letter queue.");
   }
   return "retry";
  }
  if(attemptsExhausted){
   await env.DB.prepare("UPDATE security_events SET detection_status='FAILED',detection_started_at=NULL,detection_last_error=? WHERE id=? AND org_id=? AND detection_status<>'COMPLETED'")
    .bind("Detection retry budget exhausted.",row.id,e.organizationId).run();
   throw new Error("Detection retry budget exhausted; message will be sent to the configured dead-letter queue.");
  }
  return "retry";
 }
 try{
  await evaluateSecurityEvent(env,row.id);
  await env.DB.prepare("UPDATE security_events SET detection_status='COMPLETED',detection_processed_at=?,detection_started_at=NULL,detection_last_error=NULL WHERE id=? AND org_id=? AND detection_status='PROCESSING'")
   .bind(new Date().toISOString(),row.id,e.organizationId).run();
  return "done";
 }catch(error){
  const detail=error instanceof Error?error.message.slice(0,500):"Detection processing failed.";
  await env.DB.prepare("UPDATE security_events SET detection_status='FAILED',detection_started_at=NULL,detection_last_error=? WHERE id=? AND org_id=? AND detection_status='PROCESSING'")
   .bind(detail,row.id,e.organizationId).run();
  throw error;
 }
}

export async function consumeEventBatch(batch:MessageBatch<EventQueueMessage>,env:EventEnv):Promise<void>{
 const maxDetectionAttempts=5;
 for(const message of batch.messages){
  let shouldRetry=false;
  try{
   const events=await decodeEventBatch(message.body) as NormalizedSecurityEvent[];
   if(!Array.isArray(events)||events.length<1||events.length>100)throw new Error("Queued event batch must contain between 1 and 100 events.");
   let filteredArchiveEvents=0;
   for(const event of events){
    if(event?.source==="wazuh"&&!shouldIngestWazuhArchiveEvent(event.normalized)){
     filteredArchiveEvents++;
     continue;
    }
    try{
     const result=await processQueuedEvent(env,event,maxDetectionAttempts);
     if(result==="retry")shouldRetry=true;
    }catch(error){
     shouldRetry=true;
     console.error("SentinelX event pipeline event failed",{eventId:event?.eventId,error:error instanceof Error?error.message:String(error)});
    }
   }
   if(filteredArchiveEvents)console.log("SentinelX filtered legacy Wazuh archive noise",{messageId:message.id,filtered:filteredArchiveEvents});
  }catch(error){
   shouldRetry=true;
   console.error("SentinelX event pipeline batch failed",{messageId:message.id,attempts:message.attempts,error:error instanceof Error?error.message:String(error)});
  }
  if(shouldRetry)message.retry({delaySeconds:eventRetryDelay(message.attempts)});
  else message.ack();
 }
}

/**
 * Recover D1 events whose queue delivery was interrupted or moved to the DLQ.
 * The operation is bounded per tenant and reuses the same idempotent detection
 * lease used by the Queue consumer. It never deletes or changes the Queue/DLQ.
 */
export async function runScheduledEventRecovery(env: EventEnv): Promise<void> {
 const maxDetectionAttempts=5;
 const staleBefore=new Date(Date.now()-2*60_000).toISOString();
 const organizations=await env.DB.prepare(
  "SELECT DISTINCT org_id FROM security_events WHERE detection_attempts<? AND (" +
  "detection_status IN ('PENDING','FAILED') OR " +
  "(detection_status='PROCESSING' AND (detection_started_at IS NULL OR detection_started_at<?))) " +
  "ORDER BY org_id LIMIT 100"
 ).bind(maxDetectionAttempts,staleBefore).all<{org_id:string}>();
 let recovered=0,failed=0,examined=0,remaining=20;
 const perTenantLimit=organizations.results.length>1?5:20;
 for(const organization of organizations.results){
  if(remaining<=0)break;
  const rows=await env.DB.prepare(
   "SELECT id,org_id,event_id,dedup_key,source,collector_id,event_type,severity,observed_at,received_at,host,source_ip,destination_ip,username,message,normalized_json,raw_json " +
   "FROM security_events WHERE org_id=? AND detection_attempts<? AND (" +
   "detection_status IN ('PENDING','FAILED') OR " +
   "(detection_status='PROCESSING' AND (detection_started_at IS NULL OR detection_started_at<?))) " +
   "ORDER BY received_at ASC LIMIT ?"
  ).bind(organization.org_id,maxDetectionAttempts,staleBefore,Math.min(perTenantLimit,remaining)).all<{
   id:string;org_id:string;event_id:string;dedup_key:string;source:string;collector_id:string|null;
   event_type:string;severity:NormalizedSecurityEvent["severity"];observed_at:string;received_at:string;
   host:string|null;source_ip:string|null;destination_ip:string|null;username:string|null;message:string;
   normalized_json:string;raw_json:string;
  }>();
  remaining-=rows.results.length;
  for(const row of rows.results){
   examined++;
   let normalized:Record<string,unknown>,raw:Record<string,unknown>;
   try{
    normalized=JSON.parse(row.normalized_json) as Record<string,unknown>;
    raw=JSON.parse(row.raw_json) as Record<string,unknown>;
   }catch{
    await env.DB.prepare(
     "UPDATE security_events SET detection_status='FAILED',detection_attempts=5,detection_started_at=NULL,detection_last_error=? WHERE id=? AND org_id=? AND detection_status<>'COMPLETED'"
    ).bind("Scheduled recovery could not parse the persisted event payload.",row.id,row.org_id).run();
    failed++;
    continue;
   }
   const event:NormalizedSecurityEvent={
    organizationId:row.org_id,collectorId:row.collector_id,eventId:row.event_id,dedupKey:row.dedup_key,
    source:row.source,eventType:row.event_type,severity:row.severity,observedAt:row.observed_at,
    receivedAt:row.received_at,host:row.host,sourceIp:row.source_ip,destinationIp:row.destination_ip,
    username:row.username,message:row.message,normalized,raw
   };
   try{
    const result=await processQueuedEvent(env,event,maxDetectionAttempts);
    if(result==="done")recovered++;
   }catch{
    failed++;
   }
  }
 }
 if(examined)console.log("SentinelX scheduled event recovery completed",{examined,recovered,failed});
}

/** Daily retention: keep events for 30 days; the API exposes the first 24h as active and the remainder as archived. */
export async function runScheduledRetention(env: EventEnv): Promise<void> {
 const results = await env.DB.batch([
  env.DB.prepare("DELETE FROM security_events WHERE julianday(received_at)<julianday('now','-30 days')"),
  env.DB.prepare("DELETE FROM security_incidents WHERE julianday(last_seen)<julianday('now','-30 days') AND NOT EXISTS (SELECT 1 FROM incident_events ie JOIN security_events e ON e.id=ie.event_row_id WHERE ie.org_id=security_incidents.org_id AND ie.incident_id=security_incidents.id AND julianday(e.received_at)>=julianday('now','-30 days'))"),
  env.DB.prepare("DELETE FROM security_incidents WHERE NOT EXISTS (SELECT 1 FROM incident_events ie JOIN security_events e ON e.id=ie.event_row_id WHERE ie.org_id=security_incidents.org_id AND ie.incident_id=security_incidents.id)")
 ]);
 console.log("SentinelX retention cleanup completed", { statements: results.length });
}
