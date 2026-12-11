import { currentUser } from "./auth";
import { isPublicIpAddress, normalizeIpAddress } from "./normalization.mjs";
import { calculateIncidentRisk } from "./riskScoring.mjs";
import { buildCorrelationAssessment } from "./correlationAssessment.mjs";
import { AUTH_FAILURE_EVENT_FILTER_SQL, AUTH_SUCCESS_EVENT_FILTER_SQL, authenticationWindowBounds, isAuthenticationFailureEvent, isAuthenticationSuccessEvent, isPrivilegedGroupName, passwordSprayFinding } from "./detectionRules.mjs";
import { buildRuleFeedbackMetric, normalizeFeedbackDisposition } from "./feedbackMetrics.mjs";

type Severity = "critical"|"high"|"medium"|"low"|"info";
type Env = { DB:D1Database };
type Actor = { id:string; organization_id:string; role:string };
type EventRow = { id:string; org_id:string; event_id:string; source:string; event_type:string; severity:string; observed_at:string; host:string|null; source_ip:string|null; destination_ip:string|null; username:string|null; message:string; normalized_json:string; raw_json:string };
type Rule = { id:string; rule_key:string; title:string; description:string; severity:Severity; confidence:number; rule_type:string; sigma_yaml:string|null; definition_json:string; mitre_json:string };
const json=(v:unknown,s=200)=>new Response(JSON.stringify(v),{status:s,headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}});
const uuid=()=>crypto.randomUUID();
const enc=new TextEncoder();
const hash=async(v:string)=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",enc.encode(v)))).map(x=>x.toString(16).padStart(2,"0")).join("");
const parse=(s:string)=>{try{return JSON.parse(s);}catch{return {};}};
const safe=(v:unknown)=>typeof v==="string"?v.slice(0,4000):v==null?"":String(v).slice(0,4000);
const AUTH_FAILURE_EVENT_FILTER=AUTH_FAILURE_EVENT_FILTER_SQL;
const AUTH_SUCCESS_EVENT_FILTER=AUTH_SUCCESS_EVENT_FILTER_SQL;
function severityRank(s:string){return ({info:1,low:2,medium:3,high:4,critical:5} as Record<string,number>)[s]||1;}
function worst(a:Severity,b:Severity):Severity{return severityRank(a)>=severityRank(b)?a:b;}
function flatten(obj:unknown,prefix="",out:Record<string,unknown>={}):Record<string,unknown>{
 if(!obj||typeof obj!=="object"||Array.isArray(obj))return out;
 for(const [k,v] of Object.entries(obj as Record<string,unknown>)){const key=prefix?prefix+"."+k:k;out[key]=v;if(v&&typeof v==="object"&&!Array.isArray(v))flatten(v,key,out);}
 return out;
}
function matchValue(actual:unknown,expected:unknown):boolean{
 if(Array.isArray(expected))return expected.some(x=>matchValue(actual,x));
 if(expected&&typeof expected==="object"){const ops=expected as Record<string,unknown>;return Object.entries(ops).every(([op,val])=>{const a=String(actual??"").toLowerCase(),b=String(val??"").toLowerCase();if(op==="contains")return a.includes(b);if(op==="startswith")return a.startsWith(b);if(op==="endswith")return a.endsWith(b);if(op==="re")try{return new RegExp(String(val),"i").test(a);}catch{return false;}if(op==="all")return Array.isArray(val)&&val.every(x=>matchValue(actual,x));return false;});}
 return String(actual??"").toLowerCase()===String(expected??"").toLowerCase();
}
function sigmaSelection(yaml:string,event:Record<string,unknown>):boolean{
 const lines=yaml.split(/\r?\n/);let inDetection=false,section="",selection:Record<string,Record<string,unknown>>={},condition="";
 for(const raw of lines){const line=raw.replace(/\s+#.*$/,"");if(!line.trim())continue;
  if(/^detection:\s*$/.test(line)){inDetection=true;continue;}if(!inDetection)continue;
  const top=line.match(/^  ([A-Za-z0-9_* -]+):\s*(.*)$/);
  if(top){section=top[1].trim();if(section==="condition"){condition=top[2].trim().replace(/^['"]|['"]$/g,"");continue;}selection[section]=selection[section]||{};continue;}
  const field=line.match(/^    ([A-Za-z0-9_.| -]+):\s*(.*)$/);
  if(field&&section){const rawField=field[1],parts=rawField.split("|"),modifier=parts.length>1?parts[parts.length-1]:((rawField.match(/_(contains|startswith|endswith)$/)||[])[1]||""),baseField=parts.length>1?parts.slice(0,-1).join("|"):modifier?rawField.slice(0,rawField.lastIndexOf("_")):rawField,key=baseField.toLowerCase();const value=parseScalar(field[2]);selection[section][key]=modifier?{[modifier]:value}:value;continue;}
  const list=line.match(/^      -\s*(.*)$/);if(list&&section){const keys=Object.keys(selection[section]);const key=keys[keys.length-1];if(key)selection[section][key]=[...(Array.isArray(selection[section][key])?selection[section][key] as unknown[]:[selection[section][key]]),parseScalar(list[1])];}
 }
 const flat=flatten(event);const normalized:Record<string,unknown>={};for(const [k,v] of Object.entries(flat))normalized[k.toLowerCase()]=v;
 const names=Object.keys(selection);if(!names.length||!condition)return false;
 const evalSel=(n:string)=>Object.entries(selection[n]).every(([k,v])=>matchValue(normalized[k]??normalized[k.split(".").pop()||k],v));
 const cond=condition.toLowerCase().replace(/[()]/g," ").replace(/\s+/g," ").trim();
 if(cond==="all of them")return names.every(evalSel);
 if(cond==="1 of them")return names.some(evalSel);
 const wildcard=cond.match(/^(all|1) of ([a-z0-9_*]+)$/);if(wildcard){const matching=names.filter(n=>wildcard[2].endsWith("*")?n.startsWith(wildcard[2].slice(0,-1)):n===wildcard[2]);return wildcard[1]==="all"?matching.length>0&&matching.every(evalSel):matching.some(evalSel);}
 const clauses=cond.split(/\s+(and|or)\s+/);let value=evalSel(clauses[0]);for(let i=1;i<clauses.length;i+=2){const next=evalSel(clauses[i+1]);value=clauses[i]==="and"?(value&&next):(value||next);}return value;
}
function parseScalar(v:string):unknown{const s=v.trim();if((s.startsWith('"')&&s.endsWith('"'))||(s.startsWith("'")&&s.endsWith("'")))return s.slice(1,-1);if(s==="true")return true;if(s==="false")return false;if(s==="null")return null;if(s.startsWith("[")&&s.endsWith("]"))return s.slice(1,-1).split(",").map(x=>parseScalar(x));return s;}
function mitreFor(e:EventRow):Array<{id:string;name:string}>{
 const t=(e.event_type+" "+e.message).toLowerCase();const out:Array<{id:string;name:string}>=[];
 if(/failed.?login|authentication.?failure|4625/.test(t))out.push({id:"T1110",name:"Brute Force"});
 if(/successful.?login|4624|remote.?logon/.test(t))out.push({id:"T1078",name:"Valid Accounts"});
 if(/powershell|script.?interpreter|wscript|cscript/.test(t))out.push({id:"T1059",name:"Command and Scripting Interpreter"});
 if(/scheduled.?task|registry.?run|persistence|service.?install/.test(t))out.push({id:"T1053",name:"Scheduled Task/Job"});
 if(/dns|outbound|network.?connection|beacon/.test(t))out.push({id:"T1071",name:"Application Layer Protocol"});
 if(/audit_log_cleared|security_log_cleared|1102/.test(t))out.push({id:"T1070.001",name:"Clear Windows Event Logs"});
 if(/user_created|4720/.test(t))out.push({id:"T1136.001",name:"Create Account: Local Account"});
 if(/group_member_added|4728|4732/.test(t))out.push({id:"T1098",name:"Account Manipulation"});
 if(/service_installed|4697/.test(t))out.push({id:"T1543.003",name:"Windows Service"});
 return out;
}
function sigmaMitre(yaml:string):Array<{id:string;name:string}>{
 const ids=[...new Set((yaml.match(/attack\.t\d{4}(?:\.\d{3})?/gi)||[]).map(x=>x.split(".")[1].toUpperCase()))];
 const names:Record<string,string>={T1110:"Brute Force",T1078:"Valid Accounts",T1059:"Command and Scripting Interpreter",T1053:"Scheduled Task/Job",T1021:"Remote Services",T1071:"Application Layer Protocol",T1547:"Boot or Logon Autostart Execution"};
 return ids.slice(0,20).map(id=>({id,name:names[id]||"MITRE ATT&CK technique"}));
}
function deepField(value:unknown,names:string[]):unknown{
 const wanted=new Set(names.map(x=>x.toLowerCase().replace(/[^a-z0-9]/g,"")));
 const visit=(node:unknown):unknown=>{
  if(!node||typeof node!=="object")return undefined;
  for(const [key,val] of Object.entries(node as Record<string,unknown>)){if(wanted.has(key.toLowerCase().replace(/[^a-z0-9]/g,""))&&val!==null&&val!==undefined&&String(val)!=="")return val;}
  for(const val of Object.values(node as Record<string,unknown>)){const found=visit(val);if(found!==undefined)return found;}
  return undefined;
 }; return visit(value);
}
function windowsEventCode(e:EventRow,normalized:unknown,raw:unknown):string{
 const explicit=deepField(normalized,["eventID","eventCode","winEventID"])??deepField(raw,["eventID","eventCode","winEventID"]);
 if(explicit!==undefined&&/^\d{3,5}$/.test(String(explicit)))return String(explicit);
 const match=(e.event_type+" "+e.message).match(/(?:windows[_ -]?)?(?:event[_ -]?)?(4624|4625|4672|4697|4720|4728|4732|4756|5140|5145|5379|4798|1102|4104)\b/i);
 return match?.[1]||"";
}
function isRemoteAddress(value:unknown):boolean{
 const ip=String(value||"").trim().toLowerCase();
 return Boolean(ip&&ip!=="-"&&ip!=="unknown"&&ip!=="127.0.0.1"&&ip!=="::1"&&ip!=="::ffff:127.0.0.1"&&ip!=="0.0.0.0");
}
function incidentFingerprint(org:string,rule:string,e:EventRow){
 const observed=Date.parse(e.observed_at);
 const timeBucket=Number.isFinite(observed)?Math.floor(observed/(24*60*60*1000)):String(e.observed_at||"").slice(0,10);
 if(rule==="SX-AUTH-003")return [org,rule,(e.source_ip||"").toLowerCase(),timeBucket].join("|");
 const indicator=rule.startsWith("SX-NET")?(e.destination_ip||e.source_ip||""): (e.source_ip||"");
 const eventType=rule==="SX-WAZUH-001"?(e.event_type||"").toLowerCase():"";
 const normalized=parse(e.normalized_json);
 const wazuhRuleId=rule==="SX-WAZUH-001"?String(deepField(normalized,["ruleId","rule_id"])??""):"";
 return [org,rule,(e.host||"").toLowerCase(),(e.username||"").toLowerCase(),indicator.toLowerCase(),eventType,wazuhRuleId,timeBucket].join("|");
}
async function builtinMatches(db:D1Database,e:EventRow):Promise<Array<{key:string;title:string;description:string;severity:Severity;confidence:number;mitre:Array<{id:string;name:string}>}>>{
 const ev=parse(e.normalized_json) as Record<string,unknown>;const raw=parse(e.raw_json);const text=(e.event_type+" "+e.message).toLowerCase();const out=[];
 const eventCode=windowsEventCode(e,ev,raw);
 const authWindow=authenticationWindowBounds(e.observed_at);
 const windowStart=authWindow?.start??e.observed_at;
 const windowEnd=authWindow?.end??e.observed_at;
 const logonType=String(deepField(ev,["logonType","logon_type"])??deepField(raw,["logonType","logon_type"])??"");
 const processName=String(deepField(ev,["processName","process_name","image","processPath"])??deepField(raw,["processName","process_name","image","processPath"])??"");
 const remoteSourceIp=e.source_ip??deepField(ev,["ipAddress","sourceIp","srcIp"])??deepField(raw,["ipAddress","sourceIp","srcIp"]);
 const shareName=String(deepField(ev,["shareName","share_name","relativeTargetName"])??deepField(raw,["shareName","share_name","relativeTargetName"])??"");
 const targetGroup=String(deepField(ev,["TargetUserName","TargetGroupName","GroupName"])??deepField(raw,["TargetUserName","TargetGroupName","GroupName"])??"");
 const privilegedGroup=isPrivilegedGroupName(targetGroup);
 const systemAccount=/^(?:SYSTEM|NT AUTHORITY\\SYSTEM|(?:[^\\]+\\)?SYSTEM)$/i.test(String(e.username||"").trim());
 const servicesProcess=/services\.exe$/i.test(processName.replace(/\//g,"\\"));
 const benignServiceLogon=eventCode==="4624"&&logonType==="5"&&systemAccount&&servicesProcess;
 const noisyInventoryEvent=eventCode==="5379"||eventCode==="4798";
 const adminShare=/(?:ADMIN\$|[A-Z]\$|IPC\$)/i.test(shareName);
 const remoteNetworkLogon=eventCode==="4624"&&(logonType==="3"||logonType==="10")&&isRemoteAddress(remoteSourceIp);
 const remoteAdminShare=(eventCode==="5140"||eventCode==="5145")&&adminShare;
 const count=async(sql:string,...args:unknown[])=>{const r=await db.prepare(sql).bind(...args).first<{n:number}>();return Number(r?.n||0);};
 const sourceIp=String(e.source_ip||'').toLowerCase();const isLoopback=sourceIp==='127.0.0.1'||sourceIp==='::1'||sourceIp==='::ffff:127.0.0.1';const hasIdentity=Boolean(e.username||(e.source_ip&&!isLoopback));
 const isFailureEvent=isAuthenticationFailureEvent(e.event_type,e.message,eventCode);const isSuccessEvent=isAuthenticationSuccessEvent(e.event_type,e.message,eventCode);
 const failures=hasIdentity&&(isFailureEvent||isSuccessEvent)?await count("SELECT COUNT(*) n FROM security_events WHERE org_id=? AND host IS ? AND source_ip IS ? AND username IS ? AND observed_at>=? AND observed_at<=? AND "+AUTH_FAILURE_EVENT_FILTER+"",e.org_id,e.host,e.source_ip,e.username,windowStart,windowEnd):0;
 if(failures>=5&&isFailureEvent)out.push({key:"SX-AUTH-001",title:"Repeated Authentication Failures",description:`${failures} failed authentication events for the same user/source within 10 minutes.`,severity:"high" as Severity,confidence:88,mitre:[{id:"T1110",name:"Brute Force"}]});
 const success=hasIdentity&&isSuccessEvent?await count("SELECT COUNT(*) n FROM security_events WHERE org_id=? AND host IS ? AND source_ip IS ? AND username IS ? AND observed_at>=? AND observed_at<=? AND "+AUTH_SUCCESS_EVENT_FILTER+"",e.org_id,e.host,e.source_ip,e.username,windowStart,windowEnd):0;
 if(failures>=3&&success>0&&isSuccessEvent)out.push({key:"SX-AUTH-002",title:"Failed Logons Followed by Success",description:`${failures} failed logons followed by a successful logon for the same account/source within 10 minutes.`,severity:"critical",confidence:94,mitre:[{id:"T1110",name:"Brute Force"},{id:"T1078",name:"Valid Accounts"}]});
 const sprayAccounts=e.source_ip&&isFailureEvent?await count("SELECT COUNT(DISTINCT lower(trim(username))) n FROM security_events WHERE org_id=? AND source_ip IS ? AND username IS NOT NULL AND trim(username)<>'' AND observed_at>=? AND observed_at<=? AND "+AUTH_FAILURE_EVENT_FILTER+"",e.org_id,e.source_ip,windowStart,windowEnd):0;
 const sprayFinding=passwordSprayFinding(sprayAccounts);
 if(sprayFinding)out.push({key:"SX-AUTH-003",title:"Possible Password Spraying",description:`${sprayFinding.distinctAccountCount} distinct accounts received failed authentication attempts from the same source IP within 10 minutes.`,severity:sprayFinding.severity,confidence:sprayFinding.confidence,mitre:[{id:"T1110",name:"Brute Force"}]});
 if(/powershell|encodedcommand|wscript|cscript|mshta/.test(text))out.push({key:"SX-END-001",title:"Suspicious Script Interpreter Activity",description:"Script interpreter activity matched a high-risk execution pattern.",severity:"high",confidence:78,mitre:[{id:"T1059",name:"Command and Scripting Interpreter"}]});
 if(/runonce|currentversion\\run|scheduled.?task|service.?install/.test(text))out.push({key:"SX-END-002",title:"Persistence-Related Configuration Change",description:"Event indicates a persistence-related configuration change.",severity:"high",confidence:80,mitre:[{id:"T1053",name:"Scheduled Task/Job"}]});
 if(!benignServiceLogon&&!noisyInventoryEvent&&(remoteNetworkLogon||remoteAdminShare))out.push({key:"SX-END-003",title:"Unexpected Remote Service Logon",description:remoteNetworkLogon?("Windows network logon (type "+logonType+") from remote source "+String(remoteSourceIp)+"."):("Remote access to administrative share "+shareName+" recorded by Windows event "+eventCode+"."),severity:"high",confidence:remoteAdminShare?82:76,mitre:[{id:"T1021",name:"Remote Services"}]});
 if(/periodic|beacon|repeated outbound|regular outbound/.test(text))out.push({key:"SX-NET-001",title:"Potential Periodic Outbound Communication",description:"Network event matched a beacon-like or repeated outbound communication pattern.",severity:"medium",confidence:65,mitre:[{id:"T1071",name:"Application Layer Protocol"}]});
 if(/windows_audit_log_cleared|security_log_cleared|event.?log.?cleared|1102/.test(text))out.push({key:"SX-WIN-001",title:"Windows Security Audit Log Cleared",description:"Windows reported that the Security audit log was cleared. Validate whether this was an authorized administrative action.",severity:"high",confidence:92,mitre:[{id:"T1070.001",name:"Clear Windows Event Logs"}]});
 if(/windows_service_installed|service_installed|4697/.test(text))out.push({key:"SX-WIN-002",title:"Windows Service Installed",description:"A new Windows service was installed. Verify the service name, binary path and installer context.",severity:"high",confidence:82,mitre:[{id:"T1543.003",name:"Windows Service"}]});
 if(/windows_user_created|user_created|4720/.test(text))out.push({key:"SX-WIN-003",title:"Windows User Account Created",description:"A new local or domain user account was created. Verify the initiating account and authorization.",severity:"medium",confidence:78,mitre:[{id:"T1136.001",name:"Create Account: Local Account"}]});
 if(eventCode&&["4728","4732","4756"].includes(eventCode)&&privilegedGroup)out.push({key:"SX-WIN-005",title:"Privileged Group Membership Changed",description:`A member was added to the privileged group ${targetGroup}. Validate the initiating account, target member and approval record.`,severity:"high",confidence:91,mitre:[{id:"T1098",name:"Account Manipulation"}]});
 if(!privilegedGroup&&/windows_group_member_added|group_member_added|4728|4732|4756/.test(text))out.push({key:"SX-WIN-004",title:"Windows Security Group Membership Changed",description:"A user was added to a security-enabled group. Verify whether the membership change was approved.",severity:"medium",confidence:80,mitre:[{id:"T1098",name:"Account Manipulation"}]});
 // Wazuh has already applied its own detection rules. Surface medium/high/critical
 // findings as SentinelX incidents for analyst triage, without inventing a MITRE mapping.
 const wazuhSeverity=String(e.severity||"").toLowerCase();
 if(!benignServiceLogon&&!noisyInventoryEvent&&String(e.source||"").toLowerCase()==="wazuh"&&["medium","high","critical"].includes(wazuhSeverity)){
  const normalizedSeverity=wazuhSeverity as Severity;
  const confidence=wazuhSeverity==="critical"?92:wazuhSeverity==="high"?86:72;
  out.push({
   key:"SX-WAZUH-001",
   title:"Wazuh Security Alert Requiring Analyst Review",
   description:`Wazuh reported a ${wazuhSeverity} alert on ${e.host||"an unknown host"}: ${e.event_type||"security event"}. Review the original Wazuh rule, raw alert and surrounding telemetry before escalation.`,
   severity:normalizedSeverity,
   confidence,
   mitre:[]
  });
 }
 return out;
}
type IntelContext={level:string;summary:Array<Record<string,unknown>>};
async function loadThreatIntelContext(env:Env,e:EventRow):Promise<IntelContext>{
 const indicatorSet=new Set<string>();
 for(const value of [e.source_ip,e.destination_ip]){
  const ip=normalizeIpAddress(value);
  if(ip&&isPublicIpAddress(ip))indicatorSet.add(ip);
 }
 const indicators=Array.from(indicatorSet).slice(0,2);
 if(!indicators.length)return {level:"none",summary:[]};
 let intelRows:{results:Array<{source_record_id:string;payload_json:string}>};
 try{
  intelRows=await env.DB.prepare("SELECT source_record_id,payload_json FROM soc_records WHERE org_id=? AND entity_type='threat_intel_enrichment' AND source_table='indicator_cache' AND source_record_id IN ("+indicators.map(()=>"?").join(",")+")")
   .bind(e.org_id,...indicators).all<{source_record_id:string;payload_json:string}>();
 }catch{return {level:"none",summary:[]};}
 const levels:string[]=[];
 const summary:Array<Record<string,unknown>>=[];
 for(const row of intelRows.results){
  const payload=parse(row.payload_json) as Record<string,unknown>;
  const expiresAt=typeof payload.expiresAt==="string"?Date.parse(payload.expiresAt):Number.NaN;
  if(payload.status!=="complete"||!Number.isFinite(expiresAt)||expiresAt<=Date.now())continue;
  const providers=(payload.providers&&typeof payload.providers==="object"?payload.providers:{}) as Record<string,unknown>;
  const assessment=(providers.assessment&&typeof providers.assessment==="object"?providers.assessment:{}) as Record<string,unknown>;
  const level=String(assessment.level||"none");
  if(level!=="none")levels.push(level);
  const vt=(providers.virusTotal&&typeof providers.virusTotal==="object"?providers.virusTotal:{}) as Record<string,unknown>;
  const abuse=(providers.abuseIpDb&&typeof providers.abuseIpDb==="object"?providers.abuseIpDb:{}) as Record<string,unknown>;
  summary.push({indicator:row.source_record_id,level,enrichedAt:payload.enrichedAt,virusTotalStatus:vt.status,abuseIpDbStatus:abuse.status});
 }
 const level=levels.includes("high_risk_signal")?"high_risk_signal":levels.includes("suspicious_signal")?"suspicious_signal":levels.includes("no_strong_negative_signal")?"no_strong_negative_signal":"none";
 return {level,summary};
}
async function addFinding(env:Env,e:EventRow,rule:{key:string;title:string;description:string;severity:Severity;confidence:number;mitre:Array<{id:string;name:string}>},sourceRuleType="builtin",intelContext?:IntelContext){
 const key=incidentFingerprint(e.org_id,rule.key,e);const incidentId=uuid();const now=e.observed_at;
 const authWindow=authenticationWindowBounds(e.observed_at);
 const windowStart=authWindow?.start??e.observed_at;
 const windowEnd=authWindow?.end??e.observed_at;
 await env.DB.prepare("INSERT INTO security_incidents(id,org_id,incident_key,title,description,severity,confidence,first_seen,last_seen,event_count,host,username,source_ip,mitre_json,detection_json) VALUES(?,?,?,?,?,?,?,?,?,0,?,?,?, ?,?) ON CONFLICT(org_id,incident_key) DO UPDATE SET severity=CASE WHEN (CASE excluded.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END)>(CASE security_incidents.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END) THEN excluded.severity ELSE security_incidents.severity END,confidence=MAX(security_incidents.confidence,excluded.confidence),first_seen=MIN(security_incidents.first_seen,excluded.first_seen),last_seen=MAX(security_incidents.last_seen,excluded.last_seen),mitre_json=excluded.mitre_json,title=excluded.title,description=excluded.description,status='open',updated_at=CURRENT_TIMESTAMP")
 .bind(incidentId,e.org_id,key,rule.title,rule.description,rule.severity,rule.confidence,now,now,rule.key==="SX-AUTH-003"?null:e.host,rule.key==="SX-AUTH-003"?null:e.username,e.source_ip,JSON.stringify(rule.mitre),JSON.stringify({ruleKey:rule.key,ruleType:sourceRuleType})).run();
 const incident=await env.DB.prepare("SELECT id,severity,confidence FROM security_incidents WHERE org_id=? AND incident_key=?").bind(e.org_id,key).first<{id:string;severity:Severity;confidence:number}>();if(!incident)return;
 let related:EventRow[]=[e];
 if(rule.key==="SX-AUTH-003"){
  const rows=await env.DB.prepare("SELECT id,org_id,event_id,source,event_type,severity,observed_at,host,source_ip,destination_ip,username,message,normalized_json,raw_json FROM security_events WHERE org_id=? AND source_ip IS ? AND username IS NOT NULL AND observed_at>=? AND observed_at<=? AND "+AUTH_FAILURE_EVENT_FILTER+" ORDER BY observed_at LIMIT 100").bind(e.org_id,e.source_ip,windowStart,windowEnd).all<EventRow>();
  if(rows.results.length)related=rows.results;
 } else if(rule.key==="SX-AUTH-001"||rule.key==="SX-AUTH-002"){
  const eventFilter=rule.key==="SX-AUTH-001"?AUTH_FAILURE_EVENT_FILTER:"("+AUTH_FAILURE_EVENT_FILTER+" OR "+AUTH_SUCCESS_EVENT_FILTER+")";
  const rows=await env.DB.prepare("SELECT id,org_id,event_id,source,event_type,severity,observed_at,host,source_ip,destination_ip,username,message,normalized_json,raw_json FROM security_events WHERE org_id=? AND host IS ? AND source_ip IS ? AND username IS ? AND observed_at>=? AND observed_at<=? AND "+eventFilter+" ORDER BY observed_at LIMIT 100").bind(e.org_id,e.host,e.source_ip,e.username,windowStart,windowEnd).all<EventRow>();
  if(rows.results.length)related=rows.results;
 }
 // Cross-source corroboration: only attach independent, non-informational telemetry
 // sharing a non-loopback source IP or the same host+account in a bounded 15-minute window.
 const correlationStart=new Date(Date.parse(e.observed_at)-15*60_000).toISOString();
 const correlationEnd=new Date(Date.parse(e.observed_at)+15*60_000).toISOString();
 const crossSourceRows=await env.DB.prepare(
  "SELECT id,org_id,event_id,source,event_type,severity,observed_at,host,source_ip,destination_ip,username,message,normalized_json,raw_json " +
  "FROM security_events WHERE org_id=? AND source<>? AND observed_at>=? AND observed_at<=? " +
  "AND lower(severity) IN ('medium','high','critical') AND (" +
  "(? IS NOT NULL AND ? NOT IN ('127.0.0.1','::1','::ffff:127.0.0.1') AND source_ip=?) OR " +
  "(? IS NOT NULL AND ? IS NOT NULL AND lower(host)=lower(?) AND lower(username)=lower(?))) " +
  "ORDER BY observed_at LIMIT 25"
 ).bind(e.org_id,e.source,correlationStart,correlationEnd,e.source_ip,e.source_ip,e.source_ip,e.host,e.username,e.host,e.username).all<EventRow>();
 if(crossSourceRows.results.length){
  const byId=new Map(related.map(item=>[item.id,item]));
  for(const item of crossSourceRows.results)byId.set(item.id,item);
  related=Array.from(byId.values()).slice(0,100);
 }
 for(const item of related){
  await env.DB.prepare("INSERT OR IGNORE INTO incident_events(org_id,incident_id,event_row_id,rule_key) VALUES(?,?,?,?)").bind(e.org_id,incident.id,item.id,rule.key).run();
  const payload=JSON.stringify({eventId:item.event_id,source:item.source,eventType:item.event_type,severity:item.severity,observedAt:item.observed_at,host:item.host,username:item.username,sourceIp:item.source_ip,destinationIp:item.destination_ip,message:item.message,normalized:parse(item.normalized_json),raw:parse(item.raw_json),rule:{key:rule.key,title:rule.title,description:rule.description},mitre:rule.mitre});
  const digest=await hash(payload);const evidenceId=uuid();
  await env.DB.prepare("INSERT OR IGNORE INTO evidence_records(id,org_id,incident_id,event_row_id,rule_key,evidence_type,captured_at,sha256,payload_json) VALUES(?,?,?,?,?,'event_snapshot',?,?,?)").bind(evidenceId,e.org_id,incident.id,item.id,rule.key,new Date().toISOString(),digest,payload).run();
 }
 const totals=await env.DB.prepare("SELECT COUNT(DISTINCT e.id) AS event_count,COUNT(DISTINCT e.source) AS source_count FROM incident_events ie JOIN security_events e ON e.id=ie.event_row_id WHERE ie.org_id=? AND ie.incident_id=?").bind(e.org_id,incident.id).first<{event_count:number;source_count:number}>();
 const evidenceTotal=await env.DB.prepare("SELECT COUNT(*) AS n FROM evidence_records WHERE org_id=? AND incident_id=?").bind(e.org_id,incident.id).first<{n:number}>();
 const eventCount=Number(totals?.event_count||1);
 const sourceCount=Number(totals?.source_count||1);
 const confidence=Math.max(0,Math.min(100,rule.confidence));
 const threatIntelLevel=intelContext?.level??"none";
 const threatIntelSummary=intelContext?.summary??[];
 const risk=calculateIncidentRisk({severity:incident.severity,confidence:Math.max(Number(incident.confidence||0),confidence),eventCount,sourceCount,threatIntelLevel});
 const detection=JSON.stringify({ruleKey:rule.key,ruleType:sourceRuleType,riskScore:risk.score,riskLabel:risk.label,riskModelVersion:risk.modelVersion,riskIsProbability:false,riskFactors:risk.factors,threatIntel:threatIntelSummary,correlation:{windowMinutes:15,eventCount,sourceCount,level:sourceCount>1?"cross_source":eventCount>1?"single_source_multi_event":"single_event",independentSources:sourceCount>1}});
 await env.DB.prepare("UPDATE security_incidents SET event_count=?,evidence_count=?,confidence=MAX(confidence,?),detection_json=?,updated_at=CURRENT_TIMESTAMP WHERE org_id=? AND id=?")
  .bind(eventCount,Number(evidenceTotal?.n||0),confidence,detection,e.org_id,incident.id).run();
}
export async function evaluateSecurityEvent(env:Env,eventId:string):Promise<void>{
 const e=await env.DB.prepare("SELECT id,org_id,event_id,source,event_type,severity,observed_at,host,source_ip,destination_ip,username,message,normalized_json,raw_json FROM security_events WHERE id=?").bind(eventId).first<EventRow>();
 if(!e)return;
 const rules=await builtinMatches(env.DB,e);
 const custom=await env.DB.prepare("SELECT rule_key,title,description,severity,confidence,rule_type,sigma_yaml,definition_json,mitre_json FROM detection_rules WHERE org_id=? AND enabled=1").bind(e.org_id).all<Rule>();
 const flat={...parse(e.normalized_json),source:e.source,event_type:e.event_type,host:e.host,source_ip:e.source_ip,destination_ip:e.destination_ip,username:e.username,message:e.message,severity:e.severity};
 const matchedCustom:Array<{rule:Rule;mitre:Array<{id:string;name:string}>}>=[];
 for(const rule of custom.results){
  let matched=false;
  if(rule.rule_type==="sigma"&&rule.sigma_yaml)matched=sigmaSelection(rule.sigma_yaml,flat);
  else{
   const definition=parse(rule.definition_json) as Record<string,unknown>;
   matched=Object.entries(definition).every(([key,value])=>matchValue((flat as Record<string,unknown>)[key],value));
  }
  if(matched){
   const mitre=parse(rule.mitre_json);
   matchedCustom.push({rule,mitre:Array.isArray(mitre)?mitre:[]});
  }
 }
 const intelContext=rules.length||matchedCustom.length?await loadThreatIntelContext(env,e):{level:"none",summary:[]};
 for(const rule of rules)await addFinding(env,e,rule,"builtin",intelContext);
 for(const item of matchedCustom){
  const rule=item.rule;
  await addFinding(env,e,{key:rule.rule_key,title:rule.title,description:rule.description||"Custom detection rule matched.",severity:rule.severity,confidence:rule.confidence,mitre:item.mitre},rule.rule_type,intelContext);
 }
}
export async function handleDetectionRoute(req:Request,env:Env,path:string):Promise<Response|null>{
 if(!path.startsWith("/api/detections/")&&!path.startsWith("/api/incidents")&&!path.startsWith("/api/evidence")&&path!=="/api/alerts"&&path!=="/api/rules")return null;
 const actor=await currentUser(req,env as Parameters<typeof currentUser>[1]) as Actor|null;if(!actor)return json({error:"Authentication required."},401);
 const org=actor.organization_id;
 if(path==="/api/detections/feedback/summary"&&req.method==="GET"){
  const rows=await env.DB.prepare(
   "WITH per_incident AS (SELECT rule_key,incident_id,MAX(CASE WHEN disposition='TRUE_POSITIVE' THEN 1 ELSE 0 END) tp,MAX(CASE WHEN disposition='FALSE_POSITIVE' THEN 1 ELSE 0 END) fp,MAX(CASE WHEN disposition='BENIGN_EXPECTED' THEN 1 ELSE 0 END) benign,MAX(CASE WHEN disposition='NEEDS_MORE_DATA' THEN 1 ELSE 0 END) needs FROM incident_feedback WHERE org_id=? GROUP BY rule_key,incident_id) " +
   "SELECT rule_key,COUNT(*) labeled_incidents,SUM(CASE WHEN tp=1 AND fp=0 THEN 1 ELSE 0 END) true_positive,SUM(CASE WHEN fp=1 AND tp=0 THEN 1 ELSE 0 END) false_positive,SUM(CASE WHEN tp=1 AND fp=1 THEN 1 ELSE 0 END) conflicting,SUM(benign) benign_expected,SUM(needs) needs_more_data FROM per_incident GROUP BY rule_key ORDER BY labeled_incidents DESC,rule_key"
  ).bind(org).all<Record<string,unknown>>();
  const data=rows.results.map(row=>buildRuleFeedbackMetric(row));
  return json({data,source:"analyst_feedback",automaticRuleChanges:false});
 }
 const feedbackMatch=path.match(/^\/api\/incidents\/([0-9a-f-]+)\/feedback$/i);
 if(feedbackMatch&&req.method==="GET"){
  const incident=await env.DB.prepare("SELECT id,detection_json FROM security_incidents WHERE org_id=? AND id=?").bind(org,feedbackMatch[1]).first<{id:string;detection_json:string}>();
  if(!incident)return json({error:"Incident not found."},404);
  const rows=await env.DB.prepare("SELECT f.id,f.rule_key,f.disposition,f.notes,f.actor_id,f.created_at,f.updated_at,u.display_name AS analyst_name FROM incident_feedback f JOIN users u ON u.id=f.actor_id JOIN organization_memberships m ON m.user_id=f.actor_id AND m.org_id=f.org_id WHERE f.org_id=? AND f.incident_id=? ORDER BY f.updated_at DESC").bind(org,feedbackMatch[1]).all();
  return json({data:rows.results,mine:rows.results.find((item:any)=>item.actor_id===actor.id)||null,ruleKey:String((parse(incident.detection_json) as Record<string,unknown>).ruleKey||"")});
 }
 if(feedbackMatch&&req.method==="POST"){
  const incident=await env.DB.prepare("SELECT id,detection_json FROM security_incidents WHERE org_id=? AND id=?").bind(org,feedbackMatch[1]).first<{id:string;detection_json:string}>();
  if(!incident)return json({error:"Incident not found."},404);
  let body:Record<string,unknown>;
  try{body=await req.json() as Record<string,unknown>;}catch{return json({error:"Valid JSON is required."},400);}
  const disposition=normalizeFeedbackDisposition(body.disposition);
  if(!disposition)return json({error:"Choose a valid analyst disposition."},400);
  const notes=typeof body.notes==="string"?body.notes.trim():"";
  if(notes.length>2000)return json({error:"Feedback notes must be 2,000 characters or fewer."},400);
  const detection=parse(incident.detection_json) as Record<string,unknown>;
  const ruleKey=String(detection.ruleKey||"");
  if(!ruleKey)return json({error:"Incident has no linked detection rule."},409);
  await env.DB.prepare(
   "INSERT INTO incident_feedback(id,org_id,incident_id,rule_key,actor_id,disposition,notes) VALUES(?,?,?,?,?,?,?) " +
   "ON CONFLICT(org_id,incident_id,actor_id) DO UPDATE SET rule_key=excluded.rule_key,disposition=excluded.disposition,notes=excluded.notes,updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')"
  ).bind(uuid(),org,incident.id,ruleKey,actor.id,disposition,notes).run();
  await env.DB.prepare("INSERT INTO audit_logs(id,org_id,actor_id,actor_type,event_type,target_id,details,outcome) VALUES(?,?,?,?,?,?,?,?)")
   .bind(uuid(),org,actor.id,"User","incident_feedback_saved",incident.id,"Analyst labelled "+ruleKey+" as "+disposition,"Success").run();
  return json({saved:true,incidentId:incident.id,ruleKey,disposition,updatedAt:new Date().toISOString()});
 }
 if((path==="/api/detections/rules"||path==="/api/rules")&&req.method==="GET"){const r=await env.DB.prepare("SELECT rule_key,title,description,enabled,severity,confidence,rule_type,sigma_yaml,mitre_json,created_at,updated_at FROM detection_rules WHERE org_id=? ORDER BY rule_key").bind(org).all();const builtinRules=[{ruleKey:"SX-AUTH-001",title:"Repeated Authentication Failures",severity:"high",mitre:["T1110"]},{ruleKey:"SX-AUTH-002",title:"Failed Logons Followed by Success",severity:"critical",mitre:["T1110","T1078"]},{ruleKey:"SX-AUTH-003",title:"Possible Password Spraying",severity:"high",mitre:["T1110"]},{ruleKey:"SX-END-001",title:"Suspicious Script Interpreter Activity",severity:"high",mitre:["T1059"]},{ruleKey:"SX-END-002",title:"Persistence-Related Configuration Change",severity:"high",mitre:["T1053"]},{ruleKey:"SX-END-003",title:"Unexpected Remote Service Logon",severity:"high",mitre:["T1021"]},{ruleKey:"SX-NET-001",title:"Potential Periodic Outbound Communication",severity:"medium",mitre:["T1071"]},{ruleKey:"SX-WIN-001",title:"Windows Security Audit Log Cleared",severity:"high",mitre:["T1070.001"]},{ruleKey:"SX-WIN-002",title:"Windows Service Installed",severity:"high",mitre:["T1543.003"]},{ruleKey:"SX-WIN-003",title:"Windows User Account Created",severity:"medium",mitre:["T1136.001"]},{ruleKey:"SX-WIN-004",title:"Windows Security Group Membership Changed",severity:"medium",mitre:["T1098"]},{ruleKey:"SX-WIN-005",title:"Privileged Group Membership Changed",severity:"high",mitre:["T1098"]}];return json({data:[...builtinRules,...r.results],builtinRules,customRules:r.results});}
 if(path==="/api/detections/rules"&&req.method==="POST"){
  if(!["owner","admin"].includes(actor.role))return json({error:"Admin permission required."},403);
  const body=await req.json() as Record<string,unknown>;const key=safe(body.ruleKey).trim(),title=safe(body.title).trim(),yaml=typeof body.sigmaYaml==="string"?body.sigmaYaml:"";
  if(!/^[A-Za-z0-9_.-]{3,100}$/.test(key)||!title||title.length>200)return json({error:"Valid ruleKey and title are required."},400);
  const isSigma=body.ruleType==="sigma";if(isSigma&&(!yaml||yaml.length>20000||!/^detection:\s*$/m.test(yaml)||!/^\s*condition:/m.test(yaml)))return json({error:"Sigma rule must include detection and condition sections and be <=20KB."},400);
  const severity=(["critical","high","medium","low","info"].includes(String(body.severity))?String(body.severity):"medium") as Severity;const confidence=Math.max(1,Math.min(100,Number(body.confidence)||70));
  const mitre=Array.isArray(body.mitre)?body.mitre.filter(x=>x&&typeof x==="object"&&/^T\d{4}(?:\.\d{3})?$/.test(String((x as Record<string,unknown>).id||""))).slice(0,20):(isSigma?sigmaMitre(yaml):[]);
  await env.DB.prepare("INSERT INTO detection_rules(id,org_id,rule_key,title,description,enabled,severity,confidence,rule_type,sigma_yaml,definition_json,mitre_json) VALUES(?,?,?,?,?,1,?,?,?,?,?,?) ON CONFLICT(org_id,rule_key) DO UPDATE SET title=excluded.title,description=excluded.description,enabled=1,severity=excluded.severity,confidence=excluded.confidence,rule_type=excluded.rule_type,sigma_yaml=excluded.sigma_yaml,definition_json=excluded.definition_json,mitre_json=excluded.mitre_json,updated_at=CURRENT_TIMESTAMP").bind(uuid(),org,key,title,safe(body.description),severity,confidence,isSigma?"sigma":"builtin",isSigma?yaml:null,JSON.stringify(body.definition||{}),JSON.stringify(mitre)).run();
  return json({saved:true,ruleKey:key,ruleType:isSigma?"sigma":"builtin"},201);
 }
 if(path==="/api/detections/rules"&&req.method==="DELETE"){
  if(!["owner","admin"].includes(actor.role))return json({error:"Admin permission required."},403);const key=new URL(req.url).searchParams.get("ruleKey");if(!key)return json({error:"ruleKey required."},400);await env.DB.prepare("UPDATE detection_rules SET enabled=0,updated_at=CURRENT_TIMESTAMP WHERE org_id=? AND rule_key=?").bind(org,key).run();return json({disabled:true});
 }
 if((path==="/api/incidents"||path==="/api/detections/findings"||path==="/api/alerts")&&req.method==="GET"){
  const params=new URL(req.url).searchParams;
  const limit=Math.min(200,Math.max(1,Number(params.get("limit")||100)||100));
  const status=(params.get("status")||"active").toLowerCase();
  const source=safe(params.get("source")||"").toLowerCase();
  if(!["active","archived","all"].includes(status))return json({error:"status must be active, archived or all."},400);
  const latestReceived="COALESCE((SELECT MAX(e.received_at) FROM incident_events ie JOIN security_events e ON e.id=ie.event_row_id WHERE ie.org_id=si.org_id AND ie.incident_id=si.id),si.last_seen)";
  const ageFilter=status==="active"?`julianday(${latestReceived})>=julianday('now','-24 hours')`:
   status==="archived"?`julianday(${latestReceived})<julianday('now','-24 hours') AND julianday(${latestReceived})>=julianday('now','-30 days')`:
   `julianday(${latestReceived})>=julianday('now','-30 days')`;
  const r=await env.DB.prepare(`SELECT si.id,si.incident_key,si.title,si.description,si.severity,si.confidence,CASE WHEN json_valid(si.detection_json) THEN json_extract(si.detection_json,'$.ruleKey') END AS rule_key,CASE WHEN json_valid(si.detection_json) THEN json_extract(si.detection_json,'$.riskScore') END AS risk_score,CASE WHEN json_valid(si.detection_json) THEN json_extract(si.detection_json,'$.riskLabel') END AS risk_label,si.status,si.first_seen,si.last_seen,si.event_count,si.host,si.username,si.source_ip,si.mitre_json,si.evidence_count,si.created_at,si.updated_at,${latestReceived} AS last_received_at,(SELECT group_concat(DISTINCT e.source) FROM incident_events ie JOIN security_events e ON e.id=ie.event_row_id WHERE ie.org_id=si.org_id AND ie.incident_id=si.id) AS source_summary,(SELECT group_concat(DISTINCT e.event_id) FROM incident_events ie JOIN security_events e ON e.id=ie.event_row_id WHERE ie.org_id=si.org_id AND ie.incident_id=si.id) AS event_ids,(SELECT group_concat(DISTINCT e.source_ip) FROM incident_events ie JOIN security_events e ON e.id=ie.event_row_id WHERE ie.org_id=si.org_id AND ie.incident_id=si.id AND e.source_ip IS NOT NULL) AS source_ips FROM security_incidents si WHERE si.org_id=? AND (${ageFilter}) AND (?='' OR EXISTS (SELECT 1 FROM incident_events ie JOIN security_events e ON e.id=ie.event_row_id WHERE ie.org_id=si.org_id AND ie.incident_id=si.id AND lower(e.source)=?)) ORDER BY si.last_seen DESC LIMIT ?`)
   .bind(org,source,source,limit).all();
  return json({data:r.results,retention:{view:status,activeHours:24,totalDays:30,source:source||"all"}});
 }
 const verificationMatch=path.match(/^\/api\/incidents\/([0-9a-f-]+)\/verification$/i);
 if(verificationMatch&&req.method==="GET"){
  const incidentId=verificationMatch[1];
  const incident=await env.DB.prepare("SELECT id,incident_key,title,severity,confidence,status,first_seen,last_seen,event_count,evidence_count,mitre_json,detection_json FROM security_incidents WHERE org_id=? AND id=?").bind(org,incidentId).first<Record<string,unknown>>();
  if(!incident)return json({error:"Incident not found."},404);
  const [eventRows,evidenceRows]=await Promise.all([
   env.DB.prepare("SELECT e.id,e.event_id,e.source,e.event_type,e.severity,e.observed_at,e.host,e.username,e.source_ip,e.destination_ip,e.message FROM incident_events ie JOIN security_events e ON e.id=ie.event_row_id AND e.org_id=ie.org_id WHERE ie.org_id=? AND ie.incident_id=? GROUP BY e.id ORDER BY e.observed_at ASC LIMIT 100").bind(org,incidentId).all<Record<string,unknown>>(),
   env.DB.prepare("SELECT id,event_row_id,rule_key,evidence_type,captured_at,sha256,payload_json FROM evidence_records WHERE org_id=? AND incident_id=? ORDER BY captured_at ASC LIMIT 200").bind(org,incidentId).all<Record<string,unknown>>()
  ]);
  const evidenceChecks=await Promise.all(evidenceRows.results.map(async item=>{
   const actualHash=await hash(String(item.payload_json??""));
   return {id:item.id,eventRowId:item.event_row_id,ruleKey:item.rule_key,type:item.evidence_type,capturedAt:item.captured_at,expectedHash:item.sha256,actualHash,verified:actualHash===item.sha256};
  }));
  const assessment=buildCorrelationAssessment(eventRows.results,evidenceChecks);
  const linkedEventIds=new Set(eventRows.results.map(item=>String(item.id)));
  const evidenceByEvent=new Map<string,number>();
  for(const item of evidenceChecks){const id=String(item.eventRowId??"");if(id)evidenceByEvent.set(id,(evidenceByEvent.get(id)||0)+1);}
  const timeline=eventRows.results.map(item=>({...item,evidenceCount:evidenceByEvent.get(String(item.id))||0}));
  const mitre=parse( String(incident.mitre_json??"[]"));
  const detection=parse(String(incident.detection_json??"{}")) as Record<string,unknown>;
  return json({incident:{id:incident.id,title:incident.title,severity:incident.severity,confidence:incident.confidence,status:incident.status,firstSeen:incident.first_seen,lastSeen:incident.last_seen,mitre:Array.isArray(mitre)?mitre:[],riskScore:detection.riskScore??null,riskLabel:detection.riskLabel??null,ruleKey:detection.ruleKey??null},assessment,timeline,evidence:evidenceChecks,limits:{timelineLimit:100,evidenceLimit:200,truncated:timeline.length>=100||evidenceChecks.length>=200,windowMinutes:15,source:"tenant_scoped_D1_records"}});
 }
 const incidentMatch=path.match(/^\/api\/incidents\/([0-9a-f-]+)$/i);if(incidentMatch&&req.method==="GET"){const r=await env.DB.prepare("SELECT * FROM security_incidents WHERE org_id=? AND id=?").bind(org,incidentMatch[1]).first();if(!r)return json({error:"Incident not found."},404);const events=await env.DB.prepare("SELECT e.*,ie.rule_key FROM incident_events ie JOIN security_events e ON e.id=ie.event_row_id WHERE ie.org_id=? AND ie.incident_id=? ORDER BY e.observed_at").bind(org,incidentMatch[1]).all();const evidence=await env.DB.prepare("SELECT id,rule_key,evidence_type,captured_at,sha256,payload_json FROM evidence_records WHERE org_id=? AND incident_id=? ORDER BY captured_at").bind(org,incidentMatch[1]).all();return json({incident:r,events:events.results,evidence:evidence.results});}
 if(path==="/api/evidence/verify"&&req.method==="GET"){const id=new URL(req.url).searchParams.get("id");if(!id)return json({error:"Evidence id required."},400);const r=await env.DB.prepare("SELECT sha256,payload_json FROM evidence_records WHERE org_id=? AND id=?").bind(org,id).first<{sha256:string;payload_json:string}>();if(!r)return json({error:"Evidence not found."},404);const actual=await hash(r.payload_json);return json({verified:actual===r.sha256,expectedHash:r.sha256,actualHash:actual});}
 if(path==="/api/evidence"&&req.method==="GET"){const params=new URL(req.url).searchParams;const incidentId=params.get("incidentId");const limit=Math.min(200,Math.max(1,Number(params.get("limit")||100)||100));const r=incidentId?await env.DB.prepare("SELECT er.id,er.incident_id,si.title AS incident_title,er.event_row_id,er.rule_key,er.evidence_type,er.captured_at,er.sha256,er.payload_json FROM evidence_records er JOIN security_incidents si ON si.id=er.incident_id AND si.org_id=er.org_id WHERE er.org_id=? AND er.incident_id=? ORDER BY er.captured_at DESC LIMIT ?").bind(org,incidentId,limit).all():await env.DB.prepare("SELECT er.id,er.incident_id,si.title AS incident_title,er.event_row_id,er.rule_key,er.evidence_type,er.captured_at,er.sha256,er.payload_json FROM evidence_records er JOIN security_incidents si ON si.id=er.incident_id AND si.org_id=er.org_id WHERE er.org_id=? ORDER BY er.captured_at DESC LIMIT ?").bind(org,limit).all();return json({data:r.results});}
 return json({error:"Not found."},404);
}
