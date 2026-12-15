/** Bounded offline log snapshot. No live core or delete authority. */
export const MAX_BYTES=4*1024*1024, MAX_EVENTS=10000, PAGE_SIZE=25, OFFSET=8*3600000;
export const COMPONENTS=Object.freeze(["A","B","C","D","E","F","G","MainCore","LINKER","VU","TrLog"]);
export const FILTERS=Object.freeze(["level","method","status","agent","component"]);
export const emptyFilters=()=>Object.fromEntries(FILTERS.map(k=>[k,"all"]));
const obj=x=>x!==null&&typeof x==="object"&&!Array.isArray(x);
const fail=code=>{throw new RangeError(code);};
export const sizeOf=x=>new TextEncoder().encode(JSON.stringify(x)).length;
const own=(x,k)=>Object.hasOwn(x,k);
function validateJSON(x,depth=0){
 if(depth>32)fail("LOG_LIMIT");
 if(typeof x==="number"&&(!Number.isFinite(x)||(Number.isInteger(x)&&!Number.isSafeInteger(x))))fail("INVALID_LOG");
 if(Array.isArray(x))for(const v of x)validateJSON(v,depth+1);
 else if(obj(x)){if(Object.keys(x).length>256)fail("LOG_LIMIT");for(const v of Object.values(x))validateJSON(v,depth+1);}
}
function timestamp(s){
 if(typeof s!=="string"||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.test(s))fail("INVALID_TIME");
 const n=Date.parse(s);if(!Number.isFinite(n))fail("INVALID_TIME");
 const [y,m,d]=s.slice(0,10).split("-").map(Number);
 if(m<1||m>12||d<1||d>new Date(Date.UTC(y,m,0)).getUTCDate()||Number(s.slice(11,13))>23||Number(s.slice(14,16))>59||Number(s.slice(17,19))>59)fail("INVALID_TIME");
 return n;
}
export function parseLocal(s){
 if(s==="")return null;
 if(typeof s!=="string"||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,3})?)?$/.test(s))fail("INVALID_TIME");
 return timestamp(s+(s.length===16?":00":"")+"+08:00");
}
export function rangeOf(start="",end=""){
 const a=parseLocal(start),b=parseLocal(end);if(a!==null&&b!==null&&a>b)fail("INVALID_TIME");return {start:a,end:b};
}
export function dateKey(epoch){return new Date(epoch+OFFSET).toISOString().slice(0,10);}
export function timeKey(epoch){return new Date(epoch+OFFSET).toISOString().slice(11,23);}
export function dayRange(day,hour=null){
 if(typeof day!=="string"||!/^\d{4}-\d{2}-\d{2}$/.test(day)||hour!==null&&(!Number.isInteger(hour)||hour<0||hour>23))fail("INVALID_TIME");
 const start=parseLocal(day+"T00:00")+(hour??0)*3600000;
 return {start,end:start+(hour===null?24:1)*3600000-1};
}
const str=x=>typeof x==="string"?x:"";
export function makeSnapshot(raw,storageIds=null){
 if(storageIds!==null&&(!Array.isArray(storageIds)||!Array.isArray(raw)||storageIds.length!==raw.length))fail("INVALID_LOG_ID");
 if(!Array.isArray(raw)||raw.length>MAX_EVENTS)fail("LOG_LIMIT");
 validateJSON(raw);if(sizeOf(raw)>MAX_BYTES)fail("LOG_LIMIT");
 const fields=new Set(raw.flatMap(e=>obj(e)?Object.keys(e):[]));if(fields.size>256)fail("LOG_LIMIT");
 const ids=new Set(),rows=raw.map((e,i)=>{
  const id=storageIds===null?e?.event_id:"log:"+storageIds[i];
  if(!obj(e)||typeof id!=="string"||!id.length||id.length>256||ids.has(id))fail("INVALID_LOG_ID");
  ids.add(id);
  const time=timestamp(e.timestamp),http=Number.isInteger(e.http_status)&&e.http_status>=100&&e.http_status<=599?e.http_status:null;
  return {id,time,level:str(e.level)||(["ERROR","WARN","DEBUG","INFO"].includes(e.type)?e.type:e.type==="VU_WARNING"?"WARN":"UNKNOWN"),
   method:str(e.http_method).toUpperCase(),status:http,agent:str(e.agent_id),component:str(e.component)||str(e.plugin),operation:str(e.operation_id)||str(e.trace_id),parent:str(e.parent_event_id),
   sequence:Number.isSafeInteger(e.sequence)?e.sequence:null,message:str(e.message),duration:typeof e.duration_ms==="number"&&e.duration_ms>=0?e.duration_ms:null,
   search:JSON.stringify(e).toLowerCase(),raw:structuredClone(e)};
 });
 if(storageIds!==null){
  const original=new Map(),ambiguous=new Set();
  for(const r of rows){const k=str(r.raw.event_id);if(k){if(original.has(k))ambiguous.add(k);else original.set(k,r.id);}}
  for(const r of rows)if(r.parent){r.parent=!ambiguous.has(r.parent)&&original.has(r.parent)?original.get(r.parent):"unresolved:"+r.parent;}
 }
 return {rows};
}
const within=(r,range)=>(range.start===null||r.time>=range.start)&&(range.end===null||r.time<=range.end);
export function queryLogs(snapshot,{filters=emptyFilters(),keyword="",range={start:null,end:null},operation="",order="desc"}={}){
 const q=String(keyword).toLowerCase().slice(0,4096);
 const out=snapshot.rows.filter(r=>{
  if(operation)return r.operation===operation; // explicit chain mode ignores other filters
  const match=(k,v)=>!filters[k]||filters[k]==="all"||filters[k]===v;
  return (!q||r.search.includes(q))&&within(r,range)&&match("level",r.level)&&match("method",r.method||"non-http")&&match("agent",r.agent)&&match("component",r.component)&&
   (!filters.status||filters.status==="all"||(filters.status==="non-http"?r.status===null:filters.status.endsWith("xx")?r.status!==null&&String(Math.floor(r.status/100))===filters.status[0]:String(r.status)===filters.status));
 });
 return out.sort((a,b)=>(order==="asc"?1:-1)*(a.time-b.time||a.id.localeCompare(b.id)));
}
export function timeline(rows,day){
 const {start,end}=dayRange(day),bins=Array.from({length:24},()=>({normal:0,warn:0,error:0}));
 for(const r of rows)if(r.time>=start&&r.time<=end){const b=bins[Math.floor((r.time-start)/3600000)];b[r.level==="ERROR"?"error":r.level==="WARN"?"warn":"normal"]++;}
 return bins;
}
export function eventChain(snapshot,operation){
 const rows=snapshot.rows.filter(r=>operation&&r.operation===operation),map=new Map(rows.map(r=>[r.id,r])),children=new Map(),indegree=new Map(rows.map(r=>[r.id,0])),missing=[];
 for(const r of rows)if(r.parent){if(!map.has(r.parent))missing.push(r.parent);else{indegree.set(r.id,1);const a=children.get(r.parent)??[];a.push(r);children.set(r.parent,a);}}
 const cmp=(a,b)=>(a.sequence??Number.MAX_SAFE_INTEGER)-(b.sequence??Number.MAX_SAFE_INTEGER)||a.time-b.time||a.id.localeCompare(b.id);
 const queue=rows.filter(r=>indegree.get(r.id)===0).sort(cmp),ordered=[];
 while(queue.length){const r=queue.shift();ordered.push(r);for(const c of children.get(r.id)??[]){indegree.set(c.id,0);queue.push(c);}queue.sort(cmp);}
 const cycle=ordered.length!==rows.length;
 if(cycle){const seen=new Set(ordered.map(r=>r.id));ordered.push(...rows.filter(r=>!seen.has(r.id)).sort(cmp));}
 return {rows:ordered,missing:[...new Set(missing)],cycle,incomplete:cycle||missing.length>0};
}
export function selectScope(snapshot,current,selected,scope,range={start:null,end:null}){
 const source=scope==="all"?snapshot.rows:scope==="selected"?snapshot.rows.filter(r=>selected.has(r.id)):scope==="current"?current:fail("INVALID_SCOPE");
 return source.filter(r=>within(r,range)).map(r=>r.raw);
}
export const DICT_SCHEMA="cluster-log-dictionary/v1";
export function encodeDictionary(events){
 const fields=[...new Set(events.flatMap(e=>Object.keys(e)))],missing=[],dictionaries=Object.create(null),indices=new Map();
 for(const field of fields){
  const values=events.filter(e=>own(e,field)&&e[field]!==null).map(e=>e[field]);
  if(values.length<2||!values.every(x=>typeof x==="string"))continue;
  const uniq=[...new Set(values)];
  if(uniq.length===values.length)continue;
  const map=new Map(uniq.map((v,i)=>[v,i]));
  if(sizeOf(uniq)+sizeOf(values.map(v=>map.get(v)))<sizeOf(values)){dictionaries[field]=uniq;indices.set(field,map);}
 }
 const rows=events.map((e,i)=>fields.map((f,j)=>{if(!own(e,f)){missing.push([i,j]);return null;}const v=e[f];return v!==null&&indices.has(f)?indices.get(f).get(v):v;}));
 return {schema:DICT_SCHEMA,fields,dictionaries,rows,missing};
}
export function decodeDictionary(p){
 if(!obj(p)||p.schema!==DICT_SCHEMA||!Array.isArray(p.fields)||p.fields.length>256||p.fields.some(f=>typeof f!=="string")||new Set(p.fields).size!==p.fields.length||!obj(p.dictionaries)||!Array.isArray(p.rows)||p.rows.length>MAX_EVENTS||!Array.isArray(p.missing??[]))fail("INVALID_DICTIONARY");
 for(const [k,v] of Object.entries(p.dictionaries))if(!p.fields.includes(k)||!Array.isArray(v)||v.some(x=>typeof x!=="string")||new Set(v).size!==v.length)fail("INVALID_DICTIONARY");
 const missing=new Set();
 for(const pair of p.missing??[]){if(!Array.isArray(pair)||pair.length!==2||!Number.isInteger(pair[0])||!Number.isInteger(pair[1])||pair[0]<0||pair[0]>=p.rows.length||pair[1]<0||pair[1]>=p.fields.length)fail("INVALID_DICTIONARY");const k=pair.join(":");if(missing.has(k))fail("INVALID_DICTIONARY");missing.add(k);}
 let total=2;
 return p.rows.map((row,i)=>{
  if(!Array.isArray(row)||row.length!==p.fields.length)fail("INVALID_DICTIONARY");
  const decoded=Object.fromEntries(p.fields.flatMap((f,j)=>{
   let v=row[j];if(missing.has(i+":"+j)){if(v!==null)fail("INVALID_DICTIONARY");return [];}
   if(v!==null&&own(p.dictionaries,f)){const dict=p.dictionaries[f];if(!Number.isInteger(v)||v<0||v>=dict.length)fail("INVALID_DICTIONARY");v=dict[v];}
   return [[f,v]];
  }));
  total+=sizeOf(decoded)+(i?1:0);if(total>MAX_BYTES)fail("LOG_LIMIT");return decoded;
 });
}
export function exportPlan(events,format){
 if(!["raw","dictionary","gzip"].includes(format))fail("INVALID_FORMAT");
 const raw=JSON.stringify(events),dict=JSON.stringify(encodeDictionary(events)),rawBytes=new TextEncoder().encode(raw).length,dictBytes=new TextEncoder().encode(dict).length;
 const useDict=format!=="raw"&&dictBytes<rawBytes;
 return {count:events.length,rawBytes,dictBytes,savings:rawBytes?Math.max(0,1-dictBytes/rawBytes):0,body:useDict?dict:raw,format:format==="gzip"?"gzip":useDict?"dictionary":"raw",fallback:format!=="raw"&&!useDict};
}
export async function exportBlob(plan){
 if(plan.format!=="gzip")return new Blob([plan.body],{type:"application/json"});
 if(typeof CompressionStream!=="function")fail("GZIP_UNAVAILABLE");
 return new Response(new Blob([plan.body]).stream().pipeThrough(new CompressionStream("gzip"))).blob();
}
export function prepareDelete(events){return Object.freeze({ids:Object.freeze([...new Set(events.map(e=>e.event_id))]),allowed:false,reason:"OWNER_DELETE_NOT_CONNECTED"});}
