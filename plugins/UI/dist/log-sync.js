/** Same-origin read-only transport. Credential remains in module memory. */
import {MAX_BYTES,MAX_EVENTS,sizeOf,makeSnapshot} from "./log-model.js";
const decimal=x=>typeof x==="string"&&/^(0|[1-9]\d{0,18})$/.test(x)&&BigInt(x)<=9223372036854775807n;
const error=code=>{throw new Error(code);};
export function createLogSync(adapter){
 if(!adapter||typeof adapter.request!=="function")return null;
 let records=[],cursor="0",active=false,cached=makeSnapshot([]);
 async function request(after,through,signal){
  const p=await adapter.request("logs.list",{after,through,limit:200},signal);
  if(p.ok!==true)error(p.code==="LOG_CURSOR_RESET"?"LOG_CURSOR_RESET":"LOG_SYNC_FAILED");
  const d=p.data;
  if(d?.schema!=="trlog-sync/1"||!Array.isArray(d.records)||d.records.length>200||!decimal(d.through)||!decimal(d.next_after)||typeof d.has_more!=="boolean"||
    BigInt(d.through)<BigInt(after)||(through!==null&&through!==d.through)||BigInt(d.next_after)<BigInt(after)||BigInt(d.next_after)>BigInt(d.through)||
    (d.has_more&&BigInt(d.next_after)<=BigInt(after))||(!d.has_more&&d.next_after!==d.through))error("INVALID_SYNC");
  let prev=BigInt(after);
  for(const r of d.records){
   if(!decimal(r?.storage_id)||BigInt(r.storage_id)<=prev||BigInt(r.storage_id)>BigInt(d.next_after)||!r.event||typeof r.event!=="object"||Array.isArray(r.event))error("INVALID_SYNC");
   prev=BigInt(r.storage_id);
  }
  if(d.has_more&&(!d.records.length||d.records.at(-1).storage_id!==d.next_after))error("INVALID_SYNC");
  return d;
 }
 async function pull(signal){
  if(active)error("SYNC_BUSY");active=true;
  try{
   let next=cursor,through=null,staged=records.slice(),used=2+staged.reduce((n,r)=>n+sizeOf(r)+1,0),more;
   do{
    const d=await request(next,through,signal);through=d.through;next=d.next_after;more=d.has_more;
    for(const r of d.records){used+=sizeOf(r)+1;if(used>MAX_BYTES||staged.length>=MAX_EVENTS)error("LOG_LIMIT");staged.push(r);}
   }while(more);
   if(signal?.aborted)error("SYNC_CANCELLED");
   const changed=next!==cursor;
   if(changed)cached=makeSnapshot(staged.map(r=>r.event),staged.map(r=>r.storage_id));
   records=staged;cursor=next;
   return {snapshot:cached,changed,watermark:cursor};
  }finally{active=false;}
 }
 return {pull,reset(){if(active)error("SYNC_BUSY");records=[];cursor="0";cached=makeSnapshot([]);}};
}

/** Global log browser: only fetch the requested page, not all history. */
const count=n=>Number.isSafeInteger(n)&&n>=0;
export function createLogBrowser(adapter){
 if(!adapter||typeof adapter.request!=="function")return null;
 async function ask(payload,signal){
  const p=await adapter.request("logs.browse",payload,signal);
  if(signal?.aborted)error("SYNC_CANCELLED");
  if(p?.ok!==true)error(p?.code??"LOG_SYNC_FAILED");return p.data;
 }
 async function head(signal,cursor){
  if(decimal(cursor)&&adapter.eventHead){
   const id=await adapter.eventHead(cursor,signal);
   if(decimal(id))return id;
  }
  const d=await ask({head:"1"},signal);if(d?.schema!=="trlog-head/1"||!decimal(d.through))error("INVALID_SYNC");return d.through;}
 async function query(payload,signal){
  const d=await ask(payload,signal);
  if(d?.schema!=="trlog-browse/1"||!decimal(d.through)||payload.through!=null&&payload.through!==d.through||!Array.isArray(d.records)||d.records.length>(payload.limit??25)||!(d.next_cursor===null||typeof d.next_cursor==="string"&&/^-?\d{1,15}:\d{1,19}$/.test(d.next_cursor)&&d.next_cursor!==payload.cursor))error("INVALID_SYNC");
  if(d.next_cursor!==null&&!d.records.length)error("INVALID_SYNC");
  const seen=new Set(),rows=[];
  for(const r of d.records){
   if(!decimal(r.storage_id)||r.storage_id==="0"||BigInt(r.storage_id)>BigInt(d.through)||seen.has(r.storage_id)||typeof r.time_valid!=="boolean"||!r.event||typeof r.event!=="object"||Array.isArray(r.event))error("INVALID_SYNC");
   seen.add(r.storage_id);
   const safe=r.time_valid?r.event:{...r.event,timestamp:"1970-01-01T00:00:00Z"};let row;
   try{row=makeSnapshot([safe],[r.storage_id]).rows[0];}
   catch(e){if(e.message!=="INVALID_TIME")throw e;row=makeSnapshot([{...r.event,timestamp:"1970-01-01T00:00:00Z"}],[r.storage_id]).rows[0];row.time=null;}
   if(!r.time_valid)row.time=null;
   row.raw=r.event;row.parent=typeof r.event.parent_event_id==="string"?r.event.parent_event_id:"";rows.push(row);
  }
  const s=d.stats;
  if(payload.stats!=="0"&&(!s||![s.total,s.warn,s.error,s.invalid_time].every(count)||s.warn+s.error>s.total||s.invalid_time>s.total||!Array.isArray(s.bins)||s.bins.length!==24||!s.bins.every(b=>b&&[b.normal,b.warn,b.error].every(count))))error("INVALID_STATS");
  return {rows,through:d.through,next:d.next_cursor,stats:s};
 }
 async function facets(through,signal){
  if(!decimal(through))error("INVALID_SYNC");
  const d=await ask({facets:"1",through},signal);
  if(d?.schema!=="trlog-facets/1"||d.through!==through)error("INVALID_SYNC");
  for(const k of ["level","method","status","agent","component"]){const a=d.options?.[k];if(!Array.isArray(a)||a.length>256||new Set(a).size!==a.length||a.some(x=>typeof x!=="string"||!x.length||x.length>256)||typeof d.truncated?.[k]!=="boolean")error("INVALID_SYNC");}
  return d;
 }
 async function selectIds(payload,signal){
  const d=await ask({...payload,select_ids:"1"},signal);
  if(d?.schema!=="trlog-selection/1"||d.through!==payload.through||!Array.isArray(d.ids)||d.ids.length>10000||new Set(d.ids).size!==d.ids.length||d.ids.some(id=>!decimal(id)||id==="0"||BigInt(id)>BigInt(d.through)))error("INVALID_SYNC");
  return d.ids.map(id=>"log:"+id);
 }
 async function collectRows(payload,signal){
  const out=[];let used=2,cursor=null,through=payload.through??null;
  const ids=payload.ids?payload.ids.split(","):null,chunks=ids?Array.from({length:Math.ceil(ids.length/100)},(_,i)=>ids.slice(i*100,i*100+100).join(",")):[null];
  for(const chunk of chunks){
   cursor=null;
   do{
    const d=await query({...payload,ids:chunk,through,cursor,limit:200,stats:"0"},signal);through=d.through;cursor=d.next;
    for(const r of d.rows){used+=sizeOf(r.raw)+1;if(out.length>=MAX_EVENTS||used>MAX_BYTES)error("EXPORT_LIMIT");out.push(r);}
   }while(cursor!==null);
  }
  out.sort((a,b)=>(payload.order==="asc"?1:-1)*((a.time??-8640000000000000)-(b.time??-8640000000000000)||(BigInt(a.id.slice(4))<BigInt(b.id.slice(4))?-1:1)));
  return out;
 }
 async function collect(payload,signal){return (await collectRows(payload,signal)).map(r=>r.raw);}
 return {head,query,collect,collectRows,facets,selectIds};
}
