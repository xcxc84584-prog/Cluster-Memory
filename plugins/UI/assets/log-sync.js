/** Same-origin read-only transport. Credential remains in module memory. */
import {MAX_BYTES,MAX_EVENTS,sizeOf,makeSnapshot} from "./log-model.js";
const ROUTE="/__cm_log/sync";
const decimal=x=>typeof x==="string"&&/^(0|[1-9]\d{0,18})$/.test(x)&&BigInt(x)<=9223372036854775807n;
const error=code=>{throw new Error(code);};
export function accessFromLocation(){
 const m=location.hash.match(/^#access=([A-Za-z0-9_-]{43})$/);
 if(m){history.replaceState(null,"",location.pathname+location.search+"#log");return m[1];}
 return null;
}
export function createLogSync(token,transport=(url,options)=>fetch(url,options)){
 if(typeof token!=="string"||!/^[A-Za-z0-9_-]{43}$/.test(token))return null;
 let records=[],cursor="0",active=false,cached=makeSnapshot([]);
 async function request(after,through,signal){
  const response=await transport(ROUTE,{method:"POST",headers:{"Content-Type":"application/json","Authorization":"Bearer "+token},body:JSON.stringify({after,through,limit:200}),cache:"no-store",credentials:"omit",redirect:"error",signal});
  const p=await response.json();
  if(!response.ok||p.ok!==true)error(p.code==="LOG_CURSOR_RESET"?"LOG_CURSOR_RESET":"LOG_SYNC_FAILED");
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
