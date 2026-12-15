/** Versioned server-paged list contract. Browser never reads D/E private storage. */
export const SCHEMA="ui-list-page/1",PAGE_SIZE=25;
export const SORTS=Object.freeze(["created-desc","created-asc","count-desc","count-asc"]);
export const STATES=Object.freeze(["pending","available","denied","stale","version-mismatch","unavailable"]);
const obj=x=>x!==null&&typeof x==="object"&&!Array.isArray(x),fail=code=>{throw Error(code);};
const str=(x,n=4096)=>typeof x==="string"&&x.length<=n;
const id=x=>str(x,256)&&x.length>0;
const count=x=>Number.isSafeInteger(x)&&x>=0;
const ver=x=>id(x)||count(x);
const sized=x=>new TextEncoder().encode(JSON.stringify(x)).length<=1048576;
export const emptyFilter=()=>({agent:"",time:"created",start:"",end:""});
function instant(x){
 if(!str(x,64)||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.test(x)||!Number.isFinite(Date.parse(x)))fail("INVALID_TIME");
 const [y,m,d]=x.slice(0,10).split("-").map(Number);
 if(y<1000||m<1||m>12||d<1||d>new Date(Date.UTC(y,m,0)).getUTCDate()||Number(x.slice(11,13))>23||Number(x.slice(14,16))>59||Number(x.slice(17,19))>59)fail("INVALID_TIME");
 return Date.parse(x);
}
const nullableTime=x=>x===null?null:instant(x);
export const offsets=Array.from({length:105},(_,i)=>{
 const n=(i-48)*15;
 return (n<0?"-":"+")+String(Math.floor(Math.abs(n)/60)).padStart(2,"0")+":"+String(Math.abs(n)%60).padStart(2,"0");
});
export function localDay(iso,offset="+08:00"){
 if(!iso)return "—";
 const i=offsets.indexOf(offset);
 if(i<0)fail("INVALID_TIME");
 return new Date(instant(iso)+(i-48)*900000).toISOString().slice(0,10);
}
export function dateRange(start="",end="",offset="+08:00"){
 if(!offsets.includes(offset))fail("INVALID_TIME");
 const day=x=>{if(!/^\d{4}-\d{2}-\d{2}$/.test(x))fail("INVALID_TIME");return instant(x+"T00:00:00"+offset);};
 const a=start===""?null:day(start),b=end===""?null:day(end)+86400000;
 if(a!==null&&b!==null&&a>=b)fail("INVALID_TIME");return {start:a===null?null:new Date(a).toISOString(),end:b===null?null:new Date(b).toISOString()};
}
export function queryArgs(kind,keyword,filter,sort,cursor=null,snapshot=null){
 if(!["tag","grammar"].includes(kind)||!str(keyword,4096)||!obj(filter)||!str(filter.agent,256)||!["created","updated","retrieved"].includes(filter.time)||!SORTS.includes(sort)||cursor!==null&&!id(cursor)||snapshot!==null&&!id(snapshot)||!!cursor!==!!snapshot)fail("INVALID_FILTER");
 const r=dateRange(filter.start,filter.end,filter.offset);
 return {schema:SCHEMA,keyword,agent_id:filter.agent||null,time_type:filter.time,start:r.start,end:r.end,sort,limit:PAGE_SIZE,cursor,snapshot_id:snapshot};
}
function row(e,kind,historical){
 if(!obj(e)||e.type!==kind||!id(e.id)||!str(e.name)||!id(e.agent_id)||!ver(e.version)||e.retrieval_count!==null&&!count(e.retrieval_count)||!count(e.source_count))fail("INVALID_ENTRY");
 nullableTime(e.created_at);
 if(historical&&(!count(e.range_retrieval_count)||e.range_retrieval_count===0||e.range_retrieval_count>e.retrieval_count))fail("INVALID_COUNT");
 return Object.freeze({id:e.id,type:kind,name:e.name,agent_id:e.agent_id,created_at:e.created_at,version:e.version,retrieval_count:e.retrieval_count,source_count:e.source_count,count:historical?e.range_retrieval_count:e.retrieval_count});
}
export function validatePage(d,kind,args){
 const historical=args.time_type==="retrieved"&&(args.start!==null||args.end!==null);
 if(!obj(d)||!sized(d)||d.schema!==SCHEMA||d.kind!==kind||!id(d.snapshot_id)||args.snapshot_id!==null&&args.snapshot_id!==d.snapshot_id||!Array.isArray(d.items)||d.items.length>PAGE_SIZE||!count(d.total)||!count(d.matched)||d.matched>d.total||d.items.length>d.matched||d.total_retrieval_count!==null&&(!str(d.total_retrieval_count,40)||!/^(0|[1-9]\d*)$/.test(d.total_retrieval_count))||d.next_cursor!==null&&!id(d.next_cursor)||d.next_cursor!==null&&d.next_cursor===args.cursor)fail("INVALID_PAGE");
 if(historical&&d.retrieval_coverage!=="complete")fail("RETRIEVAL_HISTORY_UNAVAILABLE");
 const seen=new Set(),items=d.items.map(e=>{const x=row(e,kind,historical);if(seen.has(x.id))fail("INVALID_ENTRY");seen.add(x.id);return x;});
 return Object.freeze({token:d.snapshot_id,kind,total:d.total,matched:d.matched,totalCount:d.total_retrieval_count,items:Object.freeze(items),next:d.next_cursor,historical});
}
function context(d,p,e){
 if(!obj(d)||!sized(d)||d.kind!==p.kind||d.snapshot_id!==p.token||d.id!==e.id||d.version!==e.version)fail("STALE_RESPONSE");
}
export function validateDetail(d,p,e,cursor="0"){
 context(d,p,e);
 if(!str(d.definition,16384)||d.notes!==null&&!str(d.notes,16384)||!Array.isArray(d.sources)||d.sources.length>100||d.sources.length>e.source_count)fail("INVALID_DETAIL");
 const offset=Number(cursor);
 if(!/^(0|[1-9]\d{0,5})$/.test(cursor)||offset+d.sources.length>e.source_count)fail("INVALID_DETAIL");
 const next=d.next_source_cursor??null;
 if(next!==null&&(!/^[1-9]\d{0,5}$/.test(next)||d.sources.length!==100||Number(next)!==offset+d.sources.length||Number(next)>=e.source_count))fail("INVALID_DETAIL");
 if(Object.hasOwn(d,"next_source_cursor")&&next===null&&offset+d.sources.length!==e.source_count)fail("INVALID_DETAIL");
 nullableTime(d.updated_at);nullableTime(d.last_retrieved_at);
 const seen=new Set(),sources=d.sources.map(s=>{
  if(!obj(s)||!id(s.source_id)||seen.has(s.source_id)||!STATES.includes(s.status)||Object.hasOwn(s,"text"))fail("INVALID_SOURCE");seen.add(s.source_id);
  if(s.status==="pending"){
   if(!ver(s.version)||Object.keys(s).length!==3)fail("INVALID_SOURCE");
   return {id:s.source_id,status:s.status,version:s.version};
  }
  if(s.status!=="available"){
   if(["path","name","position","version"].some(k=>Object.hasOwn(s,k)))fail("INVALID_SOURCE");return {id:s.source_id,status:s.status};
  }
  if(!str(s.path)||!str(s.name,1024)||!ver(s.version))fail("INVALID_SOURCE");
  const x=s.position;
  if(!(str(x)||obj(x)&&Object.keys(x).sort().join(",")==="F,L,S,V,W"&&Object.values(x).every(count)))fail("INVALID_SOURCE");
  return {id:s.source_id,status:s.status,path:s.path,name:s.name,position:x,version:s.version};
 });
 return {definition:d.definition,notes:d.notes,updated_at:d.updated_at,last_retrieved_at:d.last_retrieved_at,sources,source_more:offset+d.sources.length<e.source_count,next_source_cursor:next};
}
export function validateSource(d,p,e,s){
 context(d,p,e);if(d.source_id!==s.id||!STATES.includes(d.status))fail("STALE_RESPONSE");
 if(d.status!=="available"){if(Object.hasOwn(d,"text"))fail("INVALID_SOURCE");return {status:d.status};}
 if(!["available","pending"].includes(s.status)||d.source_version!==s.version||!str(d.text,262144))fail("STALE_RESPONSE");
 return {status:"available",text:d.text};
}
export function createListAdapter(gateway){
 async function ask(cap,p,signal){
  if(signal?.aborted)fail("CANCELLED");if(!gateway)fail("NOT_CONNECTED");
  const r=await gateway.request(cap,p,signal);if(signal?.aborted)fail("CANCELLED");
  if(r?.ok!==true)fail(r?.code??"QUERY_FAILED");return r.data;
 }
 return {
  async page(kind,args,signal){return validatePage(await ask(kind==="tag"?"tags.list":"grammars.list",args,signal),kind,args);},
  async detail(p,e,signal,cursor="0"){return validateDetail(await ask("lists.detail",{kind:p.kind,snapshot_id:p.token,id:e.id,version:e.version,source_cursor:cursor==="0"?null:cursor},signal),p,e,cursor);},
  async source(p,e,s,signal){if(!["available","pending"].includes(s.status))fail("ACCESS_DENIED");return validateSource(await ask("lists.source.preview",{kind:p.kind,snapshot_id:p.token,id:e.id,version:e.version,source_id:s.id,source_version:s.version},signal),p,e,s);}
 };
}

export function heatLevel(n){
 if(n===null)return -1;
 if(!count(n))fail("INVALID_COUNT");
 return [1,10,50,100,200].filter(v=>n>=v).length;
}
export function intersects(a,b){
 return a.left<=b.right&&a.right>=b.left&&a.top<=b.bottom&&a.bottom>=b.top;
}
