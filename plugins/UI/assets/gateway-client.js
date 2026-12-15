/** Shared authenticated HTTP adapter; no arbitrary URL, target or operation. */
const ROUTES=Object.freeze({"runtime.init":"/api/v1/init","runtime.status":"/api/v1/status","metrics.read":"/api/v1/metrics","dfcs.stats":"/api/v1/dfcs/stats","agents.status":"/api/v1/agents","spaces.list":"/api/v1/spaces","spaces.tree":"/api/v1/spaces/tree","spaces.children":"/api/v1/spaces/children","owner.descriptor":"/api/v1/owner/descriptor","logs.list":"/api/v1/logs","logs.browse":"/api/v1/logs/query","tags.list":"/api/v1/tags","grammars.list":"/api/v1/grammars","lists.detail":"/api/v1/lists/detail","lists.external":"/api/v1/lists/external","lists.source.preview":"/api/v1/lists/source","capabilities.describe":"/api/v1/capabilities"});
export function accessFromLocation(){
 const m=location.hash.match(/^#access=([A-Za-z0-9_-]{43})$/);
 if(m){history.replaceState(null,"",location.pathname+location.search+"#log");return m[1];}
 return null;
}
export function createGatewayAdapter(token,transport=(url,options)=>fetch(url,options),cookie=false){
 if(typeof token!=="string"||!/^[A-Za-z0-9_-]{43}$/.test(token))return null;
 const headers=cookie?{"X-CM-CSRF":token}:{"Authorization":"Bearer "+token};
 const credentials=cookie?"same-origin":"omit";
 return {async eventHead(cursor,signal){
  if(!cookie)return null;
  const r=await transport("/api/v1/events",{headers:{...headers,"Last-Event-ID":cursor},credentials,cache:"no-store",redirect:"error",signal});
  if(!r.ok||!r.headers.get("Content-Type")?.startsWith("text/event-stream"))return null;
  const m=(await r.text()).match(/^data: ([0-9]{1,19})$/m);
  return m?.[1]??null;
 },async revoke(){
  try{return (await transport("/api/v1/session/revoke",{method:"POST",headers,credentials,redirect:"error"})).ok;}catch{return false;}
 },async mutate(cap,payload){
  const route={"spaces.mount":"/api/v1/spaces/mount","spaces.unmount":"/api/v1/spaces/unmount"}[cap];
  if(!cookie||!Object.hasOwn({"spaces.mount":1,"spaces.unmount":1},cap))return {ok:false,code:"NOT_SUPPORTED"};
  try{
   const r=await transport(route,{method:"POST",headers:{...headers,"Content-Type":"application/json"},body:JSON.stringify(payload),cache:"no-store",credentials,redirect:"error"});
   const p=await r.json();return r.ok&&p.ok===true?{ok:true,data:p.data}:{ok:false,code:p.error?.code??p.code??"GATEWAY_UNAVAILABLE"};
  }catch{return {ok:false,code:"OUTCOME_UNKNOWN"};}
 },async request(cap,payload={},signal){
  if(!Object.hasOwn(ROUTES,cap))return {ok:false,code:"NOT_SUPPORTED"};
  const q=new URLSearchParams();
  for(const [k,v] of Object.entries(payload)){if(v!==null&&v!==undefined){if(!["string","number"].includes(typeof v))return {ok:false,code:"INVALID_ARGUMENT"};q.set(k,String(v));}}
  try{
   const r=await transport(ROUTES[cap]+(q.size?"?"+q.toString():""),{method:"GET",headers,cache:"no-store",credentials,redirect:"error",signal});
   const p=await r.json();return r.ok&&p.ok===true?{ok:true,data:p.data}:{ok:false,code:p.error?.code??p.code??"GATEWAY_UNAVAILABLE"};
  }catch{return {ok:false,code:"GATEWAY_UNAVAILABLE"};}
 }};
}
export async function connectGateway(bootstrap,transport=(url,options)=>fetch(url,options)){
 if(!bootstrap)return null;
 try{const r=await transport("/api/v1/session/bootstrap",{method:"POST",headers:{"Content-Type":"application/json","X-CM-Session":"cookie"},body:JSON.stringify({bootstrap}),cache:"no-store",credentials:"same-origin",redirect:"error"});
 const p=await r.json();if(!r.ok||p.ok!==true)return null;return createGatewayAdapter(p.data.csrf??p.data.token,transport,!!p.data.csrf);}catch{return null;}
}
