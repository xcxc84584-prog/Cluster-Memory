/** Shared authenticated HTTP adapter; no arbitrary URL, target or operation. */
const ROUTES=Object.freeze({"runtime.status":"/api/v1/status","metrics.read":"/api/v1/metrics","agents.status":"/api/v1/agents","spaces.list":"/api/v1/spaces","owner.descriptor":"/api/v1/owner/descriptor","logs.list":"/api/v1/logs","logs.browse":"/api/v1/logs/query","tags.list":"/api/v1/tags","grammars.list":"/api/v1/grammars","lists.detail":"/api/v1/lists/detail","lists.source.preview":"/api/v1/lists/source","capabilities.describe":"/api/v1/capabilities"});
export function accessFromLocation(){
 const m=location.hash.match(/^#access=([A-Za-z0-9_-]{43})$/);
 if(m){history.replaceState(null,"",location.pathname+location.search+"#log");return m[1];}
 return null;
}
export function createGatewayAdapter(token,transport=(url,options)=>fetch(url,options)){
 if(typeof token!=="string"||!/^[A-Za-z0-9_-]{43}$/.test(token))return null;
 return {async request(cap,payload={},signal){
  if(!Object.hasOwn(ROUTES,cap))return {ok:false,code:"NOT_SUPPORTED"};
  const q=new URLSearchParams();
  for(const [k,v] of Object.entries(payload)){if(v!==null&&v!==undefined){if(!["string","number"].includes(typeof v))return {ok:false,code:"INVALID_ARGUMENT"};q.set(k,String(v));}}
  try{
   const r=await transport(ROUTES[cap]+(q.size?"?"+q.toString():""),{method:"GET",headers:{"Authorization":"Bearer "+token},cache:"no-store",credentials:"omit",redirect:"error",signal});
   const p=await r.json();return r.ok&&p.ok===true?{ok:true,data:p.data}:{ok:false,code:p.error?.code??p.code??"GATEWAY_UNAVAILABLE"};
  }catch{return {ok:false,code:"GATEWAY_UNAVAILABLE"};}
 }};
}
export async function connectGateway(bootstrap,transport=(url,options)=>fetch(url,options)){
 if(!bootstrap)return null;
 try{const r=await transport("/api/v1/session/bootstrap",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({bootstrap}),cache:"no-store",credentials:"omit",redirect:"error"});
 const p=await r.json();if(!r.ok||p.ok!==true)return null;return createGatewayAdapter(p.data.token,transport);}catch{return null;}
}
