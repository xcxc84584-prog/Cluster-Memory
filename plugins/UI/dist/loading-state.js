/** Pure initialization CP/VU/AE. Adapter events are advisory display evidence, never authority. */
export const INIT_SCHEMA="ui-init/1";
export const STAGES=Object.freeze([["engine",15,"Initializing"],["permission",15,"Verifying access"],["storage",20,"Mounting"],["tags",18,"Loading tags"],["grammar",17,"Loading grammar"],["integrity",15,"Verifying"]].map(([id,weight,label])=>Object.freeze({id,weight,label})));
const ID=/^[A-Za-z0-9_-]{1,128}$/;
const ERRORS=Object.freeze({
  NOT_CONNECTED:"Runtime is not connected.",
  RUNTIME_UNAVAILABLE:"Runtime is unavailable.",
  ACCESS_DENIED:"Access verification failed.",
  INTEGRITY_FAILED:"Integrity verification failed.",
  INVALID_EVENT:"Initialization status could not be verified.",
  INITIALIZATION_FAILED:"Initialization failed.",
  CONNECTION_LOST:"Initialization connection was lost."
});
export const safeError=code=>Object.hasOwn(ERRORS,code)?ERRORS[code]:ERRORS.INITIALIZATION_FAILED;
const errorCode=code=>typeof code==="string"&&Object.hasOwn(ERRORS,code)?code:"INITIALIZATION_FAILED";
const goodId=x=>typeof x==="string"&&ID.test(x);
const goodSeq=x=>Number.isSafeInteger(x)&&x>=0;
const progress=x=>typeof x==="number"&&Number.isFinite(x)&&x>=0&&x<=1;
const object=x=>x!==null&&typeof x==="object"&&!Array.isArray(x);
const exact=(x,keys)=>object(x)&&Object.keys(x).length===keys.length&&keys.every(k=>Object.hasOwn(x,k));
export function initialState(){
  return {runId:null,phase:"waiting",stages:Object.fromEntries(STAGES.map(x=>[x.id,{sequence:-1,progress:0,status:"pending"}])),error:null};
}
export function startRun(runId){
  if(!goodId(runId))throw new RangeError("Invalid initialization run ID");
  return {...initialState(),runId,phase:"running"};
}
export function failState(s,code){
  if(s.phase==="ready"||s.phase==="failed")return s;
  return {...s,phase:"failed",error:errorCode(code)};
}
export function applyEvent(s,e){
  if(!object(e)||e.schema!==INIT_SCHEMA||s.phase!=="running"||e.run_id!==s.runId)return s;
  if(e.type==="stage"){
    if(!exact(e,["schema","type","run_id","stage","sequence","status","progress","verified","error_code"]))return s;
    if(typeof e.stage!=="string"||!Object.hasOwn(s.stages,e.stage)||!goodSeq(e.sequence)||!progress(e.progress)||typeof e.verified!=="boolean")return s;
    const prev=s.stages[e.stage];
    if(e.sequence<=prev.sequence||prev.status==="complete")return s;
    if(e.status==="failed")return failState(s,e.error_code);
    if(e.error_code!==null||!["running","complete"].includes(e.status)||e.progress<prev.progress)return s;
    if(e.status==="complete"&&(!e.verified||e.progress!==1))return s;
    if(e.status==="running"&&e.verified)return s;
    return {...s,stages:{...s.stages,[e.stage]:{sequence:e.sequence,progress:e.progress,status:e.status}}};
  }
  if(e.type==="ready"){
    if(!exact(e,["schema","type","run_id","verified"])||e.verified!==true||!STAGES.every(x=>s.stages[x.id].status==="complete"))return s;
    return {...s,phase:"ready"};
  }
  return s;
}
export function percent(s){
  if(s.phase==="ready")return 100;
  return Math.min(99,Math.floor(STAGES.reduce((sum,x)=>sum+x.weight*s.stages[x.id].progress,0)+1e-8));
}
export function label(s){
  if(s.phase==="failed")return "Failed";
  if(s.phase==="ready")return "Ready";
  if(s.phase==="waiting")return "Connecting";
  const running=STAGES.find(x=>s.stages[x.id].status==="running");
  return (running??STAGES.find(x=>s.stages[x.id].status!=="complete"))?.label??"Verifying";
}
/** A bounded snapshot from the adapter. Reject invalid/stale events; never infer Ready. */
export function fromSnapshot(snapshot){
  if(!exact(snapshot,["schema","run_id","events"])||snapshot.schema!==INIT_SCHEMA||!goodId(snapshot.run_id)||!Array.isArray(snapshot.events)||snapshot.events.length>256)
    throw new RangeError("Invalid initialization snapshot");
  let s=startRun(snapshot.run_id);
  for(const e of snapshot.events)s=applyEvent(s,e);
  return s;
}
