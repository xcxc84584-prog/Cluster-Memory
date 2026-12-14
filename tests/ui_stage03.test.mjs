import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {INIT_SCHEMA,STAGES,initialState,startRun,applyEvent,failState,percent,label,fromSnapshot,safeError} from "../plugins/UI/dist/loading-state.js";
const event=(stage,sequence,progress=1,status="complete",verified=true,run_id="r1",error_code=null)=>({schema:INIT_SCHEMA,type:"stage",run_id,stage,sequence,status,progress,verified,error_code});
const ready=(run_id="r1")=>({schema:INIT_SCHEMA,type:"ready",run_id,verified:true});
test("weighted progress and explicit verification",()=>{
 let s=startRun("r1");assert.equal(percent(s),0);
 for(const [i,stage] of STAGES.entries()){
  s=applyEvent(s,event(stage.id,1));
  assert.equal(percent(s),[15,30,50,68,85,99][i]);
 }
 assert.equal(label(s),"Verifying");assert.equal(s.phase,"running");
 s=applyEvent(s,ready());assert.equal(percent(s),100);assert.equal(label(s),"Ready");
});
test("parallel updates, duplicates, old runs and regression",()=>{
 let s=startRun("r1");s=applyEvent(s,event("tags",5,.5,"running",false));assert.equal(percent(s),9);
 s=applyEvent(s,event("storage",1));assert.equal(percent(s),29);
 for(const bad of [event("tags",4,.8,"running",false),event("tags",5,.9,"running",false),event("tags",6,.2,"running",false),event("tags",6,1,"complete",false),event("tags",6,1,"complete",true,"r0"),event("__proto__",7),ready()])assert.equal(applyEvent(s,bad),s);
 s=applyEvent(s,event("tags",7));assert.equal(percent(s),38);
 assert.equal(applyEvent(s,event("tags",8,0,"running",false)),s);
});
test("failure freezes progress and retry resets only on new run",()=>{
 let s=startRun("r1");s=applyEvent(s,event("engine",1));
 s=applyEvent(s,event("permission",1,0,"failed",false,"r1","ACCESS_DENIED"));assert.equal(s.phase,"failed");assert.equal(percent(s),15);
 assert.equal(applyEvent(s,event("permission",2)),s);assert.equal(applyEvent(s,ready()),s);
 assert.equal(percent(startRun("r2")),0);assert.equal(safeError("private/path/token"),"Initialization failed.");
 assert.equal(failState(initialState(),"NOT_CONNECTED").phase,"failed");
});
test("snapshot bounds, malformed inputs and final gate",()=>{
 assert.throws(()=>fromSnapshot({schema:INIT_SCHEMA,run_id:"bad/path",events:[]}));
 assert.throws(()=>fromSnapshot({schema:INIT_SCHEMA,run_id:"r1",events:Array(257).fill(null)}));
 const s=fromSnapshot({schema:INIT_SCHEMA,run_id:"r1",events:[ready(),event("engine",1)]});
 assert.equal(percent(s),15);assert.equal(s.phase,"running");
 const x=startRun("r1");for(const p of [NaN,Infinity,-1,1.1,"1"])assert.equal(applyEvent(x,event("engine",1,p)),x);
});
test("canonical loading logo has same geometry, fixed sequence and reduced motion",()=>{
 const staticSvg=readFileSync(new URL("../plugins/UI/dist/logo.svg",import.meta.url),"utf8");
 const animated=readFileSync(new URL("../plugins/UI/dist/loading-logo.svg",import.meta.url),"utf8");
 assert.equal(animated.replace(/  <style>[\s\S]*?<\/style>\n/,""),staticSvg);
 assert.match(animated,/prefers-reduced-motion:no-preference/);
 assert.deepEqual([...animated.matchAll(/nth-of-type\((\d+)\)/g)].map(x=>Number(x[1])-1),[4,1,5,7,3,0,2,8,6]);
});
