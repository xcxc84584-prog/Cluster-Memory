import test from "node:test";
import assert from "node:assert/strict";
import {createLogSync} from "../plugins/UI/dist/log-sync.js";
const events=[1,2,3].map(i=>({timestamp:"2026-12-14T21:00:00+08:00",type:"INFO",message:String(i)}));
test("fixed watermark, incremental dedup, legacy ID and raw preservation",async()=>{
 let max=2,calls=[];
 const sync=createLogSync("A".repeat(43),async(url,opt)=>{
  assert.equal(url,"/__cm_log/sync");assert.equal(opt.method,"POST");
  const p=JSON.parse(opt.body);calls.push(p);const n=Number(p.after),through=p.through===null?max:Number(p.through),next=Math.min(n+1,through);
  return {ok:true,json:async()=>({ok:true,data:{schema:"trlog-sync/1",records:events.slice(n,next).map((event,i)=>({storage_id:String(n+i+1),event})),through:String(through),next_after:String(next),has_more:next<through}})};
 });
 const a=await sync.pull();assert.equal(a.snapshot.rows.length,2);assert.equal(a.snapshot.rows[0].id,"log:1");assert.deepEqual(a.snapshot.rows[0].raw,events[0]);assert.equal(calls[1].through,"2");
 max=3;const b=await sync.pull();assert.equal(b.snapshot.rows.length,3);assert.equal(calls[2].after,"2");assert.equal((await sync.pull()).changed,false);
});
test("malformed cursor rejected and no token unavailable",async()=>{
 const sync=createLogSync("A".repeat(43),async()=>({ok:true,json:async()=>({ok:true,data:{schema:"trlog-sync/1",records:[],through:"2",next_after:"0",has_more:true}})}));await assert.rejects(()=>sync.pull());
 assert.equal(createLogSync(null),null);
});
test("failed page never commits cursor or partial rows",async()=>{
 let fail=true,calls=[];
 const sync=createLogSync("A".repeat(43),async(_url,opt)=>{
  const p=JSON.parse(opt.body);calls.push(p);if(p.after==="1"&&fail)throw Error("network");
  const n=Number(p.after),next=n+1;return {ok:true,json:async()=>({ok:true,data:{schema:"trlog-sync/1",records:[{storage_id:String(next),event:events[n]}],through:"2",next_after:String(next),has_more:next<2}})};
 });
 await assert.rejects(()=>sync.pull());fail=false;const r=await sync.pull();assert.equal(calls[2].after,"0");assert.equal(r.snapshot.rows.length,2);
});
