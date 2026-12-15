import test from "node:test";
import assert from "node:assert/strict";
import {createLogSync} from "../plugins/UI/dist/log-sync.js";
import {createGatewayAdapter,connectGateway} from "../plugins/UI/dist/gateway-client.js";
const events=[1,2,3].map(i=>({timestamp:"2026-12-14T21:00:00+08:00",type:"INFO",message:String(i)}));
const page=(n,next,through)=>({ok:true,data:{schema:"trlog-sync/1",records:events.slice(n,next).map((event,i)=>({storage_id:String(n+i+1),event})),through:String(through),next_after:String(next),has_more:next<through}});
test("fixed watermark and incremental dedup",async()=>{
 let max=2,calls=[];
 const sync=createLogSync({request:async(cap,p)=>{assert.equal(cap,"logs.list");calls.push(p);const n=Number(p.after),t=p.through===null?max:Number(p.through);return page(n,Math.min(n+1,t),t);}});
 const a=await sync.pull();assert.equal(a.snapshot.rows.length,2);assert.equal(a.snapshot.rows[0].id,"log:1");assert.deepEqual(a.snapshot.rows[0].raw,events[0]);assert.equal(calls[1].through,"2");max=3;assert.equal((await sync.pull()).snapshot.rows.length,3);assert.equal(calls[2].after,"2");assert.equal((await sync.pull()).changed,false);
});
test("invalid cursor and failed page rollback",async()=>{
 const bad=createLogSync({request:async()=>({ok:true,data:{schema:"trlog-sync/1",records:[],through:"2",next_after:"0",has_more:true}})});await assert.rejects(()=>bad.pull());assert.equal(createLogSync(null),null);
 let fail=true,calls=[];const sync=createLogSync({request:async(_c,p)=>{calls.push(p);if(p.after==="1"&&fail)throw Error("network");return page(Number(p.after),Number(p.after)+1,2);}});
 await assert.rejects(()=>sync.pull());fail=false;assert.equal((await sync.pull()).snapshot.rows.length,2);assert.equal(calls[2].after,"0");
});
test("shared gateway route allowlist and bootstrap",async()=>{
 let calls=[];const transport=async(url,opt)=>{calls.push([url,opt]);return {ok:true,json:async()=>({ok:true,data:url.includes("bootstrap")?{token:"B".repeat(43)}:{}})};};
 const g=await connectGateway("A".repeat(43),transport);assert.ok(g);await g.request("logs.list",{after:"0",through:null,limit:200});assert.equal(calls[1][0],"/api/v1/logs?after=0&limit=200");assert.equal(calls[1][1].headers.Authorization,"Bearer "+"B".repeat(43));assert.equal((await g.request("MainCore.log.delete",{})).code,"NOT_SUPPORTED");assert.equal(calls.length,2);
});
