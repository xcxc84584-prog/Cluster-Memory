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

import {createLogBrowser} from "../plugins/UI/dist/log-sync.js";
test("global browser fetches one page only and head is lightweight",async()=>{
 const calls=[],stats={total:10026,warn:0,error:0,invalid_time:0,bins:Array.from({length:24},()=>({normal:0,warn:0,error:0}))};
 const b=createLogBrowser({request:async(cap,p)=>{assert.equal(cap,"logs.browse");calls.push(p);if(p.head)return {ok:true,data:{schema:"trlog-head/1",through:"10026"}};return {ok:true,data:{schema:"trlog-browse/1",through:"10026",records:[{storage_id:"10026",event:events[0],time_valid:true}],next_cursor:"1797267600000:10026",stats}};}});
 const page=await b.query({limit:25,stats:"1"});assert.equal(page.stats.total,10026);assert.equal(page.rows.length,1);assert.equal(calls.length,1);assert.equal(await b.head(),"10026");assert.deepEqual(calls[1],{head:"1"});
});
test("bounded export traverses requested scope only",async()=>{
 const calls=[];const b=createLogBrowser({request:async(cap,p)=>{calls.push(p);const n=p.cursor?1:0;return {ok:true,data:{schema:"trlog-browse/1",through:"2",records:[{storage_id:String(n+1),event:events[n],time_valid:true}],next_cursor:n===0?"1797267600000:1":null,stats:null}};}});
 const out=await b.collect({keyword:"scope",through:"2",order:"asc"});assert.equal(out.length,2);assert.equal(calls.length,2);assert.equal(calls[1].through,"2");assert.equal(calls[1].keyword,"scope");
});

test("Global log facets and selection validate exact snapshot and bounded unique IDs",async()=>{
 const options={level:["INFO"],method:["GET"],status:["200"],agent:["older-agent"],component:["B"]};
 const truncated=Object.fromEntries(Object.keys(options).map(k=>[k,false]));
 let ids=["1","2"],token="2";
 const b=createLogBrowser({request:async(cap,p)=>{
  assert.equal(cap,"logs.browse");
  return {ok:true,data:p.facets?{schema:"trlog-facets/1",through:token,options,truncated}:{schema:"trlog-selection/1",through:token,ids}};
 }});
 assert.deepEqual((await b.facets("2")).options.agent,["older-agent"]);
 assert.deepEqual(await b.selectIds({through:"2"}),["log:1","log:2"]);
 ids=["1","1"];await assert.rejects(()=>b.selectIds({through:"2"}),/INVALID_SYNC/);
 ids=["3"];await assert.rejects(()=>b.selectIds({through:"2"}),/INVALID_SYNC/);
 token="3";await assert.rejects(()=>b.facets("2"),/INVALID_SYNC/);
});
