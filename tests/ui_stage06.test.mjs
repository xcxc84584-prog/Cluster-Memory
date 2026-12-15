import test from "node:test";
import assert from "node:assert/strict";
import {makeSnapshot,emptyFilters,rangeOf,dayRange,queryLogs,timeline,eventChain,selectScope,encodeDictionary,decodeDictionary,exportPlan,exportBlob,prepareDelete} from "../plugins/UI/dist/log-model.js";
import {LOCALES,MESSAGES} from "../plugins/UI/dist/i18n.js";
const events=[{event_id:"a",timestamp:"2026-12-14T21:00:00+08:00",component:"B",level:"ERROR",operation_id:"op",sequence:1,message:"English error",http_status:403,http_method:"GET",agent_id:"a"},{event_id:"b",timestamp:"2026-12-14T20:59:59+08:00",component:"B",level:"INFO",operation_id:"op",sequence:2,parent_event_id:"a",message:"English info"},{event_id:"c",timestamp:"2026-12-15T00:00:00+08:00",component:"DE",level:"ERROR",operation_id:"other",parent_event_id:"missing",message:"Raw"}];
test("AND filter and explicit time zone",()=>{
 const s=makeSnapshot(events),filters={...emptyFilters(),component:"B",level:"ERROR"};
 assert.deepEqual(queryLogs(s,{filters}).map(r=>r.id),["a"]);
 assert.deepEqual(queryLogs(s,{range:rangeOf("2026-12-14T21:00","2026-12-14T21:00")}).map(r=>r.id),["a"]);
 assert.throws(()=>rangeOf("2026-02-30T00:00",""));assert.throws(()=>rangeOf("2026-12-15T00:00","2026-12-14T00:00"));
 assert.equal(timeline(queryLogs(s,{filters}),"2026-12-14")[21].error,1);
 assert.equal(queryLogs(s,{filters,operation:"op"}).length,2);
 assert.equal(dayRange("2026-12-14",21).end-dayRange("2026-12-14",21).start,3599999);
});
test("causal order and missing parent",()=>{
 const s=makeSnapshot(events);assert.deepEqual(eventChain(s,"op").rows.map(r=>r.id),["a","b"]);assert.deepEqual(eventChain(s,"other").missing,["missing"]);
 const c=makeSnapshot([{...events[0],parent_event_id:"b"},events[1]]);assert.equal(eventChain(c,"op").cycle,true);
});
test("exact scope, unique immutable delete IDs and import rejects",()=>{
 const s=makeSnapshot(events),selected=new Set(["a","c"]),range=dayRange("2026-12-14");
 assert.deepEqual(selectScope(s,queryLogs(s),selected,"selected",range).map(x=>x.event_id),["a"]);
 const p=prepareDelete([events[0],events[0],events[2]]);assert.deepEqual(p.ids,["a","c"]);assert.equal(p.allowed,false);assert.ok(Object.isFrozen(p.ids));
 assert.throws(()=>makeSnapshot([events[0],events[0]]));assert.throws(()=>makeSnapshot([{...events[0],timestamp:"2026-12-14T21:00:00"}]));
});
test("dictionary roundtrip preserves missing/null, nested values and dangerous property names",()=>{
 const a=Array.from({length:60},(_,i)=>({event_id:String(i),timestamp:"2026-12-14T21:00:00+08:00",component:"LONG_COMPONENT_NAME",agent_id:"long_repeated_agent",n:i,meta:{x:[1,null]},...(i%2?{optional:null}:{}),...Object.fromEntries([["__proto__","safe"]])}));
 const d=encodeDictionary(a);assert.deepEqual(decodeDictionary(JSON.parse(JSON.stringify(d))),a);
 const plan=exportPlan(a,"dictionary");assert.equal(plan.format,"dictionary");assert.ok(plan.dictBytes<plan.rawBytes);
 const bad=JSON.parse(JSON.stringify(d));const k=Object.keys(bad.dictionaries)[0];bad.rows[0][bad.fields.indexOf(k)]=999999;assert.throws(()=>decodeDictionary(bad));
 assert.equal(exportPlan([{}],"dictionary").format,"raw");
});
test("GZIP roundtrip and actual bytes",async()=>{
 const p=exportPlan(events,"gzip");const blob=await exportBlob(p);const text=await new Response(blob.stream().pipeThrough(new DecompressionStream("gzip"))).text();const decoded=JSON.parse(text);assert.deepEqual(Array.isArray(decoded)?decoded:decodeDictionary(decoded),events);
});
test("six dictionary keys match",()=>{for(const l of LOCALES)assert.deepEqual(Object.keys(MESSAGES[l]),Object.keys(MESSAGES.en));});

test("dictionary expansion and millisecond range are bounded",()=>{
 const bomb={schema:"cluster-log-dictionary/v1",fields:["message"],dictionaries:{message:["x".repeat(100000)]},rows:Array.from({length:50},()=>[0])};assert.throws(()=>decodeDictionary(bomb));
 const r=rangeOf("2026-12-14T21:00:00.001","2026-12-14T21:59:59.999");assert.equal(r.end-r.start,3599998);
});
