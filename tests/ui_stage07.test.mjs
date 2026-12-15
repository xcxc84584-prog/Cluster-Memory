import test from "node:test";
import assert from "node:assert/strict";
import {queryArgs,emptyFilter,validatePage,validateDetail,validateSource,createListAdapter} from "../plugins/UI/dist/list-model.js";
import {LOCALES,MESSAGES} from "../plugins/UI/dist/i18n.js";
const e={id:"a",type:"tag",name:"A",agent_id:"agent",created_at:"2026-12-14T21:00:00+08:00",version:1,retrieval_count:4,source_count:1};
const args=queryArgs("tag","",emptyFilter(),"created-desc");
const data={schema:"ui-list-page/1",kind:"tag",snapshot_id:"s",total:1,matched:1,total_retrieval_count:"4",items:[e],next_cursor:null,retrieval_coverage:"unavailable"};
test("half-open dates and query contract",()=>{const q=queryArgs("tag","x",{agent:"a",time:"retrieved",start:"2026-12-14",end:"2026-12-14"},"count-desc");assert.equal(q.start,"2026-12-13T16:00:00.000Z");assert.equal(q.end,"2026-12-14T16:00:00.000Z");assert.throws(()=>validatePage(data,"tag",q));assert.throws(()=>queryArgs("tag","",{agent:"",time:"created",start:"2026-12-15",end:"2026-12-14"},"created-desc"));});
test("page limits and identity",()=>{const p=validatePage(data,"tag",args);assert.equal(p.items[0].count,4);assert.throws(()=>validatePage({...data,items:[e,e],matched:2,total:2},"tag",args));assert.throws(()=>validatePage(data,"grammar",args));});
test("source metadata redaction and exact version",()=>{const p=validatePage(data,"tag",args),entry=p.items[0],d={kind:"tag",snapshot_id:"s",id:"a",version:1,definition:"d",notes:"n",updated_at:null,last_retrieved_at:null,sources:[{source_id:"x",status:"denied"}]};assert.equal(validateDetail(d,p,entry).sources[0].status,"denied");assert.throws(()=>validateDetail({...d,sources:[{source_id:"x",status:"denied",path:"secret"}]},p,entry));const s={id:"x",status:"available",version:1};assert.throws(()=>validateSource({...d,source_id:"x",source_version:2,status:"available",text:"x"},p,entry,s));});
test("same adapter routes and unavailable fails closed",async()=>{let calls=[];const api=createListAdapter({request:async(c,p)=>{calls.push(c);return c==="tags.list"?{ok:true,data}:{ok:false,code:"NOT_SUPPORTED"};}});assert.equal((await api.page("tag",args)).matched,1);await assert.rejects(()=>api.page("grammar",queryArgs("grammar","",emptyFilter(),"created-desc")),/NOT_SUPPORTED/);assert.deepEqual(calls,["tags.list","grammars.list"]);await assert.rejects(()=>createListAdapter(null).page("tag",args),/NOT_CONNECTED/);for(const l of LOCALES)assert.deepEqual(Object.keys(MESSAGES[l]),Object.keys(MESSAGES.en));});
import {heatLevel,intersects} from "../plugins/UI/dist/list-model.js";
test("fixed levels, unknown coverage and edge intersection",()=>{
 assert.deepEqual([null,0,1,9,10,49,50,99,100,199,200].map(heatLevel),[-1,0,1,1,2,2,3,3,4,4,5]);
 assert.throws(()=>heatLevel(-1));
 const rect={left:0,right:10,top:5,bottom:7};
 assert.ok(intersects(rect,{...rect,left:10}));
 assert.ok(!intersects(rect,{...rect,left:11,right:12}));
});
import {dateRange,localDay} from "../plugins/UI/dist/list-model.js";
test("calendar and filter use the same selected offset",()=>{
 assert.equal(localDay("2026-12-31T20:00:00Z","+05:45"),"2027-01-01");
 assert.equal(dateRange("2027-01-01","2027-01-01","+05:45").start,"2026-12-31T18:15:00.000Z");
 assert.throws(()=>dateRange("","","-15:00"));
});
