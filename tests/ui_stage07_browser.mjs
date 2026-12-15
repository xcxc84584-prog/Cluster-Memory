import assert from "node:assert/strict";
import {chromium} from "playwright";
import {createServer} from "node:http";
import {readFile} from "node:fs/promises";
import {resolve} from "node:path";
const root=resolve("plugins/UI/dist"),mime={js:"text/javascript",css:"text/css",html:"text/html",svg:"image/svg+xml"};
const server=createServer(async(req,res)=>{
 const u=new URL(req.url,"http://127.0.0.1"),json=(status,data)=>res.writeHead(status,{"Content-Type":"application/json"}).end(JSON.stringify(data));
 if(u.pathname==="/api/v1/session/bootstrap")return json(200,{ok:true,data:{token:"A".repeat(43)}});
 if(u.pathname==="/api/v1/logs/query")return json(200,{ok:true,data:u.searchParams.get("head")==="1"?{schema:"trlog-head/1",through:"0"}:{schema:"trlog-browse/1",records:[],through:"0",next_cursor:null,stats:{total:0,warn:0,error:0,invalid_time:0,bins:Array.from({length:24},()=>({normal:0,warn:0,error:0}))}}});
 if(u.pathname==="/api/v1/tags"){assert.equal(req.headers.authorization,"Bearer "+"A".repeat(43));return json(200,{ok:true,data:{schema:"ui-list-page/1",kind:"tag",snapshot_id:"s",total:1,matched:1,total_retrieval_count:"4",items:[{id:"a",type:"tag",name:"Tag A",agent_id:"agent",created_at:"2026-12-14T21:00:00+08:00",version:1,retrieval_count:4,source_count:101}],next_cursor:null}});}
 if(u.pathname==="/api/v1/lists/detail"){const offset=Number(u.searchParams.get("source_cursor")??"0");assert.ok([0,100].includes(offset));return json(200,{ok:true,data:{kind:"tag",snapshot_id:"s",id:"a",version:1,definition:"Definition",notes:"Notes",updated_at:null,last_retrieved_at:null,sources:Array.from({length:offset===0?100:1},(_,i)=>({source_id:"source-"+(offset+i),status:"pending",version:1})),next_source_cursor:offset===0?"100":null}});}
 if(u.pathname==="/api/v1/grammars")return json(501,{ok:false,error:{code:"NOT_SUPPORTED"}});
 const n=u.pathname==="/"? "index.html":u.pathname.slice(1);if(!/^[a-z0-9.-]+$/.test(n))return res.writeHead(404).end();
 try{res.writeHead(200,{"Content-Type":mime[n.split(".").pop()]||"application/octet-stream"}).end(await readFile(resolve(root,n)));}catch{res.writeHead(404).end();}
});
await new Promise(r=>server.listen(0,"127.0.0.1",r));const browser=await chromium.launch({headless:true});
try{for(const width of [320,390,1280]){const p=await browser.newPage({viewport:{width,height:760},reducedMotion:"reduce"});const errors=[];p.on("pageerror",e=>errors.push(String(e)));await p.goto("http://127.0.0.1:"+server.address().port+"/?view=gateway#access="+"A".repeat(43));await p.locator('[data-route="tags"]').click();await p.locator(".sl-row").first().waitFor();assert.equal(await p.locator(".sl-row").count(),1);await p.locator("#sidebar-edge").click();await p.locator(".sl-row").first().click();await p.locator(".sl-detail-body").getByText("Definition",{exact:true}).waitFor();assert.equal(await p.locator(".sl-source").count(),100);await p.locator(".sl-detail-body .pm-actions button").last().click();await p.locator(".sl-detail-body").getByText("101–101 / 101",{exact:true}).waitFor();assert.equal(await p.locator(".sl-source").count(),1);await p.locator(".sl-detail-body .pm-actions button").first().click();await p.locator(".sl-detail-body").getByText("1–100 / 101",{exact:true}).waitFor();await p.keyboard.press("Escape");await p.locator("#sl-matrix").click();
assert.equal(await p.locator(".sl-row").count(),0);
await p.locator("#sl-box").click();
const cell=p.locator(".matrix .heat");
await cell.focus();await p.keyboard.press("Space");
assert.equal(await cell.getAttribute("aria-pressed"),"true");
await cell.click();
await p.locator(".selection-list button").click();
await p.locator(".sl-detail-body").getByText("Definition",{exact:true}).waitFor();
await p.locator(".sl-detail-body .pm-actions button").last().click();
await p.locator(".sl-detail-body").getByText("101–101 / 101",{exact:true}).waitFor();
await p.locator("[data-sl-return]").click();
await p.locator(".selection-list button").waitFor();
assert.equal(await p.locator(".selection-list button").first().evaluate(e=>e===document.activeElement),true);
await p.keyboard.press("Escape");
await p.locator("#sl-list").click();
await p.locator('[data-kind="grammar"]').click();await p.locator(".sl-page > .sl-notice").filter({hasText:"正式授權清單接口尚未接通"}).waitFor();assert.equal(await p.locator(".sl-row").count(),0);assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));assert.deepEqual(errors,[]);await p.close();}}finally{await browser.close();await new Promise(r=>server.close(r));}
