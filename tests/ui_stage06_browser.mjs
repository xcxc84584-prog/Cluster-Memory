import assert from "node:assert/strict";
import {chromium} from "playwright";
import {createServer} from "node:http";
import {readFile} from "node:fs/promises";
import {resolve,basename} from "node:path";
async function waitUntil(check,label){const deadline=Date.now()+15000;while(Date.now()<deadline){if(await check())return;await new Promise(r=>setTimeout(r,50));}assert.fail("Timed out: "+label);}
const dist=resolve("plugins/UI/dist"),mime={js:"text/javascript",css:"text/css",html:"text/html",svg:"image/svg+xml"};
const server=createServer(async(req,res)=>{if(req.url==="/api/v1/session/bootstrap"){res.writeHead(200,{"Content-Type":"application/json"}).end(JSON.stringify({ok:true,data:{token:"A".repeat(43)}}));return;}if(req.url.startsWith("/api/v1/logs/query?")){
 assert.equal(req.headers.authorization,"Bearer "+"A".repeat(43));
 const p=new URL(req.url,"http://127.0.0.1").searchParams,through=p.get("through")??String(data.length);
 if(p.get("head")==="1"){res.writeHead(200,{"Content-Type":"application/json"}).end(JSON.stringify({ok:true,data:{schema:"trlog-head/1",through:String(data.length)}}));return;}
 const ids=p.has("ids")?new Set(p.get("ids").split(",")):null;
 let found=data.map((event,i)=>({storage_id:String(i+1),event,time_valid:true})).filter(r=>Number(r.storage_id)<=Number(through)&&(!ids||ids.has(r.storage_id)));
 if(p.get("operation"))found=found.filter(r=>r.event.operation_id===p.get("operation"));
 else found=found.filter(r=>["level","component","agent"].every(k=>!p.has(k)||p.get(k)==="all"||p.get(k)===(k==="agent"?r.event.agent_id:r.event[k]))&&JSON.stringify(r.event).toLowerCase().includes((p.get("keyword")??"").toLowerCase()));
 const total=found.length,warn=found.filter(r=>r.event.level==="WARN").length,error=found.filter(r=>r.event.level==="ERROR").length;
 const stats=p.get("stats")==="0"?null:{total,warn,error,invalid_time:0,bins:Array.from({length:24},()=>({normal:0,warn:0,error:0}))};
 const asc=p.get("order")==="asc",n=Number(p.get("limit")??25);
 found.sort((a,b)=>(asc?1:-1)*(Number(a.storage_id)-Number(b.storage_id)));
 if(p.has("cursor")){const id=Number(p.get("cursor").split(":")[1]);found=found.filter(r=>asc?Number(r.storage_id)>id:Number(r.storage_id)<id);}
 const records=found.slice(0,n),next_cursor=found.length>n?Date.parse(records.at(-1).event.timestamp)+":"+records.at(-1).storage_id:null;
 res.writeHead(200,{"Content-Type":"application/json"}).end(JSON.stringify({ok:true,data:{schema:"trlog-browse/1",records,through,next_cursor,stats}}));return;
}const pathname=new URL(req.url,"http://127.0.0.1").pathname,name=pathname==="/"? "index.html":pathname.slice(1);if(!/^[a-z0-9.-]+$/.test(name)||basename(name)!==name){res.writeHead(404).end();return;}try{const data=await readFile(resolve(dist,name));res.writeHead(200,{"Content-Type":mime[name.split(".").pop()]||"application/octet-stream"}).end(data);}catch{res.writeHead(404).end();}});
await new Promise(r=>server.listen(0,"127.0.0.1",r));const browser=await chromium.launch({headless:true});
const data=Array.from({length:30},(_,i)=>({event_id:"test-"+i,timestamp:"2026-12-14T21:00:00+08:00",component:i%2?"B":"DE",level:i%2?"ERROR":"INFO",operation_id:"op",sequence:i,message:"English test "+i,agent_id:"test_agent"}));
try{
 for(const width of [320,390,1280]){
  const page=await browser.newPage({viewport:{width,height:760},reducedMotion:"reduce"});const errors=[];page.on("pageerror",e=>errors.push(String(e)));
  await page.goto("http://127.0.0.1:"+server.address().port+"/?view=gateway#access="+"A".repeat(43));await page.locator("#sidebar-edge").click();
  assert.equal(await page.locator("#lm-import").count(),0);
  assert.ok(!page.url().includes("access="));
  await page.locator(".lm-row").first().waitFor();assert.equal(await page.locator(".lm-row").count(),25);
  assert.equal(await page.locator(".lm-row input").count(),0);
  await page.locator("#lm-pause").click();
  await page.locator(".lm-pager button").last().click();await waitUntil(async()=>await page.locator(".lm-row").count()===5,"row count 5");
  await page.locator(".lm-pager button").first().click();await waitUntil(async()=>await page.locator(".lm-row").count()===25,"row count 25");
  await page.locator("#lm-keyword").fill("English test 0");await waitUntil(async()=>await page.locator(".lm-row").count()===1,"row count 1");await page.locator("#lm-keyword").fill("");await waitUntil(async()=>await page.locator(".lm-row").count()===25,"row count 25");
  await page.locator("#lm-filter").click();
  await page.locator('[data-filter="component"] .dropdown>.button').click();
  await page.locator('[data-filter="component"] .dropdown-option').filter({hasText:"B："}).click();
  await page.locator('[data-filter="level"] .dropdown>.button').click();await page.locator('[data-filter="level"] .dropdown-option').filter({hasText:"ERROR"}).click();
  await page.locator(".lm-dialog .pm-actions button").last().click();await waitUntil(async()=>await page.locator(".lm-row").count()===15,"row count 15");
  await page.locator("#lm-batch").click();await page.locator("#lm-all").check();
  await page.locator("#lm-keyword").fill("no results");await waitUntil(async()=>(await page.locator(".lm-summary").textContent()).includes("結果 0"),"empty global query");assert.equal(await page.locator(".lm-row").count(),0);
  await page.locator("#lm-delete").click();assert.equal(await page.locator("#lm-confirm-delete").isDisabled(),true);await page.keyboard.press("Escape");
  await page.locator(".lm-dialog").waitFor({state:"hidden"});
  await page.locator("#lm-keyword").fill("");await waitUntil(async()=>await page.locator(".lm-row").count()===15,"row count 15");assert.equal(await page.locator(".lm-row").count(),15);
  await page.locator("#lm-download").click();const promise=page.waitForEvent("download");await page.locator("#lm-confirm-download").click();const download=await promise;assert.equal(download.suggestedFilename(),"cluster-log.json");await page.keyboard.press("Escape");
  await page.locator(".lm-event").first().click();await page.locator(".lm-dialog .button").last().click();await waitUntil(async()=>await page.locator(".lm-row").count()===25,"row count 25");
  await page.locator("#lm-keyword").fill("");
  await page.locator("#lm-sync").click();
  await waitUntil(async()=>await page.locator("#lm-sync").isEnabled(),"sync finished");
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));assert.deepEqual(errors,[]);await page.close();
 }
 console.log("Stage 06 log browser checks passed");
}finally{await browser.close();await new Promise(r=>server.close(r));}
