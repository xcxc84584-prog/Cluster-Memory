import assert from "node:assert/strict";
import {chromium} from "playwright";
import {createServer} from "node:http";
import {readFile} from "node:fs/promises";
import {resolve,basename} from "node:path";
const dist=resolve("plugins/UI/dist"),mime={js:"text/javascript",css:"text/css",html:"text/html",svg:"image/svg+xml"};
const server=createServer(async(req,res)=>{if(req.url==="/api/v1/session/bootstrap"){res.writeHead(200,{"Content-Type":"application/json"}).end(JSON.stringify({ok:true,data:{token:"A".repeat(43)}}));return;}if(req.url.startsWith("/api/v1/logs?")){assert.equal(req.headers.authorization,"Bearer "+"A".repeat(43));const p=new URL(req.url,"http://127.0.0.1").searchParams;const after=Number(p.get("after"));const through=p.get("through")===null?data.length:Number(p.get("through"));const next=Math.min(after+200,through);const records=data.slice(after,next).map((event,i)=>({storage_id:String(after+i+1),event}));res.writeHead(200,{"Content-Type":"application/json"}).end(JSON.stringify({ok:true,data:{schema:"trlog-sync/1",records,through:String(through),next_after:String(next),has_more:next<through}}));return;}const pathname=new URL(req.url,"http://127.0.0.1").pathname,name=pathname==="/"? "index.html":pathname.slice(1);if(!/^[a-z0-9.-]+$/.test(name)||basename(name)!==name){res.writeHead(404).end();return;}try{const data=await readFile(resolve(dist,name));res.writeHead(200,{"Content-Type":mime[name.split(".").pop()]||"application/octet-stream"}).end(data);}catch{res.writeHead(404).end();}});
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
  await page.locator("#lm-filter").click();
  await page.locator('[data-filter="component"] .dropdown>.button').click();
  await page.locator('[data-filter="component"] .dropdown-option').filter({hasText:"B："}).click();
  await page.locator('[data-filter="level"] .dropdown>.button').click();await page.locator('[data-filter="level"] .dropdown-option').filter({hasText:"ERROR"}).click();
  await page.locator(".lm-dialog .pm-actions button").last().click();assert.equal(await page.locator(".lm-row").count(),15);
  await page.locator("#lm-batch").click();await page.locator("#lm-all").check();
  await page.locator("#lm-keyword").fill("no results");assert.equal(await page.locator(".lm-row").count(),0);
  await page.locator("#lm-delete").click();assert.equal(await page.locator("#lm-confirm-delete").isDisabled(),true);await page.keyboard.press("Escape");
  await page.locator(".lm-dialog").waitFor({state:"hidden"});
  await page.locator("#lm-keyword").fill("");await page.waitForFunction(()=>document.querySelectorAll(".lm-row").length===15);assert.equal(await page.locator(".lm-row").count(),15);
  await page.locator("#lm-download").click();const promise=page.waitForEvent("download");await page.locator("#lm-confirm-download").click();const download=await promise;assert.equal(download.suggestedFilename(),"cluster-log.json");await page.keyboard.press("Escape");
  await page.locator(".lm-event").first().click();await page.locator(".lm-dialog .button").last().click();assert.equal(await page.locator(".lm-row").count(),25);
  await page.locator("#lm-keyword").fill("");
  await page.locator("#lm-sync").click();
  await page.waitForFunction(()=>!document.querySelector("#lm-sync").disabled);
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));assert.deepEqual(errors,[]);await page.close();
 }
 console.log("Stage 06 log browser checks passed");
}finally{await browser.close();await new Promise(r=>server.close(r));}
