import assert from "node:assert/strict";
import {chromium} from "playwright";
import {createServer} from "node:http";
import {readFile} from "node:fs/promises";
import {resolve,basename} from "node:path";
const dist=resolve("plugins/UI/dist");
const mime={js:"text/javascript",css:"text/css",html:"text/html",svg:"image/svg+xml"};
const server=createServer(async(req,res)=>{
  const pathname=new URL(req.url,"http://127.0.0.1").pathname;
  const name=pathname==="/"? "index.html":pathname.slice(1);
  if(!/^[a-z0-9.-]+$/.test(name)||basename(name)!==name){res.writeHead(404).end();return;}
  try{res.writeHead(200,{"Content-Type":mime[name.split(".").pop()]||"application/octet-stream"}).end(await readFile(resolve(dist,name)));}
  catch{res.destroy();}
});
await new Promise(r=>server.listen(0,"127.0.0.1",r));
const browser=await chromium.launch({headless:true});
try{
 for(const viewport of [{width:320,height:680},{width:680,height:320},{width:1280,height:800}]){
  const page=await browser.newPage({viewport,reducedMotion:"reduce"});
  const errors=[];page.on("pageerror",e=>errors.push(String(e)));
  await page.goto("http://127.0.0.1:"+server.address().port);
  await page.locator(".loading-error").waitFor({state:"visible"});
  assert.equal(await page.locator(".loading-number").textContent(),"0%");
  assert.equal(await page.locator(".loading-label").textContent(),"Failed");
  assert.equal(await page.locator(".loading-retry").isVisible(),false);
  assert.equal(await page.locator("#design-root").isVisible(),false);
  const before=await page.locator(".loading-logo").boundingBox();
  assert.ok(Math.abs(before.x+before.width/2-viewport.width/2)<1);
  assert.ok(Math.abs(before.y+before.height/2-viewport.height/2)<1);
  // Test-only injected adapter: not present in production.
  await page.evaluate(async()=>{
   const {mountLoading}=await import("/loading.js");
   const {STAGES,INIT_SCHEMA}=await import("/loading-state.js");
   window.testEvents=null;window.testReady=0;
   const mock={request:async()=>({ok:true,data:{schema:INIT_SCHEMA,run_id:"test-run",events:[]}})};
   mountLoading({adapter:mock,onReady:()=>window.testReady++,subscribe:(_id,onEvent)=>{window.testEvents=onEvent;return ()=>{};}});
   window.testStage=(stage)=>window.testEvents({schema:INIT_SCHEMA,type:"stage",run_id:"test-run",stage,sequence:1,status:"complete",progress:1,verified:true,error_code:null});
   window.testFinish=()=>window.testEvents({schema:INIT_SCHEMA,type:"ready",run_id:"test-run",verified:true});
  });
  await page.waitForFunction(()=>typeof window.testEvents==="function");
  await page.evaluate(()=>window.testStage("engine"));
  assert.equal(await page.locator(".loading-number").textContent(),"15%");
  const after=await page.locator(".loading-logo").boundingBox();
  assert.deepEqual(after,before);
  await page.evaluate(()=>window.testFinish());assert.equal(await page.locator("#loading-root").isVisible(),true);
  await page.evaluate(()=>{for(const s of ["permission","storage","tags","grammar","integrity"])window.testStage(s);});
  assert.equal(await page.locator(".loading-number").textContent(),"99%");
  await page.evaluate(()=>window.testFinish());assert.equal(await page.locator("#loading-root").isVisible(),false);
  assert.equal(await page.evaluate(()=>window.testReady),1);
  assert.deepEqual(errors,[]);await page.close();
 }
 console.log("Stage 03 loading browser checks passed");
}finally{await browser.close();await new Promise(r=>server.close(r));}
