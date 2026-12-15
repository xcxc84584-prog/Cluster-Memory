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
  try{const data=await readFile(resolve(dist,name));res.writeHead(200,{"Content-Type":mime[name.split(".").pop()]||"application/octet-stream"}).end(data);}
  catch{res.writeHead(404).end();}
});
await new Promise(r=>server.listen(0,"127.0.0.1",r));
const browser=await chromium.launch({headless:true});
const context=await browser.newContext({viewport:{width:320,height:680},hasTouch:true,reducedMotion:"reduce"});
const page=await context.newPage();const errors=[];page.on("pageerror",e=>errors.push(String(e)));
try{
  await page.goto("http://127.0.0.1:"+server.address().port+"/?view=design");
  await page.locator("#app-settings").click();
  assert.equal(await page.locator("dialog[open]").count(),1);
  await page.locator(".setting-row").nth(1).locator("button").click();
  assert.equal(await page.locator(".theme-card").count(),9);
  const brand=await page.locator(".brand-logo").getAttribute("src");
  for(const id of ["black","white","gray","blue","green","lavender","beige","pink","purple"]){
    await page.locator('[data-theme="'+id+'"]').click();
    assert.equal(await page.locator('.theme-card[aria-pressed="true"]').getAttribute("data-theme"),id);
    assert.equal(await page.locator(".brand-logo").getAttribute("src"),brand);
  }
  await page.locator("dialog .full").click();
  await page.locator(".sv-plane").focus();await page.keyboard.press("ArrowRight");
  const hue=page.locator(".hue");await hue.focus();await page.keyboard.press("ArrowRight");
  const r=page.locator(".rgb-input").nth(0);await r.fill("255");await r.press("Tab");
  const g=page.locator(".rgb-input").nth(1);await g.fill("0");await g.press("Tab");
  const b=page.locator(".rgb-input").nth(2);await b.fill("0");await b.press("Tab");
  assert.equal(await page.locator(".hex-value").textContent(),"#FF0000");
  await page.keyboard.press("Escape");assert.equal(await page.locator(".theme-card").count(),9);
  await page.keyboard.press("Escape");
  await page.locator("#settings-dialog .dropdown>.button").click();await page.keyboard.press("End");await page.keyboard.press("Enter");
  assert.equal(await page.locator("html").getAttribute("lang"),"hi");
  await page.keyboard.press("Escape");assert.equal(await page.locator("dialog[open]").count(),0);
  await page.reload();assert.equal(await page.locator("html").getAttribute("lang"),"hi");
  assert.equal(await page.evaluate(()=>getComputedStyle(document.documentElement).getPropertyValue("--bg").trim()),"#FF0000");
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  await page.locator("#app-settings").click();await page.locator(".setting-row").nth(1).locator("button").click();await page.locator("dialog .full").click();
  await page.locator(".sv-plane").tap({position:{x:20,y:20}});
  assert.notEqual(await page.locator(".hex-value").textContent(),"#FF0000");
  assert.deepEqual(errors,[]);
  console.log("Stage 02 browser interaction checks passed");
} finally {await browser.close();await new Promise(r=>server.close(r));}
