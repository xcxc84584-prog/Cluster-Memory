import assert from "node:assert/strict";
import {chromium} from "playwright";
import {createServer} from "node:http";
import {readFile} from "node:fs/promises";
import {resolve,basename} from "node:path";
const dist=resolve("plugins/UI/dist"),mime={js:"text/javascript",css:"text/css",html:"text/html",svg:"image/svg+xml"};
const server=createServer(async(req,res)=>{
 const pathname=new URL(req.url,"http://127.0.0.1").pathname,name=pathname==="/"? "index.html":pathname.slice(1);
 if(!/^[a-z0-9.-]+$/.test(name)||basename(name)!==name){res.writeHead(404).end();return;}
 try{const data=await readFile(resolve(dist,name));res.writeHead(200,{"Content-Type":mime[name.split(".").pop()]||"application/octet-stream"}).end(data);}catch{res.writeHead(404).end();}
});
await new Promise(r=>server.listen(0,"127.0.0.1",r));
const browser=await chromium.launch({headless:true});
try{
 for(const width of [320,390,1280]){
  const page=await browser.newPage({viewport:{width,height:760},reducedMotion:"reduce"});
  const errors=[];page.on("pageerror",e=>errors.push(String(e)));
  await page.goto("http://127.0.0.1:"+server.address().port+"/?view=design#permission");
  await page.locator("#sidebar-edge").click();
  assert.equal(await page.locator(".pm-row").count(),0);
  assert.equal(await page.locator(".pm-check").count(),0);
  async function mount(path){
   await page.locator("#pm-mount").click();await page.locator("#pm-path").fill(path);await page.locator(".pm-dialog .pm-actions button").last().click();
  }
  await mount("relative");assert.equal(await page.locator(".pm-dialog[open]").count(),1);assert.ok(await page.locator(".pm-error").textContent());await page.keyboard.press("Escape");
  await mount("C:/Draft");await mount("C:/Draft/A");await mount("C:/Draft/B");await mount("C:/Draft/C");await mount("C:/Draft/D");
  assert.equal(await page.locator(".pm-row").count(),5);
  const first=page.locator(".pm-code").first();assert.equal(await first.textContent(),"DENY");await first.click();
  assert.equal(await page.locator(".pm-allops").evaluate(el=>el.getBoundingClientRect().width),58);
  await page.locator('[data-bit="0"]').click();await page.locator('[data-mode="allow"]').click();await page.locator('[data-bit="1"]').click();
  assert.match(await page.locator(".pm-preview-code").textContent(),/R_auto\+W_allow/);
  await page.keyboard.press("Escape");assert.equal(await first.textContent(),"DENY");
  await first.click();await page.locator('[data-bit="0"]').click();await page.locator("#pm-apply").click();
  await page.locator(".pm-dialog .pm-actions button").last().click();assert.equal(await first.textContent(),"R_auto");
  await page.locator("#pm-select").click();await page.locator("#pm-all").check();await page.locator("#pm-search").fill("Draft/A");
  await page.locator("#pm-batch").click();assert.equal(await page.locator(".pm-path-line").count(),4);assert.equal(await page.locator("#pm-apply").isDisabled(),true);
  await page.locator('[data-mode="agent"]').click();await page.locator('[data-bit="2"]').click();await page.locator("#pm-apply").click();
  await page.locator(".pm-dialog .pm-actions button").last().click();await page.locator("#pm-search").fill("");
  assert.equal(await page.locator(".pm-code").first().textContent(),"R_auto+X_agent");
  await page.locator("#pm-bulk-unmount").click();await page.keyboard.press("Escape");assert.equal(await page.locator(".pm-row").count(),5);
  await page.locator("#pm-bulk-unmount").click();await page.locator(".pm-dialog .pm-actions button").last().click();assert.equal(await page.locator(".pm-row").count(),0);
  assert.equal(await page.locator(".pm-check").count(),0);
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  assert.deepEqual(errors,[]);await page.close();
 }
 console.log("Stage 05 permission draft browser checks passed");
}finally{await browser.close();await new Promise(r=>server.close(r));}
