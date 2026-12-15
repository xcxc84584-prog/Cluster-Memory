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
try{
 for(const viewport of [{width:320,height:680},{width:420,height:750},{width:421,height:750},{width:1280,height:800}]){
  const page=await browser.newPage({viewport,reducedMotion:"reduce"});
  const errors=[];page.on("pageerror",e=>errors.push(String(e)));
  const url="http://127.0.0.1:"+server.address().port+"/?view=design";
  await page.goto(url);
  const nav=page.locator(".shell-side"),edge=page.locator("#sidebar-edge"),workspace=page.locator(".shell-workspace");
  await nav.waitFor();
  const initialWidth=viewport.width<=420?153:185;
  assert.equal((await nav.boundingBox()).width,initialWidth);
  assert.equal((await edge.boundingBox()).width,18);
  assert.equal((await page.locator(".shell-top").boundingBox()).height,58);
  assert.equal(await page.locator(".shell-nav").count(),5);
  for(const id of ["permission","log","tags","grammars","system"]){
   await page.locator('[data-route="'+id+'"]').click();
   assert.equal(await page.locator('[aria-current="page"]').getAttribute("data-route"),id);
   assert.ok(page.url().endsWith("#"+id));
  }
  await page.locator("#cm-prompt-preview").click();
  const modal=page.locator(".cm-basic-dialog[open]");
  const markdown=await modal.locator("pre").textContent();
  assert.ok(markdown.includes("cm help") && markdown.includes("(S,F,L,W,V)"));
  assert.ok(await modal.evaluate(el=>el.scrollWidth<=el.clientWidth+1));
  const pending=page.waitForEvent("download");
  await modal.locator(".primary").click();
  const download=await pending;
  assert.equal(download.suggestedFilename(),"cluster-memory-agent-activation.md");
  assert.equal(await readFile(await download.path(),"utf8"),markdown);
  await page.keyboard.press("Escape");
  await page.waitForFunction(()=>document.activeElement?.id==="cm-prompt-preview");
  assert.equal(await page.locator("[data-panel]").count(),5);
  for(const tab of await page.locator("[data-panel]").all()){await tab.click();assert.equal(await tab.getAttribute("aria-pressed"),"true");}
  assert.equal(await page.locator(".sys-panel .button:disabled").count(),2);
  const before=await workspace.boundingBox();
  await edge.focus();await page.keyboard.press("Enter");
  assert.equal(await edge.getAttribute("aria-expanded"),"false");
  assert.equal(await nav.getAttribute("aria-hidden"),"true");
  assert.equal(await nav.evaluate(el=>el.inert),true);
  assert.equal(await nav.evaluate(el=>el.getBoundingClientRect().width),0);
  assert.equal((await workspace.boundingBox()).width,before.width+initialWidth);
  await page.reload();
  await edge.waitFor();assert.equal(await edge.getAttribute("aria-expanded"),"false");
  assert.equal(await page.locator('[aria-current="page"]').getAttribute("data-route"),"system");
  await edge.click();
  assert.equal(await nav.evaluate(el=>el.inert),false);
  await page.locator('[data-route="tags"]').click();
  await page.goBack();await page.waitForFunction(()=>location.hash==="#system");
  assert.equal(await page.locator('[aria-current="page"]').getAttribute("data-route"),"system");
  await page.evaluate(()=>location.hash="#__proto__");await page.waitForFunction(()=>location.hash==="#permission");
  assert.equal(await page.locator('[aria-current="page"]').getAttribute("data-route"),"permission");
  await page.locator("#app-settings").click();
  assert.equal(await page.locator("dialog[open]").count(),1);
  await page.locator(".setting-row").nth(1).locator("button").click();
  await page.locator('[data-theme="white"]').click();
  assert.equal(await page.locator(".brand-logo").getAttribute("src"),"./logo.svg");
  assert.equal(await page.locator(".workspace-logo").getAttribute("src"),"./logo.svg");
  await page.keyboard.press("Escape");await page.keyboard.press("Escape");
  assert.equal(await page.locator("dialog[open]").count(),0);
  await page.waitForFunction(()=>document.activeElement?.id==="app-settings");
  assert.equal(await page.locator("#status").getAttribute("data-code"),"NOT_CONNECTED");
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  assert.deepEqual(errors,[]);await page.close();
 }
 console.log("Stage 04 shell browser checks passed");
}finally{await browser.close();await new Promise(r=>server.close(r));}
