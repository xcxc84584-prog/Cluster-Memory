import {chromium} from "playwright";
import {spawn} from "node:child_process";
import {mkdtemp,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {once} from "node:events";
import {createInterface} from "node:readline";
import assert from "node:assert/strict";
const home=await mkdtemp(join(tmpdir(),"cm-live-"));
const python=process.env.PYTHON??"python";
const init=spawn(python,["cm.py","init","--index-management"],{env:{...process.env,CM_HOME:home},stdio:"ignore"});
assert.equal((await once(init,"exit"))[0],0);
const server=spawn(python,["-m","plugins.HTTPGateway","--port","0"],{env:{...process.env,CM_HOME:home},stdio:["ignore","pipe","inherit"]});
let browser;
try{
 const lines=createInterface({input:server.stdout});
 const url=await new Promise((resolve,reject)=>{
  const timer=setTimeout(()=>reject(Error("No bootstrap")),15000);
  lines.on("line",s=>{if(s.startsWith("http://127.0.0.1:")){clearTimeout(timer);resolve(s.replace("view=gateway","view=local"));}});
 });
 browser=await chromium.launch({headless:true});
 const page=await browser.newPage({viewport:{width:390,height:780}});
 const errors=[];page.on("pageerror",e=>errors.push(e.message));
 await page.goto(url);
 await page.locator("#cm-sidebar").waitFor();
 assert.ok(!page.url().includes("access="));
 await page.locator('[data-route="tags"]').click();
 await page.locator(".sl-rows .pm-empty").waitFor();
 await page.locator(".sl-stat strong").first().filter({hasText:/^0$/}).waitFor();
 await page.locator('[data-route="system"]').click();
 await page.locator(".sys-card strong").filter({hasText:"ready"}).waitFor();
 assert.deepEqual(errors,[]);
}finally{
 await browser?.close();
 server.kill();if(server.exitCode===null&&!server.signalCode)await once(server,"exit");
 await rm(home,{recursive:true,force:true});
}
