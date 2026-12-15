/** Real browser draft -> explicit test-only Owner review -> signed core -> read. */
import {chromium} from "playwright";
import {spawn} from "node:child_process";
import {mkdtemp,rm,mkdir,writeFile} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {once} from "node:events";
import {createInterface} from "node:readline";
import assert from "node:assert/strict";
const home=await mkdtemp(join(tmpdir(),"cm-owner-review-"));
const allowed=join(home,"docs");await mkdir(allowed);
const file=join(allowed,"review.txt");await writeFile(file,"owner authorized");
const python=process.env.PYTHON??"python";
const env={...process.env,CM_HOME:join(home,"state"),CM_TRANSPORT:"oneshot",CM_GF_CONTROL:"oneshot",CM_WEB_MOUNT_ADMIN:"1",TEST_ROOT:allowed,TEST_SOURCE:file,TEST_KEY:join(home,"owner.key")};
async function py(code,input=""){
 const p=spawn(python,["-c",code],{env,stdio:["pipe","pipe","inherit"]});
 let data="";p.stdout.on("data",b=>data+=b);p.stdin.end(input);
 assert.equal((await once(p,"close"))[0],0,data);return data;
}
async function start(){
 const server=spawn(python,["-m","plugins.HTTPGateway","--port","0"],{env,stdio:["ignore","pipe","inherit"]});
 const lines=createInterface({input:server.stdout});
 const url=await new Promise((resolve,reject)=>{
  const timer=setTimeout(()=>reject(Error("No gateway bootstrap")),20000);
  lines.on("line",s=>{if(s.startsWith("http://127.0.0.1:")){clearTimeout(timer);resolve(s);}});
 });
 return {server,url};
}
async function stop(s){if(s&&s.exitCode===null&&s.signalCode===null){s.kill();await once(s,"exit");}}
let server,browser;
try{
 await py(
 "import os\nfrom pathlib import Path\nfrom cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\nfrom common import call\nimport security_client as a\nk=Ed25519PrivateKey.generate();Path(os.environ['TEST_KEY']).write_bytes(k.private_bytes_raw())\ncall('MainCore','init',dict(roots=[os.environ['TEST_ROOT']],hosts=[],diagnostic=True,owner_policy_public_key=k.public_key().public_bytes_raw().hex()))\na.enroll();a.open_session('1110');call('G','space.mount',dict(storage_id='review-file',source=os.environ['TEST_SOURCE']),session=a.session())");
 let run=await start();server=run.server;
 browser=await chromium.launch({headless:true});
 let page=await browser.newPage({viewport:{width:390,height:780}});
 await page.goto(run.url);
 await page.locator('[data-route="permission"]').click();
 await page.locator(".pm-row").filter({hasText:"review.txt"}).waitFor();
 await page.locator(".pm-code").click();
 await page.locator('.pm-bit[data-bit="0"]').click();
 assert.equal(await page.locator('.pm-bit[data-bit="1"]').isEnabled(),true);
 assert.equal(await page.locator('.pm-bit[data-bit="2"]').isDisabled(),true);
 assert.equal(await page.locator('[data-mode="agent"]').isEnabled(),true);
 await page.locator('[data-mode="allow"]').click();
 assert.equal(await page.locator('.pm-bit[data-bit="1"]').isDisabled(),true);
 await page.locator('[data-mode="agent"]').click();
 await page.locator('.pm-bit[data-bit="1"]').click();
 await page.locator('.pm-bit[data-bit="3"]').click();
 await page.locator("#pm-apply").click();
 const proposal=await page.locator(".pm-dialog textarea").inputValue();
 const parsed=JSON.parse(proposal);assert.equal(parsed.patches.length,1);
 assert.equal(parsed.patches[0].permission,"1000_auto+0101_agent");
 // Verify web proposal alone does not commit. Explicit test-only confirmer
 // substitutes the human desktop click; no production API accepts this flag.
 const result=await py("import os,sys,json\nfrom pathlib import Path\nfrom cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\nfrom common import call\nimport security_client as a\nfrom plugins.OwnerBroker.external_review import parse,prepare_patch,inspect\nfrom plugins.OwnerBroker.tasks.OB_T001 import ApprovalTask\np=parse(sys.stdin.read());k=Ed25519PrivateKey.from_private_bytes(Path(os.environ['TEST_KEY']).read_bytes());b=ApprovalTask(call,k,lambda _:True);d=b.VU();assert not d['external_policy_enabled'];assert d['policy_version']==p['expected_policy_version'];t=b.prepare(prepare_patch(p,d,inspect(call,k,d)));out=b.AE(t['request_id'],t['digest']);a.open_session('1110');print(json.dumps(out))",proposal);
 assert.equal(JSON.parse(result).external_rules[0].permission,"1000_auto+0101_agent");
 await page.close();await stop(server);server=null;
 run=await start();server=run.server;
 page=await browser.newPage({viewport:{width:390,height:780}});
 await page.goto(run.url);
 await page.locator('[data-route="permission"]').click();
 await page.locator(".pm-code").filter({hasText:"R_auto"}).waitFor();
 await page.locator('[data-provenance="NOT_VERIFIED"]').waitFor();
 const contents=await py("import base64\nfrom common import call\nimport security_client as a\nprint(base64.b64decode(call('G','native.read',dict(storage_id='review-file',length=64),session=a.session())['data']).decode())");
 assert.equal(contents.trim(),"owner authorized");
 const denied=await py("import base64\nfrom common import call,Fault\nimport security_client as a\ntry: call(\'G\',\'native.replace\',dict(storage_id=\'review-file\',resource=\'\',expected_sha256=\'0\'*64,data=\'eA==\'),session=a.session())\nexcept Fault as e: print(e.code)");
 assert.equal(denied.trim(),"ACCESS_DENIED");
}finally{
 await browser?.close();await stop(server);await rm(home,{recursive:true,force:true});
}
