import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {ROUTES,DEFAULT_ROUTE,routeFromHash} from "../plugins/UI/dist/shell.js";
import {LOCALES,MESSAGES} from "../plugins/UI/dist/i18n.js";
test("bounded local route registry",()=>{
 assert.deepEqual(ROUTES,["permission","log","tags","grammars","system"]);
 assert.equal(DEFAULT_ROUTE,"permission");
 for(const id of ROUTES)assert.equal(routeFromHash("#"+id),id);
 for(const v of [null,"","tags","#__proto__","#constructor","#/etc/passwd","#https://evil.invalid","#%74ags","#tags?x=y", "#tags/../../a"])assert.equal(routeFromHash(v),DEFAULT_ROUTE);
});
test("every shell label exists in all six languages",()=>{
 for(const l of LOCALES)for(const k of [...ROUTES,"navigation","placeholder","expand","collapse","environment","localWorkspace","settings","unavailable","noLive"])assert.ok(MESSAGES[l][k]?.length);
});
test("published dimensions and shell do not provide authority",()=>{
 const p=JSON.parse(readFileSync(new URL("../plugins/UI/SubCore/contract.json",import.meta.url)));
 assert.deepEqual(p.shell.routes,ROUTES);assert.equal(p.shell.navigation_authority,"none");assert.deepEqual(p.shell.dimensions,{top_px:58,sidebar_px:185,sidebar_mobile_px:153,mobile_breakpoint_px:420,edge_px:18,transition_ms:230});
 const plugin=JSON.parse(readFileSync(new URL("../plugins/UI/Plugin.json",import.meta.url)));
 assert.equal(plugin.execution_authority,false);assert.equal(p.initialization.connected,false);
});
