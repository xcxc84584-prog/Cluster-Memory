import test from "node:test";
import assert from "node:assert/strict";
import {newDraft,addMount,normalizePath,encodeRule,decodeRule,toggleBit,toggleAll,effective,previewRules,commitRules,previewUnmount,commitUnmount,visibleRows} from "../plugins/UI/dist/permission-model.js";
import {LOCALES,MESSAGES} from "../plugins/UI/dist/i18n.js";
const D=["deny","deny","deny","deny"],R=["auto","deny","deny","deny"];
function sample(){let s=newDraft();for(const [p,k] of [["C:/Root","folder"],["C:/Root/A","folder"],["C:/Root/A/file.txt","file"],["C:/Root/B.txt","file"]])s=addMount(s,p,k);return s;}
const set=(s,ids,d,remove=false)=>commitRules(s,previewRules(s,ids,d,remove));
test("RWXD disjoint conversion and toggles",()=>{
 for(let i=0;i<256;i++){const modes=["deny","auto","allow","agent"],r=Array.from({length:4},(_,j)=>modes[(i>>(j*2))&3]);assert.deepEqual(decodeRule(encodeRule(r)),r);assert.deepEqual(decodeRule(encodeRule(r,false),false),r);}
 assert.equal(encodeRule(["auto","auto","allow","allow"]),"RW_auto+XD_allow");assert.equal(encodeRule(D),"DENY");
 for(const x of ["RR_auto","R_auto+R_allow","Q_auto","R_auto+W_auto","R_keep","R_auto+",""])assert.throws(()=>decodeRule(x));
 assert.deepEqual(toggleBit(R,0,"auto"),D);assert.deepEqual(toggleAll(D,"agent"),Array(4).fill("agent"));
});
test("lexical mounts initially deny, no duplicate or unsafe path",()=>{
 let s=sample();assert.deepEqual(effective(s,"r3").rule,D);assert.equal(s.nodes[2].parent,"r2");
 assert.equal(normalizePath("c:\\Root\\x"),"C:/Root/x");
 for(const p of ["relative","C:relative","C:/root/../x","C:/Root//x","C:/Root/NUL","C:/Root/file:stream","C:/Root/ "])assert.throws(()=>normalizePath(p));
 assert.throws(()=>addMount(s,"c:/root","folder"));assert.throws(()=>addMount(s,"C:/Root/A/file.txt/x","file"));
});
test("nearest parent inheritance, explicit override and preview immutability",()=>{
 let s=sample();s=set(s,["r2","r3"],null,true);
 const p=previewRules(s,["r1"],R);assert.equal(p.direct,1);assert.equal(p.affected,3);assert.deepEqual(effective(s,"r3").rule,D);
 const next=commitRules(s,p);assert.deepEqual(effective(next,"r3").rule,R);assert.deepEqual(effective(next,"r4").rule,D);
 assert.throws(()=>commitRules(next,p));assert.equal(p.authority,false);
});
test("batch keep per-resource, explicit child unaffected and removal dedup",()=>{
 let s=sample();s=set(s,["r1"],R);s=set(s,["r2"],["deny","allow","deny","deny"]);s=set(s,["r3"],null,true);
 const p=previewRules(s,["r1","r2"],["keep","keep","agent","keep"]);const n=commitRules(s,p);
 assert.deepEqual(effective(n,"r1").rule,["auto","deny","agent","deny"]);assert.deepEqual(effective(n,"r3").rule,["deny","allow","agent","deny"]);
 assert.throws(()=>previewRules(n,["r1"],Array(4).fill("keep")));
 const u=previewUnmount(n,["r1","r2"]);assert.equal(u.direct,2);assert.equal(u.affected,4);assert.equal(commitUnmount(n,u).nodes.length,0);assert.equal(n.nodes.length,4);
});
test("selection filtering and dictionary parity",()=>{
 const s=sample();assert.equal(visibleRows(s,new Set()).length,1);assert.equal(visibleRows(s,new Set(),"file.txt").length,1);
 for(const l of LOCALES)assert.deepEqual(Object.keys(MESSAGES[l]),Object.keys(MESSAGES.en));
});
