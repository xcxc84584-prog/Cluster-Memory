import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {PRESETS,TOKEN_KEYS,tokensFor,contrast,hexToRGB,rgbToHex,hsvToRGB,rgbToHSV,validRGB} from "../plugins/UI/dist/theme.js";
import {LOCALES,MESSAGES,t} from "../plugins/UI/dist/i18n.js";
import {DEFAULTS,STORAGE_KEY,readPreferences,savePreferences,validatePreferences} from "../plugins/UI/dist/preferences.js";

test("fixed nine themes and seven semantic tokens",()=>{
  assert.deepEqual(PRESETS.map(p=>p.id),["black","white","gray","blue","green","lavender","beige","pink","purple"]);
  for(const p of PRESETS){const tokens=tokensFor(p.id);assert.deepEqual(Object.keys(tokens),TOKEN_KEYS);assert.equal(tokens.bg,p.bg);}
});
test("contrast targets including custom RGB extremes and representative lattice",()=>{
  function check(x){for(const bg of [x.bg,x.surface]){for(const key of ["text","muted"])assert.ok(contrast(x[key],bg)>=4.5,key+" "+bg);for(const key of ["primary","highlight","secondary"])assert.ok(contrast(x[key],bg)>=3,key+" "+bg);}}
  for(const p of PRESETS)check(tokensFor(p.id));
  for(const r of [0,51,102,153,204,255])for(const g of [0,51,102,153,204,255])for(const b of [0,51,102,153,204,255])check(tokensFor("custom",rgbToHex([r,g,b])));
});
test("HSV / RGB round trips and invalid inputs",()=>{
  for(const rgb of [[0,0,0],[255,255,255],[255,0,0],[0,255,0],[0,0,255],[149,104,237],[123,124,125]]){
    const h=rgbToHSV(rgb);assert.deepEqual(hsvToRGB(h.h,h.s,h.v),rgb);assert.deepEqual(hexToRGB(rgbToHex(rgb)),rgb);
  }
  assert.equal(rgbToHSV([0,0,0],145).h,145);
  assert.equal(validRGB([256,0,0]),false);assert.throws(()=>rgbToHex([0,-1,0]));assert.throws(()=>hsvToRGB(360,1,1));assert.throws(()=>hexToRGB("#123"));
});
test("all six dictionaries have matching nonempty keys",()=>{
  assert.equal(LOCALES.length,6);
  for(const locale of LOCALES){assert.deepEqual(Object.keys(MESSAGES[locale]),Object.keys(MESSAGES.en));for(const key of Object.keys(MESSAGES.en))assert.ok(t(locale,key).length);}
  assert.equal(t("en","constructor"),"[constructor]");
});
test("legacy preference migration and whitelist persistence",()=>{
  let raw=JSON.stringify({lang:"fr",theme:"custom",custom:"#aabbcc",open:false,token:"must-not-persist"});
  const store={getItem:k=>{assert.equal(k,STORAGE_KEY);return raw;},setItem:(k,v)=>{assert.equal(k,STORAGE_KEY);raw=v;}};
  const p=readPreferences(()=>store);assert.deepEqual(p,{schema:"ui-preferences/1",locale:"fr",theme:"custom",custom:"#AABBCC",sidebarOpen:false});
  assert.equal(savePreferences({...p,token:"secret"},()=>store),true);assert.equal(Object.hasOwn(JSON.parse(raw),"token"),false);
  assert.deepEqual(readPreferences(()=>store),p);
  for(const value of [null,[],{...p,locale:"constructor"},{...p,custom:"url(evil)"},{...p,theme:"__proto__"},{...p,sidebarOpen:"false"}])assert.equal(validatePreferences(value),null);
  assert.deepEqual(readPreferences(()=>{throw Error("denied");}),DEFAULTS);
  assert.equal(savePreferences(p,()=>{throw Error("quota");}),false);
});
test("brand SVG immutable geometry and colors",()=>{
  const svg=readFileSync(new URL("../plugins/UI/dist/logo.svg",import.meta.url),"utf8");
  assert.match(svg,/viewBox="0 0 160 160"/);assert.match(svg,/translate\(80 80\) rotate\(45\)/);
  assert.equal((svg.match(/<rect /g)||[]).length,9);assert.equal((svg.match(/fill="#9568ED"/g)||[]).length,3);assert.equal((svg.match(/fill="#C4A5FF"/g)||[]).length,1);
});
