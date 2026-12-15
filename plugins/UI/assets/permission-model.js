/** UI draft rules, NOT core effective permissions. Pure bounded model. */
export const BITS=Object.freeze(["R","W","X","D"]);
export const MODES=Object.freeze(["auto","allow","agent"]);
export const MAX_NODES=2048;
const denied=()=>BITS.map(()=> "deny");
const fail=code=>{throw new RangeError(code);};
export function validRule(rule,batch=false){
 return Array.isArray(rule)&&rule.length===4&&rule.every(x=>x==="deny"||MODES.includes(x)||(batch&&x==="keep"));
}
export function encodeRule(rule,letters=true){
 if(!validRule(rule))fail("INVALID_RULE");
 const parts=MODES.map(m=>{
  const mask=rule.map((x,i)=>letters?(x===m?BITS[i]:""):(x===m?"1":"0")).join("");
  return rule.includes(m)?mask+"_"+m:"";
 }).filter(Boolean);
 return parts.join("+")||(letters?"DENY":"0000_auto");
}
export function decodeRule(code,letters=true){
 if(code==="DENY"&&letters)return denied();
 if(typeof code!=="string"||!code||code.length>80)fail("INVALID_RULE");
 const rule=denied(),seen=new Set();
 for(const part of code.split("+")){
  const match=part.match(letters?/^([RWXD]{1,4})_(auto|allow|agent)$/:/^([01]{4})_(auto|allow|agent)$/);
  if(!match||seen.has(match[2]))fail("INVALID_RULE");
  const [,bits,mode]=match;seen.add(mode);
  const indices=letters?[...bits].map(x=>BITS.indexOf(x)):[...bits].flatMap((x,i)=>x==="1"?[i]:[]);
  for(const i of indices){if(rule[i]!=="deny")fail("INVALID_RULE");rule[i]=mode;}
 }
 return rule;
}
export function toggleBit(draft,i,mode){
 if(!validRule(draft,true)||!Number.isInteger(i)||i<0||i>3||!MODES.includes(mode))fail("INVALID_RULE");
 return draft.map((x,j)=>i===j?(x===mode?"deny":mode):x);
}
export function toggleAll(draft,mode){
 if(!validRule(draft,true)||!MODES.includes(mode))fail("INVALID_RULE");
 return BITS.map(()=>draft.every(x=>x===mode)?"deny":mode);
}
/** Lexical simulation only; actual path/ACL/symlink resolution belongs to FG. */
export function normalizePath(value){
 if(typeof value!=="string"||value.length>4096||value.trim()!==value||/[\u0000-\u001f\u007f]/.test(value))fail("INVALID_PATH");
 const p=value.replace(/\\/g,"/");
 if(!/^[A-Za-z]:\//.test(p)&&!/^\/\/[^/]+\/[^/]+(?:\/|$)/.test(p))fail("INVALID_PATH");
 const drive=/^[A-Za-z]:\//.test(p),tail=drive?p.slice(3):p.slice(2);
 const chunks=tail.replace(/\/$/,"").split("/");
 if(drive&&tail==="")return p[0].toUpperCase()+":/";
 if(chunks.some(c=>!c||c==="."||c===".."||/[<>:"|?*]/.test(c)||/[. ]$/.test(c)||/^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/i.test(c)))fail("INVALID_PATH");
 return (drive?p[0].toUpperCase()+":/":"//")+chunks.join("/");
}
const key=p=>p.toLowerCase();
const below=(a,b)=>key(a).startsWith(key(b).replace(/\/$/,"")+"/");
export const newDraft=()=>({revision:0,next:1,nodes:[]});
const index=s=>new Map(s.nodes.map(n=>[n.id,n]));
function selected(s,ids){
 if(!Array.isArray(ids)||!ids.length||ids.length>MAX_NODES)fail("INVALID_SELECTION");
 const map=index(s),unique=[...new Set(ids)];
 if(unique.some(id=>!map.has(id)))fail("INVALID_SELECTION");
 return unique;
}
export function effective(s,id,map=index(s)){
 let n=map.get(id);
 if(!n)fail("INVALID_SELECTION");
 for(let i=0;n&&i<=MAX_NODES;i++){
  if(n.rule!==null)return {rule:[...n.rule],source:n.id};
  n=n.parent===null?null:map.get(n.parent);
 }
 return {rule:denied(),source:null};
}
export function addMount(s,path,kind){
 if(s.nodes.length>=MAX_NODES)fail("RESOURCE_LIMIT");
 if(!["folder","file"].includes(kind))fail("INVALID_PATH");
 const p=normalizePath(path);
 if(kind==="file"&&/^[A-Za-z]:\/$/.test(p))fail("INVALID_PATH");
 if(s.nodes.some(n=>key(n.path)===key(p)))fail("DUPLICATE_PATH");
 // Do not silently reparent an existing draft mount or place a child below a file.
 if(s.nodes.some(n=>below(n.path,p)||(n.kind==="file"&&below(p,n.path))))fail("OVERLAPPING_PATH");
 const parent=s.nodes.filter(n=>n.kind==="folder"&&below(p,n.path)).sort((a,b)=>b.path.length-a.path.length)[0]?.id??null;
 const n={id:"r"+s.next,parent,path:p,name:p.split("/").filter(Boolean).at(-1),kind,rule:denied()};
 return {revision:s.revision+1,next:s.next+1,nodes:[...s.nodes,n]};
}
function eq(a,b){return a===null||b===null?a===b:a.every((x,i)=>x===b[i]);}
export function previewRules(s,ids,draft,remove=false){
 const chosen=selected(s,ids);
 if(!remove&&(!validRule(draft,true)||draft.every(x=>x==="keep")))fail("NO_CHANGES");
 const oldMap=index(s),set=new Set(chosen);
 const nodes=s.nodes.map(n=>{
  if(!set.has(n.id))return n;
  const before=effective(s,n.id,oldMap).rule;
  return {...n,rule:remove?null:draft.map((x,i)=>x==="keep"?before[i]:x)};
 });
 const next={...s,revision:s.revision+1,nodes},newMap=index(next);
 const direct=chosen.filter(id=>!eq(oldMap.get(id).rule,newMap.get(id).rule)).length;
 const affected=s.nodes.filter(n=>!eq(effective(s,n.id,oldMap).rule,effective(next,n.id,newMap).rule)).length;
 return {revision:s.revision,ids:chosen,draft:remove?null:[...draft],remove,direct,affected,next,authority:false,
  codes:chosen.slice(0,3).map(id=>encodeRule(effective(next,id,newMap).rule))};
}
export function commitRules(s,p){
 if(!p||p.revision!==s.revision)fail("STALE_DRAFT");
 return previewRules(s,p.ids,p.draft,p.remove===true).next;
}
export function previewUnmount(s,ids){
 const chosen=selected(s,ids),removed=new Set(chosen),map=index(s);
 for(const n of s.nodes){
  let cur=n;
  for(let i=0;cur&&i<=MAX_NODES;i++){
   if(removed.has(cur.id)){removed.add(n.id);break;}
   cur=map.get(cur.parent);
  }
 }
 return {revision:s.revision,ids:chosen,direct:chosen.length,affected:removed.size,authority:false,
  next:{...s,revision:s.revision+1,nodes:s.nodes.filter(n=>!removed.has(n.id))}};
}
export function commitUnmount(s,p){
 if(!p||p.revision!==s.revision)fail("STALE_DRAFT");
 return previewUnmount(s,p.ids).next;
}
export function visibleRows(s,expanded,query="",filter="all"){
 const map=index(s),children=new Map(),q=String(query).toLowerCase().slice(0,4096),out=[];
 for(const n of s.nodes){const arr=children.get(n.parent)??[];arr.push(n);children.set(n.parent,arr);}
 const match=n=>(!q||key(n.path).includes(q))&&(filter==="all"||(filter==="explicit"?n.rule!==null:filter==="inherited"?n.rule===null:filter==="registered"?n.registered===true:filter==="children"?n.registered===false:false));
 const search=!!q||filter!=="all";
 function visit(n,depth){
  if(match(n))out.push({node:n,depth,children:(children.get(n.id)??[]).length,effective:effective(s,n.id,map)});
  if(search||expanded.has(n.id))for(const child of children.get(n.id)??[])visit(child,depth+1);
 }
 for(const n of children.get(null)??[])visit(n,0);
 return out;
}
