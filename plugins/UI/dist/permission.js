/** Permission Manager V1.4: authorized registry integration; policy draft is not authority. */
import {node,button,dropdown,closeDropdown,icon} from "./components.js";
import {BITS,MODES,newDraft,addMount,effective,encodeRule,decodeRule,toggleBit,toggleAll,previewRules,commitRules,previewUnmount,commitUnmount,visibleRows} from "./permission-model.js";
export function createPermission({tr,offline,gateway=null}){
 const root=node("section","pm-page");root.setAttribute("aria-label",tr("permission"));
 const heading=node("div","pm-heading");const title=node("h2","");const demo=node("span","pm-demo","UI ONLY");heading.append(title,demo);
 const notice=node("p","pm-notice"),tools=node("div","pm-tools"),searchbar=node("div","pm-searchbar"),summary=node("div","pm-summary"),tree=node("div","pm-tree"),status=node("p","pm-status");
 status.setAttribute("role","status");root.append(heading,notice,tools,searchbar,summary,tree,status);
 const dialog=node("dialog","pm-dialog");dialog.setAttribute("aria-labelledby","pm-dialog-title");root.append(dialog);
 let s=newDraft(),expanded=new Set(),checks=new Set(),batch=false,query="",filter="all",last=null,modal=null,trigger=null,draft=null,mode="auto",picked=[],pending=null,kind="folder",path="",errorCode=null;
 const live=!offline&&!!gateway;
 let active=false,busy=false,loading=false,ownerNativeReview=false,canMount=false,canUnmount=false,epoch=0,liveStatus="",reviewState=null,policyVersion=null,policyEnabled=false,writeSupported=false,agentSupported=false;
 const selected=()=>s.nodes.filter(n=>checks.has(n.id));
 const byId=id=>s.nodes.find(n=>n.id===id);
 const btn=(key,fn,cls="button")=>button(tr(key),fn,cls);
 function note(code){last=code;if(live)liveStatus=tr(code);status.textContent=tr(code);console.info("UI permission: "+code);}
 function close(){if(busy)return;closeDropdown();if(dialog.open)dialog.close();modal=null;pending=null;draft=null;}
 dialog.addEventListener("cancel",e=>{e.preventDefault();close();});
 dialog.addEventListener("close",()=>{if(trigger?.isConnected)trigger.focus();else tools.querySelector("button")?.focus();});
 function open(view,from){if(!offline&&!live)return;modal=view;trigger=from;pending=null;errorCode=null;paintDialog();if(!dialog.open)dialog.showModal();place();dialog.querySelector("[data-pm-focus]")?.focus();}
 function place(){
  dialog.classList.remove("pm-anchored");dialog.style.removeProperty("--pm-x");dialog.style.removeProperty("--pm-y");
  if(modal!=="edit"||innerWidth<=640||!trigger?.classList.contains("pm-code"))return;
  const r=trigger.getBoundingClientRect(),w=dialog.offsetWidth,h=dialog.offsetHeight;
  dialog.style.setProperty("--pm-x",Math.max(12,Math.min(innerWidth-w-12,r.left))+"px");
  dialog.style.setProperty("--pm-y",Math.max(12,Math.min(innerHeight-h-12,r.bottom+8))+"px");dialog.classList.add("pm-anchored");
 }
 async function reload(){
  if(!live||loading||busy)return;
  loading=true;const run=++epoch;liveStatus=tr("slLoading");render();
  const [cap,response]=await Promise.all([gateway.request("capabilities.describe"),gateway.request("spaces.tree")]);
  if(run!==epoch){loading=false;if(active)void reload();return;}
  loading=false;
  reviewState=null;policyVersion=null;policyEnabled=false;writeSupported=false;agentSupported=false;
  ownerNativeReview=cap?.ok&&cap.data?.owner_native_review===true;
  canMount=cap?.ok&&cap.data?.capabilities?.["spaces.mount"]?.available===true;
  canUnmount=cap?.ok&&cap.data?.capabilities?.["spaces.unmount"]?.available===true;
  if(!response?.ok||!Array.isArray(response.data?.registrations)){
   s={...newDraft(),revision:s.revision+1};checks.clear();expanded.clear();canMount=canUnmount=false;
   liveStatus=tr("sl_unavailable")+" · "+(response?.code??"GATEWAY_UNAVAILABLE");
  }else{
   reviewState=response.data.owner_review_state??null;policyVersion=response.data.policy_version??null;policyEnabled=response.data.authority==="VERIFIED_POLICY";writeSupported=response.data.external_write_supported===true;agentSupported=response.data.external_agent_supported===true;
   const nodes=response.data.registrations.map(x=>({id:"mount:"+x.storage_id,parent:null,
    storage_id:x.storage_id,snapshot:x.snapshot,path:x.path,name:x.path.split(/[\\/]/).filter(Boolean).at(-1)??x.storage_id,
    kind:x.kind,relative:"",policy:x.policy,rule:x.policy?.status==="VERIFIED_POLICY"&&x.policy.explicit?decodeRule(x.policy.permission,false):null,registered:true,loaded:false}));
   s={revision:s.revision+1,next:1,nodes};checks=new Set([...checks].filter(id=>nodes.some(n=>n.id===id)));expanded.clear();
   liveStatus=tr("slReady");
  }
  if(active)render();
  return response?.ok===true;
 }
 async function expand(n){
  if(expanded.has(n.id)){expanded.delete(n.id);renderRows();return;}
  if(!live||n.loaded){expanded.add(n.id);renderRows();return;}
  if(busy||loading||n.kind!=="folder")return;
  const run=epoch;
  const response=await gateway.request("spaces.children",{storage_id:n.storage_id,directory:n.relative});
  if(run!==epoch||!active||!byId(n.id)||byId(n.id).loaded)return;
  if(!response?.ok){liveStatus=tr("sl_unavailable")+" · "+response?.code;status.textContent=liveStatus;return;}
  const children=response.data.items??[];
  if(!Array.isArray(children)||s.nodes.length+children.length>2048){note("pmLimit");return;}
  const slash=n.path.includes("\\")?"\\":"/";
  const next=children.map(x=>{const rel=n.relative?n.relative+slash+x.name:x.name;return {
    id:n.id+"/"+encodeURIComponent(x.name),parent:n.id,storage_id:n.storage_id,relative:rel,
    path:n.path.replace(/[\\/]$/,"")+slash+x.name,name:x.name,kind:x.kind,policy:x.policy,rule:x.policy?.status==="VERIFIED_POLICY"&&x.policy.explicit?decodeRule(x.policy.permission,false):null,registered:false,loaded:false};});
  s={...s,revision:s.revision+1,nodes:s.nodes.map(x=>x.id===n.id?{...x,loaded:true}:x).concat(next)};
  expanded.add(n.id);if(response.data.truncated){liveStatus=tr("pmTreeLimited");status.textContent=liveStatus;}renderRows();
 }
 function rootsFor(ids){
  const chosen=new Set(ids),roots=[];
  for(const id of chosen){let n=byId(id);if(!n)throw Error("STALE");
   if(n.registered){roots.push(n);continue;}
   while(n&&!n.registered)n=byId(n.parent);
   if(!n||!chosen.has(n.id))throw Error("CHILD_ONLY");
  }
  if(!roots.length||roots.length>64)throw Error("LIMIT");
  return roots;
 }
 async function mutate(cap,payload){
  if(busy)return;busy=true;
  dialog.querySelectorAll("button,input").forEach(x=>x.disabled=true);
  if(ownerNativeReview){const hint=node("p","pm-error",tr("spaceOwnerReview"));hint.setAttribute("role","status");dialog.append(hint);}
  const response=await gateway.mutate(cap,payload);
  busy=false;close();checks.clear();batch=false;
  const refreshed=await reload();
  liveStatus=response?.ok&&refreshed?tr("spaceDone"):tr("spaceCheck")+" · "+(response?.ok?"REFRESH_REQUIRED":response?.code??"OUTCOME_UNKNOWN");
  if(active)render();
 }
 function activate(){if(!active){active=true;if(live){void reload();return;}}render();}
 function deactivate(){active=false;epoch++;close();}
 function ruleFor(n){return n?.policy?.status==="VERIFIED_POLICY"?decodeRule(n.policy.permission,false):["deny","deny","deny","deny"];}
 function supported(i,m){if(m==="deny"||m==="keep")return true;if(i===2)return false;if(m==="agent"&&!agentSupported)return false;if(i===0)return ["auto","allow","agent"].includes(m);return writeSupported&&["auto","agent"].includes(m);}
 function proposal(remove){
  if(!reviewState||!Number.isSafeInteger(policyVersion)||picked.length>64)throw Error("OWNER_UNAVAILABLE");
  const patches=new Map();
  for(const id of picked){const n=byId(id);if(!n)throw Error("STALE_DRAFT");
   if(remove&&!n.policy?.explicit)continue;
   const old=ruleFor(n),next=draft.map((x,i)=>x==="keep"?old[i]:x);
   if(!remove&&next.some((x,i)=>!supported(i,x)))throw Error("INVALID_PERMISSION");
   const p={path:n.path,kind:n.kind,permission:remove?null:encodeRule(next,false)};
   if(patches.has(n.path)&&JSON.stringify(patches.get(n.path))!==JSON.stringify(p))throw Error("CONFLICT");
   patches.set(n.path,p);
  }
  if(!patches.size)throw Error("NO_CHANGES");
  return {schema:"cm-external-policy-proposal/1",owner_review_state:reviewState,expected_policy_version:policyVersion,patches:[...patches.values()]};
 }
 function edit(ids,from,isBatch){
  if(!ids.length)return;
  picked=[...ids];mode="auto";draft=isBatch?BITS.map(()=> "keep"):live?ruleFor(byId(picked[0])):effective(s,picked[0]).rule;open("edit",from);
 }
 function remove(ids,from){picked=[...ids];try{if(live){if(!canUnmount||busy)return;rootsFor(ids);}pending=previewUnmount(s,picked);open("unmount",from);pending=previewUnmount(s,picked);paintDialog();}catch{note(live?"pmRootOnly":"pmInvalidSelection");}}
 function change(id){if(checks.has(id))checks.delete(id);else checks.add(id);renderRows();}
 function render(){
  title.textContent=tr("permission");root.setAttribute("aria-label",tr("permission"));
  notice.textContent=tr(offline?"pmDemoNotice":live?(policyEnabled?(writeSupported?"pmPolicyRWD":"pmPolicyReadOnly"):reviewState?"pmOwnerReady":"pmLiveNotice"):"pmUnavailable");
  demo.hidden=!offline;
  tools.replaceChildren();searchbar.replaceChildren();
  if(!offline&&!live){summary.replaceChildren();tree.replaceChildren(node("p","pm-empty",tr("pmUnavailable")));return;}
  const start=btn(batch?"pmCancelSelection":"pmBatchSelect",()=>{batch=!batch;checks.clear();render();});
  start.id="pm-select";start.setAttribute("aria-pressed",String(batch));
  const setting=btn("pmBatchEdit",()=>edit([...checks],setting,true));setting.id="pm-batch";setting.disabled=!batch||!checks.size||busy||loading;
  if(batch){
   const unmount=btn("pmUnmount",()=>remove([...checks],unmount));unmount.id="pm-bulk-unmount";unmount.disabled=!checks.size||live&&(!canUnmount||busy||loading);tools.append(start,setting,unmount);
  }else{
   const mount=btn("pmMount",()=>{path="";kind="folder";open("mount",mount);});mount.id="pm-mount";mount.disabled=live&&(!canMount||busy||loading);tools.append(mount,start,setting);
  }
  const input=node("input","pm-input");input.type="search";input.id="pm-search";input.placeholder=tr("pmSearch");input.setAttribute("aria-label",tr("pmSearch"));input.value=query;
  input.addEventListener("input",()=>{query=input.value;renderRows();});
  searchbar.append(input,dropdown(tr("pmFilter"),(live?(policyEnabled?["all","explicit","inherited","registered","children"]:["all","registered","children"]):["all","explicit","inherited"]).map(value=>({value,label:tr(value==="registered"?"pmRegistered":value==="children"?"pmChild":"pm_"+value)})),filter,value=>{filter=value;render();}));
  if(live){const refresh=btn("sysRefresh",()=>reload());refresh.disabled=busy||loading;summary.before(refresh);refresh.dataset.pmRefresh="";for(const old of root.querySelectorAll("[data-pm-refresh]"))if(old!==refresh)old.remove();}
  renderRows();status.textContent=live?(liveStatus||tr("slLoading")):last?tr(last):"";
 }
 function renderRows(){
  if(!offline&&!live)return;
  const rows=visibleRows(s,expanded,query,filter);
  summary.replaceChildren(node("span","",tr("pmFiles")+" "+s.nodes.length));
  const batchBtn=tools.querySelector("#pm-batch"),unmount=tools.querySelector("#pm-bulk-unmount");
  if(batchBtn)batchBtn.disabled=!batch||!checks.size||busy||loading;if(unmount)unmount.disabled=!checks.size||live&&(!canUnmount||busy||loading);
  if(batch){
   const label=node("label","pm-checklabel",tr("pmSelectAll"));const all=node("input","");all.type="checkbox";all.id="pm-all";
   all.checked=rows.length>0&&rows.every(x=>checks.has(x.node.id));all.indeterminate=rows.some(x=>checks.has(x.node.id))&&!all.checked;
   all.addEventListener("change",()=>{for(const {node:n} of rows)all.checked?checks.add(n.id):checks.delete(n.id);renderRows();});label.prepend(all);summary.append(label,node("span","",tr("pmSelected")+" "+checks.size));
  }
  tree.replaceChildren();
  if(!rows.length){tree.append(node("p","pm-empty",tr("empty")));return;}
  for(const row of rows){
   const n=row.node,el=node("div","pm-row");el.dataset.resource=n.id;el.dataset.selected=String(checks.has(n.id));
   if(batch){const cb=node("input","pm-check");cb.type="checkbox";cb.checked=checks.has(n.id);cb.setAttribute("aria-label",n.path);cb.addEventListener("change",()=>change(n.id));el.append(cb);}
   const left=node("div","pm-file");left.style.setProperty("--pm-depth",String(Math.min(row.depth,5)));
   const expandable=live?n.kind==="folder":!!row.children;
   const exp=button(expandable?(expanded.has(n.id)?"▾":"▸"):"",()=>expand(n),"pm-expand");
   exp.disabled=!expandable||busy||loading;exp.setAttribute("aria-label",tr(expanded.has(n.id)?"collapse":"expand")+" "+n.name);if(expandable)exp.setAttribute("aria-expanded",String(expanded.has(n.id)));
   const name=node("button","pm-name",n.name);name.type="button";name.title=n.path;name.setAttribute("aria-label",n.path);
   name.addEventListener("click",()=>batch?change(n.id):edit([n.id],name,false));
   const info=node("span","pm-file-info");info.append(name,node("small","",tr(n.kind==="folder"?"pmFolder":"pmFile")+" · "+tr(live?(n.policy?.status==="VERIFIED_POLICY"?(n.policy.explicit?"pm_explicit":"pm_inherited"):(n.registered?"pmRegistered":"pmChild")):n.rule===null?"pm_inherited":"pm_explicit")));
   const provenanceKeys={VERIFIED:"pmProvVerified",NOT_VERIFIED:"pmProvNotVerified",NOT_CHECKED:"pmProvNotChecked",CONDITIONAL:"pmProvConditional"};
   if(live&&provenanceKeys[n.policy?.provenance]){const proof=node("small","",tr(provenanceKeys[n.policy.provenance]));proof.dataset.provenance=n.policy.provenance;info.append(proof);}
   left.append(exp,info);
   const code=button(live?(n.policy?.status==="VERIFIED_POLICY"?encodeRule(ruleFor(n)):tr("sl_unavailable")):encodeRule(row.effective.rule),()=>batch?change(n.id):edit([n.id],code,false),"pm-code");
   code.title=live?(n.policy?.status==="VERIFIED_POLICY"?(n.policy.source??tr("pmDefaultDeny")):tr("pmAuthorityUnavailable")):row.effective.source?byId(row.effective.source)?.path??"":tr("pmDefaultDeny");
   code.setAttribute("aria-label",tr("pmEdit")+" "+n.path+" "+code.textContent);el.append(left,code);
   if(batch)el.addEventListener("click",e=>{if(!e.target.closest("button,input"))change(n.id);});tree.append(el);
  }
 }
 function header(key){
  const h=node("header","dialog-heading");const a=button("",()=>{if(modal==="confirm"){modal="edit";pending=null;paintDialog();place();}else close();},"button icon-button");a.append(icon("back"));a.setAttribute("aria-label",tr("pmBack"));
  const t=node("h2","",tr(key));t.id="pm-dialog-title";
  const x=button("",close,"button icon-button");x.append(icon("close"));x.setAttribute("aria-label",tr("close"));x.dataset.pmFocus="";
  h.append(a,t,x);dialog.append(h);
 }
 function paths(){
  const box=node("div","pm-paths");for(const id of picked.slice(0,3)){const n=byId(id);if(!n)continue;const line=node("div","pm-path-line",n.path);line.title=n.path;box.append(line);}
  if(picked.length>3)box.append(node("div","pm-path-line","… ("+tr("pmMore")+" "+(picked.length-3)+")"));
  return box;
 }
 function actions(cancel,confirm){const row=node("div","pm-actions");row.append(cancel,confirm);return row;}
 function paintDialog(){
  closeDropdown();dialog.replaceChildren();
  if(modal==="mount"){
   header("pmMount");const input=node("input","pm-input");input.type="text";input.id="pm-path";input.maxLength=4096;input.placeholder="C:/Workspace";input.value=path;input.setAttribute("aria-label",tr("pmPath"));
   input.addEventListener("input",()=>path=input.value);
   const err=node("p","pm-error",errorCode?tr(errorCode):"");err.setAttribute("role","alert");
   dialog.append(dropdown(tr("pmKind"),["folder","file"].map(value=>({value,label:tr(value==="folder"?"pmFolder":"pmFile")})),kind,value=>{kind=value;paintDialog();}),input,err,actions(btn("pmCancel",close),btn("pmConfirm",()=>{
    if(live){if(!canMount||busy)return;if(!path||path.length>4096||/[\u0000-\u001f\u007f]/.test(path)||path.includes("://")||!(/^[A-Za-z]:[\\/]/.test(path)||/^\/[^/]/.test(path))||path.split(/[\\/]/).includes("..")){err.textContent=tr("pmInvalidPath");return;}const storage_id="ui-"+crypto.randomUUID();void mutate("spaces.mount",{storage_id,source:path,kind});return;}
    try{s=addMount(s,path,kind);const n=s.nodes.at(-1);if(n.parent)expanded.add(n.parent);note("pmDraftMounted");close();render();}
    catch(e){errorCode=e.message==="DUPLICATE_PATH"?"pmDuplicate":e.message==="OVERLAPPING_PATH"?"pmOverlap":e.message==="RESOURCE_LIMIT"?"pmLimit":"pmInvalidPath";err.textContent=tr(errorCode);}
   })));return;
  }
  if(modal==="unmount"){
   header("pmUnmount");const p=pending??previewUnmount(s,picked);const entries=live?rootsFor(picked).map(n=>({storage_id:n.storage_id,snapshot:n.snapshot})):null;
   dialog.append(paths(),node("p","",tr("pmDirect")+" "+(live?entries.length:p.direct)+" · "+tr("pmAffected")+" "+p.affected),node("p","pm-notice",tr(live?"pmLoadedOnly":"pmNoDelete")),actions(btn("pmCancel",close),btn("pmConfirm",()=>{
    if(live){if(canUnmount)void mutate("spaces.unmount",{entries});return;}
    try{s=commitUnmount(s,p);checks.clear();batch=false;note("pmDraftRemoved");close();render();}catch{note("pmStale");close();}
   })));return;
  }
  if(modal==="confirm"){
   header("pmConfirm");const p=pending;
   if(live){const text=node("textarea","pm-input");text.rows=9;text.readOnly=true;text.value=JSON.stringify(p,null,2);text.setAttribute("aria-label",tr("pmReviewProposal"));const copy=btn("pmCopyProposal",async()=>{try{await navigator.clipboard.writeText(text.value);note("pmCopiedProposal");}catch{text.focus();text.select();}});dialog.append(paths(),node("p","pm-notice",tr(writeSupported?"pmOwnerRWDNotice":"pmOwnerReviewNotice")),text,actions(btn("pmCancel",close),copy));return;}
   dialog.append(paths(),node("p","",tr("pmDirect")+" "+p.direct+" · "+tr("pmAffected")+" "+p.affected),node("p","pm-notice",tr("pmDraftOnly")),actions(btn("pmCancel",close),btn("pmConfirm",()=>{
    try{s=commitRules(s,p);note("pmDraftApplied");close();render();}catch{note("pmStale");close();}
   })));return;
  }
  header("pmEdit");if(live)dialog.append(node("p","pm-notice",tr(reviewState?(writeSupported?"pmOwnerRWDNotice":"pmOwnerReviewNotice"):"pmAuthorityUnavailable")));dialog.append(node("p","pm-path-caption",picked.length===1?tr("pmPath"):tr("pmSelected")+" "+picked.length));
  const pathRow=node("div","pm-path-row"),all=button("ALL",()=>{draft=toggleAll(draft,mode);refresh();},"button pm-allops");
  all.disabled=live;pathRow.append(paths(),all);dialog.append(pathRow);
  const bitRow=node("div","pm-four"),bitButtons=BITS.map((b,i)=>{
   const x=button("",()=>{draft=toggleBit(draft,i,mode);refresh();},"button pm-bit");x.dataset.bit=String(i);x.disabled=live&&(!reviewState||!supported(i,mode));
   const bit=node("strong","",b),label=node("span","",tr("pmBit"+b)),value=node("small","");x.append(bit,label,value);bitRow.append(x);return {x,value};
  });
  const modeRow=node("div","pm-three"),modeButtons=MODES.map(m=>{const b=button(tr("pm_"+m),()=>{mode=m;refresh();});b.dataset.mode=m;b.disabled=live&&(!reviewState||m==="agent"&&!agentSupported);modeRow.append(b);return b;});
  dialog.append(bitRow,modeRow);
  if(batch||picked.length>1){const keeps=node("div","pm-four");BITS.forEach((b,i)=>keeps.append(button(b+" "+tr("pm_keep"),()=>{draft=draft.map((x,j)=>i===j?"keep":x);refresh();},"button pm-keep")));dialog.append(keeps);}
  const pre=node("div","pm-preview"),codes=node("div","pm-preview-code"),impact=node("p","pm-impact");pre.append(node("div","",tr(live?"pmDraftOnly":"pmPreview")),codes,impact);
  if(picked.length===1){const source=effective(s,picked[0]).source;pre.append(node("small","pm-source",tr("pmSource")+": "+(live?(byId(picked[0])?.policy?.source??tr(policyEnabled?"pmDefaultDeny":"sl_unavailable")):source?byId(source).path:tr("pmDefaultDeny"))));}
  const apply=btn(live?"pmReviewProposal":"pmApply",()=>propose(false));apply.id="pm-apply";
  function propose(remove){try{pending=live?proposal(remove):previewRules(s,picked,draft,remove);modal="confirm";paintDialog();place();}catch{note("pmInvalidSelection");}}
  const secondary=node("div","pm-actions");const restore=btn("pmRestore",()=>propose(true));restore.disabled=live&&(!reviewState||!picked.some(id=>byId(id)?.policy?.explicit));secondary.append(restore);
  if(picked.length===1){const n=byId(picked[0]);if(n.parent===null){const unmount=btn("pmUnmount",()=>remove(picked,trigger));unmount.disabled=live&&!canUnmount;secondary.append(unmount);}if(n.kind==="folder")secondary.append(btn("pmChildren",()=>{batch=true;checks=new Set(s.nodes.filter(x=>x.id===n.id||x.path.toLowerCase().startsWith(n.path.toLowerCase().replace(/\/$/,"")+"/")).map(x=>x.id));close();render();}));}
  dialog.append(pre,secondary,actions(btn("pmCancel",close),apply));
  function refresh(){
   if(live)dialog.querySelectorAll(".pm-bit").forEach(x=>x.disabled=!reviewState||!supported(Number(x.dataset.bit),mode));
   bitButtons.forEach(({x,value},i)=>{x.setAttribute("aria-pressed",String(draft[i]===mode));x.dataset.state=draft[i];value.textContent=tr("pm_"+draft[i]);});
   modeButtons.forEach(b=>b.setAttribute("aria-pressed",String(b.dataset.mode===mode)));
   all.setAttribute("aria-pressed",String(draft.every(x=>x===mode)));
   if(live){try{if(draft.every(x=>x==="keep"))throw Error("NO_CHANGES");const p=proposal(false);codes.textContent=p.patches.slice(0,3).map(x=>encodeRule(decodeRule(x.permission,false))).join(" · ");impact.textContent=tr("pmDirect")+" "+p.patches.length+" · "+tr("pmImpactUnknown");apply.disabled=false;}catch{codes.textContent=tr("pmDraftOnly");impact.textContent=tr("pmImpactUnknown");apply.disabled=true;}return;}
   try{const p=previewRules(s,picked,draft);codes.textContent=p.codes.join(" · ");impact.textContent=tr("pmDirect")+" "+p.direct+" · "+tr("pmAffected")+" "+p.affected;apply.disabled=live||p.direct===0;}
   catch{codes.textContent=tr("pm_keep");impact.textContent=tr("pmDirect")+" 0 · "+tr("pmAffected")+" 0";apply.disabled=true;}
  }
  refresh();
 }
 return {root,render,close,activate,deactivate};
}

