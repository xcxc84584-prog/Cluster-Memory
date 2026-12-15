/** UI-only Permission Manager V1.4. No adapter commit, filesystem or persistent path state. */
import {node,button,dropdown,closeDropdown,icon} from "./components.js";
import {BITS,MODES,newDraft,addMount,effective,encodeRule,toggleBit,toggleAll,previewRules,commitRules,previewUnmount,commitUnmount,visibleRows} from "./permission-model.js";
export function createPermission({tr,offline}){
 const root=node("section","pm-page");root.setAttribute("aria-label",tr("permission"));
 const heading=node("div","pm-heading");const title=node("h2","");const demo=node("span","pm-demo","UI ONLY");heading.append(title,demo);
 const notice=node("p","pm-notice"),tools=node("div","pm-tools"),searchbar=node("div","pm-searchbar"),summary=node("div","pm-summary"),tree=node("div","pm-tree"),status=node("p","pm-status");
 status.setAttribute("role","status");root.append(heading,notice,tools,searchbar,summary,tree,status);
 const dialog=node("dialog","pm-dialog");dialog.setAttribute("aria-labelledby","pm-dialog-title");root.append(dialog);
 let s=newDraft(),expanded=new Set(),checks=new Set(),batch=false,query="",filter="all",last=null,modal=null,trigger=null,draft=null,mode="auto",picked=[],pending=null,kind="folder",path="",errorCode=null;
 const selected=()=>s.nodes.filter(n=>checks.has(n.id));
 const byId=id=>s.nodes.find(n=>n.id===id);
 const btn=(key,fn,cls="button")=>button(tr(key),fn,cls);
 function note(code){last=code;status.textContent=tr(code);console.info("UI permission: "+code);}
 function close(){closeDropdown();if(dialog.open)dialog.close();modal=null;pending=null;draft=null;}
 dialog.addEventListener("cancel",e=>{e.preventDefault();close();});
 dialog.addEventListener("close",()=>{if(trigger?.isConnected)trigger.focus();else tools.querySelector("button")?.focus();});
 function open(view,from){if(!offline)return;modal=view;trigger=from;pending=null;errorCode=null;paintDialog();if(!dialog.open)dialog.showModal();place();dialog.querySelector("[data-pm-focus]")?.focus();}
 function place(){
  dialog.classList.remove("pm-anchored");dialog.style.removeProperty("--pm-x");dialog.style.removeProperty("--pm-y");
  if(modal!=="edit"||innerWidth<=640||!trigger?.classList.contains("pm-code"))return;
  const r=trigger.getBoundingClientRect(),w=dialog.offsetWidth,h=dialog.offsetHeight;
  dialog.style.setProperty("--pm-x",Math.max(12,Math.min(innerWidth-w-12,r.left))+"px");
  dialog.style.setProperty("--pm-y",Math.max(12,Math.min(innerHeight-h-12,r.bottom+8))+"px");dialog.classList.add("pm-anchored");
 }
 function edit(ids,from,isBatch){
  if(!ids.length)return;
  picked=[...ids];mode="auto";draft=isBatch?BITS.map(()=> "keep"):effective(s,picked[0]).rule;open("edit",from);
 }
 function remove(ids,from){picked=[...ids];try{pending=previewUnmount(s,picked);open("unmount",from);pending=previewUnmount(s,picked);paintDialog();}catch{note("pmInvalidSelection");}}
 function change(id){if(checks.has(id))checks.delete(id);else checks.add(id);renderRows();}
 function render(){
  title.textContent=tr("permission");root.setAttribute("aria-label",tr("permission"));
  notice.textContent=tr(offline?"pmDemoNotice":"pmUnavailable");
  demo.hidden=!offline;
  tools.replaceChildren();searchbar.replaceChildren();
  if(!offline){summary.replaceChildren();tree.replaceChildren(node("p","pm-empty",tr("pmUnavailable")));return;}
  const start=btn(batch?"pmCancelSelection":"pmBatchSelect",()=>{batch=!batch;checks.clear();render();});
  start.id="pm-select";start.setAttribute("aria-pressed",String(batch));
  const setting=btn("pmBatchEdit",()=>edit([...checks],setting,true));setting.id="pm-batch";setting.disabled=!batch||!checks.size;
  if(batch){
   const unmount=btn("pmUnmount",()=>remove([...checks],unmount));unmount.id="pm-bulk-unmount";unmount.disabled=!checks.size;tools.append(start,setting,unmount);
  }else{
   const mount=btn("pmMount",()=>{path="";kind="folder";open("mount",mount);});mount.id="pm-mount";tools.append(mount,start,setting);
  }
  const input=node("input","pm-input");input.type="search";input.id="pm-search";input.placeholder=tr("pmSearch");input.setAttribute("aria-label",tr("pmSearch"));input.value=query;
  input.addEventListener("input",()=>{query=input.value;renderRows();});
  searchbar.append(input,dropdown(tr("pmFilter"),["all","explicit","inherited"].map(value=>({value,label:tr("pm_"+value)})),filter,value=>{filter=value;render();}));
  renderRows();status.textContent=last?tr(last):"";
 }
 function renderRows(){
  if(!offline)return;
  const rows=visibleRows(s,expanded,query,filter);
  summary.replaceChildren(node("span","",tr("pmFiles")+" "+s.nodes.length));
  const batchBtn=tools.querySelector("#pm-batch"),unmount=tools.querySelector("#pm-bulk-unmount");
  if(batchBtn)batchBtn.disabled=!batch||!checks.size;if(unmount)unmount.disabled=!checks.size;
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
   const exp=button(row.children?(expanded.has(n.id)?"▾":"▸"):"",()=>{expanded.has(n.id)?expanded.delete(n.id):expanded.add(n.id);renderRows();},"pm-expand");
   exp.disabled=!row.children;exp.setAttribute("aria-label",tr(expanded.has(n.id)?"collapse":"expand")+" "+n.name);if(row.children)exp.setAttribute("aria-expanded",String(expanded.has(n.id)));
   const name=node("button","pm-name",n.name);name.type="button";name.title=n.path;name.setAttribute("aria-label",n.path);
   name.addEventListener("click",()=>batch?change(n.id):edit([n.id],name,false));
   const info=node("span","pm-file-info");info.append(name,node("small","",tr(n.kind==="folder"?"pmFolder":"pmFile")+" · "+tr(n.rule===null?"pm_inherited":"pm_explicit")));
   left.append(exp,info);
   const code=button(encodeRule(row.effective.rule),()=>batch?change(n.id):edit([n.id],code,false),"pm-code");
   code.title=row.effective.source?byId(row.effective.source)?.path??"":tr("pmDefaultDeny");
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
   header("pmMount");const input=node("input","pm-input");input.type="text";input.id="pm-path";input.placeholder="C:/Workspace";input.value=path;input.setAttribute("aria-label",tr("pmPath"));
   input.addEventListener("input",()=>path=input.value);
   const err=node("p","pm-error",errorCode?tr(errorCode):"");err.setAttribute("role","alert");
   dialog.append(dropdown(tr("pmKind"),["folder","file"].map(value=>({value,label:tr(value==="folder"?"pmFolder":"pmFile")})),kind,value=>{kind=value;paintDialog();}),input,err,actions(btn("pmCancel",close),btn("pmConfirm",()=>{
    try{s=addMount(s,path,kind);const n=s.nodes.at(-1);if(n.parent)expanded.add(n.parent);note("pmDraftMounted");close();render();}
    catch(e){errorCode=e.message==="DUPLICATE_PATH"?"pmDuplicate":e.message==="OVERLAPPING_PATH"?"pmOverlap":e.message==="RESOURCE_LIMIT"?"pmLimit":"pmInvalidPath";err.textContent=tr(errorCode);}
   })));return;
  }
  if(modal==="unmount"){
   header("pmUnmount");const p=pending??previewUnmount(s,picked);
   dialog.append(paths(),node("p","",tr("pmDirect")+" "+p.direct+" · "+tr("pmAffected")+" "+p.affected),node("p","pm-notice",tr("pmNoDelete")),actions(btn("pmCancel",close),btn("pmConfirm",()=>{
    try{s=commitUnmount(s,p);checks.clear();batch=false;note("pmDraftRemoved");close();render();}catch{note("pmStale");close();}
   })));return;
  }
  if(modal==="confirm"){
   header("pmConfirm");const p=pending;
   dialog.append(paths(),node("p","",tr("pmDirect")+" "+p.direct+" · "+tr("pmAffected")+" "+p.affected),node("p","pm-notice",tr("pmDraftOnly")),actions(btn("pmCancel",close),btn("pmConfirm",()=>{
    try{s=commitRules(s,p);note("pmDraftApplied");close();render();}catch{note("pmStale");close();}
   })));return;
  }
  header("pmEdit");dialog.append(node("p","pm-path-caption",picked.length===1?tr("pmPath"):tr("pmSelected")+" "+picked.length));
  const pathRow=node("div","pm-path-row"),all=button("ALL",()=>{draft=toggleAll(draft,mode);refresh();},"button pm-allops");
  pathRow.append(paths(),all);dialog.append(pathRow);
  const bitRow=node("div","pm-four"),bitButtons=BITS.map((b,i)=>{
   const x=button("",()=>{draft=toggleBit(draft,i,mode);refresh();},"button pm-bit");x.dataset.bit=String(i);
   const bit=node("strong","",b),label=node("span","",tr("pmBit"+b)),value=node("small","");x.append(bit,label,value);bitRow.append(x);return {x,value};
  });
  const modeRow=node("div","pm-three"),modeButtons=MODES.map(m=>{const b=button(tr("pm_"+m),()=>{mode=m;refresh();});b.dataset.mode=m;modeRow.append(b);return b;});
  dialog.append(bitRow,modeRow);
  if(batch||picked.length>1){const keeps=node("div","pm-four");BITS.forEach((b,i)=>keeps.append(button(b+" "+tr("pm_keep"),()=>{draft=draft.map((x,j)=>i===j?"keep":x);refresh();},"button pm-keep")));dialog.append(keeps);}
  const pre=node("div","pm-preview"),codes=node("div","pm-preview-code"),impact=node("p","pm-impact");pre.append(node("div","",tr("pmPreview")),codes,impact);
  if(picked.length===1){const source=effective(s,picked[0]).source;pre.append(node("small","pm-source",tr("pmSource")+": "+(source?byId(source).path:tr("pmDefaultDeny"))));}
  const apply=btn("pmApply",()=>propose(false));apply.id="pm-apply";
  function propose(remove){try{pending=previewRules(s,picked,draft,remove);modal="confirm";paintDialog();place();}catch{note("pmInvalidSelection");}}
  const secondary=node("div","pm-actions");secondary.append(btn("pmRestore",()=>propose(true)));
  if(picked.length===1){const n=byId(picked[0]);if(n.parent===null)secondary.append(btn("pmUnmount",()=>remove(picked,trigger)));if(n.kind==="folder")secondary.append(btn("pmChildren",()=>{batch=true;checks=new Set(s.nodes.filter(x=>x.id===n.id||x.path.toLowerCase().startsWith(n.path.toLowerCase().replace(/\/$/,"")+"/")).map(x=>x.id));close();render();}));}
  dialog.append(pre,secondary,actions(btn("pmCancel",close),apply));
  function refresh(){
   bitButtons.forEach(({x,value},i)=>{x.setAttribute("aria-pressed",String(draft[i]===mode));x.dataset.state=draft[i];value.textContent=tr("pm_"+draft[i]);});
   modeButtons.forEach(b=>b.setAttribute("aria-pressed",String(b.dataset.mode===mode)));
   all.setAttribute("aria-pressed",String(draft.every(x=>x===mode)));
   try{const p=previewRules(s,picked,draft);codes.textContent=p.codes.join(" · ");impact.textContent=tr("pmDirect")+" "+p.direct+" · "+tr("pmAffected")+" "+p.affected;apply.disabled=p.direct===0;}
   catch{codes.textContent=tr("pm_keep");impact.textContent=tr("pmDirect")+" 0 · "+tr("pmAffected")+" 0";apply.disabled=true;}
  }
  refresh();
 }
 return {root,render,close};
}
