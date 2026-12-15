/** One list controller for D and E. Gateway authorization is external. */
import {node,button,dropdown,closeDropdown,icon} from "./components.js";
import {createListAdapter,emptyFilter,queryArgs,SORTS,heatLevel,intersects,offsets,localDay} from "./list-model.js";
export function createListManager({tr,navigate,gateway}){
 const api=createListAdapter(gateway),root=node("section","sl-page"),head=node("div","sl-head"),title=node("h2",""),switches=node("div","sl-switches"),notice=node("p","sl-notice"),stats=node("div","sl-stats"),tools=node("div","sl-tools"),chips=node("div","sl-chips"),table=node("div","sl-table"),rows=node("div","sl-rows"),foot=node("div","sl-foot"),dialog=node("dialog","sl-dialog");
 notice.setAttribute("role","status");dialog.setAttribute("aria-labelledby","sl-title");head.append(title,switches);root.append(head,notice,stats,tools,chips,table,rows,foot,dialog);
 let kind=null,visible=false,result=null,filter=emptyFilter(),sort="created-desc",keyword="",phase="slUnavailable",epoch=0,ctrl=null,detailEpoch=0,detailCtrl=null,timer=null,stack=[],trigger=null;
 const b=(k,fn,cls="button")=>button(tr(k),fn,cls);
 const err=e=>["NOT_SUPPORTED","NOT_CONNECTED"].includes(e?.message)?"slUnavailable":e?.message==="ACCESS_DENIED"?"slDenied":e?.message==="RETRIEVAL_HISTORY_UNAVAILABLE"?"slHistoryMissing":["STALE_RESPONSE","POLICY_CHANGED","GENERATION_CONFLICT"].includes(e?.message)?"slStale":"slFailed";
 let matrix=false,box=false,cancelDrag=()=>{},selection=new Map(),back=null,agents=new Set();
 const bar=node("div","matrix-tools");
 table.before(bar);
 function close(){back=null;dialog.classList.remove("selection-dialog");detailEpoch++;detailCtrl?.abort();detailCtrl=null;closeDropdown();if(dialog.open){dialog.close();if(trigger?.isConnected)trigger.focus();else tools.querySelector("button")?.focus();}dialog.replaceChildren();}
 dialog.addEventListener("cancel",e=>{e.preventDefault();if(back)back();else close();});
 async function load(cursor=null,token=null,reset=true){
  if(!visible)return;
  const run=++epoch;ctrl?.abort();ctrl=new AbortController();const signal=ctrl.signal;close();
  if(reset)stack=[];result=null;phase="slLoading";paint();const t=performance.now();
  try{
   const args=queryArgs(kind,keyword,filter,sort,cursor,token);const r=await api.page(kind,args,signal);
   if(run!==epoch||!visible)return;
   if(reset&&selection.size){
    // Only reconcile when a selection exists. D/E admits at most 256 declarations.
    const kept=new Map();let batch=r;
    for(let i=0;i<11;i++){
     for(const item of batch.items)if(selection.has(item.id))kept.set(item.id,item);
     if(!batch.next||kept.size===selection.size)break;
     batch=await api.page(kind,{...args,cursor:batch.next,snapshot_id:r.token},signal);
     if(run!==epoch||!visible)return;
    }
    selection=kept;
   }
   for(const item of r.items)agents.add(item.agent_id);
   result=r;phase="slReady";paint();console.info("UI list: QUERY_OK duration_ms="+Math.round(performance.now()-t)+" result_count="+r.items.length);
  }catch(e){if(run!==epoch||!visible)return;selection.clear();agents.clear();result=null;stack=[];phase=err(e);paint();console.info("UI list: QUERY_UNAVAILABLE");}
 }
 function render(){
  title.textContent=tr(kind==="grammar"?"grammars":"tags");switches.replaceChildren();
  for(const k of ["tag","grammar"]){const x=b(k==="tag"?"tags":"grammars",()=>navigate(k==="tag"?"tags":"grammars"));x.dataset.kind=k;x.setAttribute("aria-pressed",String(kind===k));switches.append(x);}
  tools.replaceChildren();const q=node("input","pm-input");q.id="sl-search";q.type="search";q.maxLength=4096;q.value=keyword;q.placeholder=tr("slSearch");q.setAttribute("aria-label",tr("slSearch"));
  q.addEventListener("input",()=>{keyword=q.value;clearTimeout(timer);epoch++;ctrl?.abort();close();result=null;phase="slLoading";paint();timer=setTimeout(()=>void load(),180);});
  const f=b("lmFilter",()=>openFilter(f));f.id="sl-filter";const refresh=b("slRefresh",()=>void load());refresh.id="sl-refresh";
  const l=b("slList",()=>{matrix=false;paint();}),m=b("slMatrix",()=>{matrix=true;paint();});l.id="sl-list";m.id="sl-matrix";tools.append(q,f,refresh,l,m);
  table.replaceChildren(node("span","",tr("slNameAgent")),node("span","",tr("slCreated")),node("span","",tr("slCount")));paint();
 }
 function selectedDialog(from,focus=null,top=0){
  detailEpoch++;detailCtrl?.abort();back=null;
  heading("lmSelected");dialog.classList.add("selection-dialog");
  const list=node("div","selection-list"),footer=node("div","selection-footer");
  let sum=0n,known=true,restore;
  for(const e of selection.values()){
   if(e.count===null)known=false;else sum+=BigInt(e.count);
   const row=button("",()=>{
    const pos=list.scrollTop;
    back=()=>selectedDialog(from,e.id,pos);
    void openDetail(e,from);
   },"selection-row");
   for(const value of [e.name,e.agent_id,e.count??"—"])row.append(node("span","sl-ellipsis",String(value)));
   list.append(row);if(e.id===focus)restore=row;
  }
  const labels=node("div","selection-row");
  for(const key of [kind==="tag"?"tags":"grammars","lmAgent","slCount"])labels.append(node("strong","",tr(key)));
  footer.append(b("lmClear",()=>{selection.clear();close();paint();}),b("close",close));
  dialog.append(node("p","",tr("lmSelected")+" "+selection.size+" · "+tr("slCount")+" "+(known?sum:"—")),labels,list,footer);
  show(from);list.scrollTop=top;restore?.focus({preventScroll:true});
 }
 function gridView(){
  cancelDrag();rows.scrollTop=0;table.hidden=matrix;bar.replaceChildren();rows.classList.toggle("matrix",matrix);
  rows.classList.toggle("boxing",matrix&&box);
  tools.querySelector("#sl-list").setAttribute("aria-pressed",String(!matrix));
  tools.querySelector("#sl-matrix").setAttribute("aria-pressed",String(matrix));
  if(!result)return;
  const view=button(tr("lmSelected")+" · "+selection.size,()=>selectedDialog(view),"button");
  view.disabled=!selection.size;
  if(matrix){
   const toggle=b("slBox",()=>{box=!box;paint();});toggle.id="sl-box";toggle.setAttribute("aria-pressed",String(box));bar.append(toggle);
  }
  bar.append(view);
  if(!matrix)return;
  const legend=node("div","heat-legend");
  ["0","1–9","10–49","50–99","100–199","200+"].forEach((v,i)=>{
   const label=node("span","",v);label.prepend(node("i","heat h"+i));legend.append(label);
  });bar.append(legend);
  const cells=new Map(),frame=node("div","select-frame");
  for(const e of result.items){
   const x=button("",ev=>{
    if(!box)return void openDetail(e,x);
    if(ev.detail!==0)return;
    if(selection.has(e.id))selection.delete(e.id);else selection.set(e.id,e);
    sync();
   },"heat h"+heatLevel(e.count));
   x.title=e.name+" · "+(e.count??"—");x.setAttribute("aria-label",x.title);
   x.dataset.entry=e.id;cells.set(x,e);rows.append(x);
  }
  function sync(){
   view.disabled=!selection.size;view.textContent=tr("lmSelected")+" · "+selection.size;
   for(const [x,e] of cells)x.setAttribute("aria-pressed",String(selection.has(e.id)));
  }
  sync();
  if(!box)return;
  const controller=new AbortController(),opts={signal:controller.signal};
  let drag=null,hits=[];
  function cancel(){const id=drag?.id;drag=null;frame.remove();hits=[];for(const x of cells.keys())x.classList.remove("hit");
   if(id!==undefined&&rows.hasPointerCapture(id))rows.releasePointerCapture(id);}
  cancelDrag=()=>{cancel();controller.abort();cancelDrag=()=>{};};
  function move(e){
   if(!drag||drag.id!==e.pointerId)return;
   const {clientX:x,clientY:y}=e,r={left:Math.min(x,drag.x),top:Math.min(y,drag.y),right:Math.max(x,drag.x),bottom:Math.max(y,drag.y)};
   Object.assign(frame.style,{left:r.left+"px",top:r.top+"px",width:r.right-r.left+"px",height:r.bottom-r.top+"px"});
   hits=[];for(const [cell,item] of cells){
    const hit=intersects(r,cell.getBoundingClientRect());cell.classList.toggle("hit",hit);if(hit)hits.push(item);
   }
  }
  rows.addEventListener("pointerdown",e=>{
   if(drag||!e.isPrimary||e.button!==0)return;
   rows.setPointerCapture(e.pointerId);drag={id:e.pointerId,x:e.clientX,y:e.clientY};root.append(frame);move(e);
  },opts);
  rows.addEventListener("pointermove",move,opts);
  rows.addEventListener("pointerup",e=>{
   if(!drag||drag.id!==e.pointerId)return;
   move(e);const count=hits.length;for(const item of hits)selection.set(item.id,item);
   cancel();sync();if(count)selectedDialog(view);
  },opts);
  for(const name of ["pointercancel","lostpointercapture","scroll"])rows.addEventListener(name,cancel,opts);
  window.addEventListener("resize",cancel,opts);window.addEventListener("scroll",cancel,{...opts,capture:true});
 }
 function paint(){
  notice.textContent=tr(phase);stats.replaceChildren();for(const [k,v] of [["slTotal",result?.total],["slMatched",result?.matched],["slCount",result?.totalCount]]){const x=node("div","sl-stat");x.append(node("small","",tr(k)),node("strong","",v==null?"—":String(v)));stats.append(x);}
  chips.replaceChildren();
  if(filter.agent)chips.append(button(filter.agent+" ×",()=>{filter={...filter,agent:""};void load();},"button lm-chip"));
  if(filter.start||filter.end)chips.append(button(tr("sl_"+filter.time)+" "+filter.start+" — "+filter.end+" ×",()=>{filter={...filter,start:"",end:""};void load();},"button lm-chip"));
  rows.replaceChildren();gridView();foot.replaceChildren();const sortBox=dropdown(tr("slSort"),SORTS.map(value=>({value,label:tr("sl_"+value)})),sort,v=>{sort=v;void load();});foot.append(sortBox);
  if(!result){rows.append(node("p","pm-empty",tr(phase)));return;}
  if(!matrix)for(const e of result.items){const x=button("",()=>void openDetail(e,x),"sl-row");x.dataset.entry=e.id;const a=node("span","sl-main"),n=node("strong","sl-ellipsis",e.name),ag=node("small","sl-ellipsis",e.agent_id);n.title=e.name;ag.title=e.agent_id;a.append(n,ag);x.append(a,node("span","sl-date",localDay(e.created_at,filter.offset)),node("span","sl-count",String(e.count??"—")));rows.append(x);}
  if(!result.items.length)rows.append(node("p","pm-empty",tr("empty")));
  const prev=b("lmPrevious",()=>{stack.pop();const last=stack.at(-1);if(last)void load(last.cursor,last.token,false);else void load("0",result.token,false);});
  const next=b("lmNext",()=>{const r=result;stack.push({cursor:r.next,token:r.token});void load(r.next,r.token,false);});prev.disabled=!stack.length;next.disabled=result.next===null;foot.append(prev,node("span","",String(stack.length+1)),next);
 }
 function heading(key){closeDropdown();dialog.replaceChildren();const h=node("header","dialog-heading"),t=node("h2","",tr(key));t.id="sl-title";const x=button("",close,"button icon-button");x.append(icon("close"));x.setAttribute("aria-label",tr("close"));h.append(t,x);dialog.append(h);}
 function show(from){trigger=from;if(!dialog.open)dialog.showModal();}
 function openFilter(from){
  let draft={...filter};function draw(){
   heading("lmFilter");const grid=node("div","sl-filter-grid"),agent=node("div","lm-field",tr("lmAgent"));const ids=[...new Set([...agents,draft.agent].filter(Boolean))];agent.append(dropdown(tr("lmAgent"),[{value:"",label:tr("lmAll")},...ids.map(value=>({value,label:value}))],draft.agent,v=>{draft.agent=v;draw();}));
   const times=dropdown(tr("slTime"),["created","updated","retrieved"].map(value=>({value,label:tr("sl_"+value)})),draft.time,v=>{draft.time=v;draw();});
   grid.append(agent,times);for(const [key,k] of [["start","lmStart"],["end","lmEnd"]]){const label=node("label","lm-field",tr(k)),d=node("input","pm-input");d.type="date";d.value=draft[key];d.addEventListener("change",()=>draft[key]=d.value);label.append(d);grid.append(label);}
   const error=node("p","pm-error");error.setAttribute("role","alert");const actions=node("div","pm-actions");actions.append(b("lmReset",()=>{draft=emptyFilter();draw();}),b("lmApply",()=>{try{queryArgs(kind,keyword,draft,sort);filter={...draft};close();void load();}catch{error.textContent=tr("lmInvalidTime");}}));const zone=dropdown("UTC",offsets.map(value=>({value,label:"UTC"+value})),draft.offset??"+08:00",v=>{draft.offset=v;draw();});
   dialog.append(grid,zone,error,actions);
  }draw();show(from);
 }
 function detailField(parent,k,v){const a=node("div","sl-detail-field");a.append(node("small","",tr(k)),node("pre","",v===null?"—":String(v)));parent.append(a);}
 async function openDetail(e,from,cursor="0"){
  const p=result;if(!p)return;const run=++detailEpoch;detailCtrl?.abort();detailCtrl=new AbortController();const sig=detailCtrl.signal;heading("lmDetail");if(back){dialog.classList.remove("selection-dialog");const returnButton=b("slReturn",()=>back?.());returnButton.dataset.slReturn="";dialog.append(returnButton);}const body=node("div","sl-detail-body"),status=node("p","sl-notice",tr("slLoading"));dialog.append(body,status);show(from);
  for(const [k,v] of [["slNameAgent",e.name],["slId",e.id],["lmAgent",e.agent_id],["slCreated",e.created_at],["slCount",e.retrieval_count],["slVersion",e.version],["slSources",e.source_count]])detailField(body,k,v);
  if(p.historical)detailField(body,"slRangeCount",e.count);
  try{const d=await api.detail(p,e,sig,cursor);if(run!==detailEpoch||!dialog.open||result!==p)return;status.textContent="";
   for(const [k,v] of [["slDefinition",d.definition],["slNotes",d.notes],["slUpdated",d.updated_at],["slRetrieved",d.last_retrieved_at]])detailField(body,k,v);
   for(const src of d.sources){const section=node("div","sl-source");if(!["available","pending"].includes(src.status)){section.append(node("p","sl-notice",tr("sl_"+src.status)));body.append(section);continue;}
    if(src.status==="available"){detailField(section,"slPath",src.path);detailField(section,"slPosition",typeof src.position==="string"?src.position:JSON.stringify(src.position));detailField(section,"slVersion",src.version);}
    const text=node("pre","sl-text");text.hidden=true;const open=b("slRead",async()=>{if(!text.hidden){text.hidden=true;text.textContent="";return;}open.disabled=true;try{const x=await api.source(p,e,src,sig);if(run!==detailEpoch||!dialog.open||result!==p)return;text.textContent=x.status==="available"?x.text:tr("sl_"+x.status);text.hidden=false;}catch(ex){if(run===detailEpoch){text.textContent=tr(err(ex));text.hidden=false;if(["ACCESS_DENIED","POLICY_CHANGED","GENERATION_CONFLICT","STALE_RESPONSE"].includes(ex.message)){close();selection.clear();result=null;phase=err(ex);paint();}}}finally{open.disabled=false;}});
    section.append(open,text);body.append(section);
   }
   if(cursor!=="0"||d.next_source_cursor!==null){
    const nav=node("div","pm-actions"),prev=b("lmPrevious",()=>void openDetail(e,from,String(Math.max(0,Number(cursor)-100)))),next=b("lmNext",()=>void openDetail(e,from,d.next_source_cursor));
    prev.disabled=cursor==="0";next.disabled=d.next_source_cursor===null;
    nav.append(prev,node("span","",String(Number(cursor)+1)+"–"+String(Number(cursor)+d.sources.length)+" / "+e.source_count),next);body.append(nav);
   }else if(d.source_more)body.append(node("p","sl-notice",tr("slMoreSources")));
  }catch(ex){if(run===detailEpoch){if(["ACCESS_DENIED","POLICY_CHANGED","GENERATION_CONFLICT","STALE_RESPONSE"].includes(ex.message)){close();selection.clear();result=null;phase=err(ex);paint();}else status.textContent=tr(err(ex));}}
 }
 function activate(k){if(!visible||kind!==k){clearTimeout(timer);selection.clear();agents.clear();kind=k;visible=true;filter=emptyFilter();keyword="";sort="created-desc";render();void load();}else render();}
 function deactivate(){cancelDrag();selection.clear();agents.clear();visible=false;epoch++;ctrl?.abort();clearTimeout(timer);close();result=null;stack=[];}
 return {root,activate,deactivate};
}
