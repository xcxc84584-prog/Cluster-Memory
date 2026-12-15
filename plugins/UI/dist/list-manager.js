/** One list controller for D and E. Gateway authorization is external. */
import {node,button,dropdown,closeDropdown,icon} from "./components.js";
import {createListAdapter,emptyFilter,queryArgs,SORTS} from "./list-model.js";
export function createListManager({tr,navigate,gateway}){
 const api=createListAdapter(gateway),root=node("section","sl-page"),head=node("div","sl-head"),title=node("h2",""),switches=node("div","sl-switches"),notice=node("p","sl-notice"),stats=node("div","sl-stats"),tools=node("div","sl-tools"),chips=node("div","sl-chips"),table=node("div","sl-table"),rows=node("div","sl-rows"),foot=node("div","sl-foot"),dialog=node("dialog","sl-dialog");
 notice.setAttribute("role","status");dialog.setAttribute("aria-labelledby","sl-title");head.append(title,switches);root.append(head,notice,stats,tools,chips,table,rows,foot,dialog);
 let kind=null,visible=false,result=null,filter=emptyFilter(),sort="created-desc",keyword="",phase="slUnavailable",epoch=0,ctrl=null,detailEpoch=0,detailCtrl=null,timer=null,stack=[],trigger=null;
 const b=(k,fn,cls="button")=>button(tr(k),fn,cls);
 const err=e=>["NOT_SUPPORTED","NOT_CONNECTED"].includes(e?.message)?"slUnavailable":e?.message==="ACCESS_DENIED"?"slDenied":e?.message==="RETRIEVAL_HISTORY_UNAVAILABLE"?"slHistoryMissing":["STALE_RESPONSE","POLICY_CHANGED","GENERATION_CONFLICT"].includes(e?.message)?"slStale":"slFailed";
 function close(){detailEpoch++;detailCtrl?.abort();detailCtrl=null;closeDropdown();if(dialog.open)dialog.close();dialog.replaceChildren();}
 dialog.addEventListener("cancel",e=>{e.preventDefault();close();});dialog.addEventListener("close",()=>{if(trigger?.isConnected)trigger.focus();else tools.querySelector("button")?.focus();});
 async function load(cursor=null,token=null,reset=true){
  if(!visible)return;
  const run=++epoch;ctrl?.abort();ctrl=new AbortController();const signal=ctrl.signal;close();
  if(reset)stack=[];result=null;phase="slLoading";paint();const t=performance.now();
  try{
   const args=queryArgs(kind,keyword,filter,sort,cursor,token);const r=await api.page(kind,args,signal);
   if(run!==epoch||!visible)return;
   result=r;phase="slReady";paint();console.info("UI list: QUERY_OK duration_ms="+Math.round(performance.now()-t)+" result_count="+r.items.length);
  }catch(e){if(run!==epoch||!visible)return;result=null;stack=[];phase=err(e);paint();console.info("UI list: QUERY_UNAVAILABLE");}
 }
 function render(){
  title.textContent=tr(kind==="grammar"?"grammars":"tags");switches.replaceChildren();
  for(const k of ["tag","grammar"]){const x=b(k==="tag"?"tags":"grammars",()=>navigate(k==="tag"?"tags":"grammars"));x.dataset.kind=k;x.setAttribute("aria-pressed",String(kind===k));switches.append(x);}
  tools.replaceChildren();const q=node("input","pm-input");q.id="sl-search";q.type="search";q.maxLength=4096;q.value=keyword;q.placeholder=tr("slSearch");q.setAttribute("aria-label",tr("slSearch"));
  q.addEventListener("input",()=>{keyword=q.value;clearTimeout(timer);epoch++;ctrl?.abort();close();result=null;phase="slLoading";paint();timer=setTimeout(()=>void load(),180);});
  const f=b("lmFilter",()=>openFilter(f));f.id="sl-filter";const refresh=b("slRefresh",()=>void load());refresh.id="sl-refresh";
  const l=b("slList",()=>{});l.disabled=true;const m=b("slMatrix",()=>{});m.disabled=true;m.title=tr("slMatrixNext");tools.append(q,f,refresh,l,m);
  table.replaceChildren(node("span","",tr("slNameAgent")),node("span","",tr("slCreated")),node("span","",tr("slCount")));paint();
 }
 function paint(){
  notice.textContent=tr(phase);stats.replaceChildren();for(const [k,v] of [["slTotal",result?.total],["slMatched",result?.matched],["slCount",result?.totalCount]]){const x=node("div","sl-stat");x.append(node("small","",tr(k)),node("strong","",v===undefined?"—":String(v)));stats.append(x);}
  chips.replaceChildren();
  if(filter.agent)chips.append(button(filter.agent+" ×",()=>{filter={...filter,agent:""};void load();},"button lm-chip"));
  if(filter.start||filter.end)chips.append(button(tr("sl_"+filter.time)+" "+filter.start+" — "+filter.end+" ×",()=>{filter={...filter,start:"",end:""};void load();},"button lm-chip"));
  rows.replaceChildren();foot.replaceChildren();const sortBox=dropdown(tr("slSort"),SORTS.map(value=>({value,label:tr("sl_"+value)})),sort,v=>{sort=v;void load();});foot.append(sortBox);
  if(!result){rows.append(node("p","pm-empty",tr(phase)));return;}
  for(const e of result.items){const x=button("",()=>void openDetail(e,x),"sl-row");x.dataset.entry=e.id;const a=node("span","sl-main"),n=node("strong","sl-ellipsis",e.name),ag=node("small","sl-ellipsis",e.agent_id);n.title=e.name;ag.title=e.agent_id;a.append(n,ag);x.append(a,node("span","sl-date",e.created_at.slice(0,10)),node("span","sl-count",String(e.count)));rows.append(x);}
  if(!result.items.length)rows.append(node("p","pm-empty",tr("empty")));
  const prev=b("lmPrevious",()=>{stack.pop();const last=stack.at(-1);if(last)void load(last.cursor,last.token,false);else void load(null,null,false);});
  const next=b("lmNext",()=>{const r=result;stack.push({cursor:r.next,token:r.token});void load(r.next,r.token,false);});prev.disabled=!stack.length;next.disabled=result.next===null;foot.append(prev,node("span","",String(stack.length+1)),next);
 }
 function heading(key){closeDropdown();dialog.replaceChildren();const h=node("header","dialog-heading"),t=node("h2","",tr(key));t.id="sl-title";const x=button("",close,"button icon-button");x.append(icon("close"));x.setAttribute("aria-label",tr("close"));h.append(t,x);dialog.append(h);}
 function show(from){trigger=from;if(!dialog.open)dialog.showModal();}
 function openFilter(from){
  let draft={...filter};function draw(){
   heading("lmFilter");const grid=node("div","sl-filter-grid"),agent=node("label","lm-field",tr("lmAgent")),input=node("input","pm-input");input.value=draft.agent;input.maxLength=256;input.addEventListener("input",()=>draft.agent=input.value);agent.append(input);
   const times=dropdown(tr("slTime"),["created","updated","retrieved"].map(value=>({value,label:tr("sl_"+value)})),draft.time,v=>{draft.time=v;draw();});
   grid.append(agent,times);for(const [key,k] of [["start","lmStart"],["end","lmEnd"]]){const label=node("label","lm-field",tr(k)),d=node("input","pm-input");d.type="date";d.value=draft[key];d.addEventListener("change",()=>draft[key]=d.value);label.append(d);grid.append(label);}
   const error=node("p","pm-error");error.setAttribute("role","alert");const actions=node("div","pm-actions");actions.append(b("lmReset",()=>{draft=emptyFilter();draw();}),b("lmApply",()=>{try{queryArgs(kind,keyword,draft,sort);filter={...draft};close();void load();}catch{error.textContent=tr("lmInvalidTime");}}));dialog.append(grid,node("small","sl-notice","UTC+08:00"),error,actions);
  }draw();show(from);
 }
 function detailField(parent,k,v){const a=node("div","sl-detail-field");a.append(node("small","",tr(k)),node("pre","",v===null?"—":String(v)));parent.append(a);}
 async function openDetail(e,from){
  const p=result;if(!p)return;const run=++detailEpoch;detailCtrl?.abort();detailCtrl=new AbortController();const sig=detailCtrl.signal;heading("lmDetail");const body=node("div","sl-detail-body"),status=node("p","sl-notice",tr("slLoading"));dialog.append(body,status);show(from);
  for(const [k,v] of [["slNameAgent",e.name],["slId",e.id],["lmAgent",e.agent_id],["slCreated",e.created_at],["slCount",e.retrieval_count],["slVersion",e.version],["slSources",e.source_count]])detailField(body,k,v);
  if(p.historical)detailField(body,"slRangeCount",e.count);
  try{const d=await api.detail(p,e,sig);if(run!==detailEpoch||!dialog.open||result!==p)return;status.textContent="";
   for(const [k,v] of [["slDefinition",d.definition],["slNotes",d.notes],["slUpdated",d.updated_at],["slRetrieved",d.last_retrieved_at]])detailField(body,k,v);
   for(const src of d.sources){const section=node("div","sl-source");if(src.status!=="available"){section.append(node("p","sl-notice",tr("sl_"+src.status)));body.append(section);continue;}
    detailField(section,"slPath",src.path);detailField(section,"slPosition",typeof src.position==="string"?src.position:JSON.stringify(src.position));detailField(section,"slVersion",src.version);
    const text=node("pre","sl-text");text.hidden=true;const open=b("slRead",async()=>{if(!text.hidden){text.hidden=true;text.textContent="";return;}open.disabled=true;try{const x=await api.source(p,e,src,sig);if(run!==detailEpoch||!dialog.open||result!==p)return;text.textContent=x.status==="available"?x.text:tr("sl_"+x.status);text.hidden=false;}catch(ex){if(run===detailEpoch){text.textContent=tr(err(ex));text.hidden=false;if(["ACCESS_DENIED","POLICY_CHANGED","GENERATION_CONFLICT","STALE_RESPONSE"].includes(ex.message)){close();result=null;phase=err(ex);paint();}}}finally{open.disabled=false;}});
    section.append(open,text);body.append(section);
   }if(d.source_more)body.append(node("p","sl-notice",tr("slMoreSources")));
  }catch(ex){if(run===detailEpoch){if(["ACCESS_DENIED","POLICY_CHANGED","GENERATION_CONFLICT","STALE_RESPONSE"].includes(ex.message)){close();result=null;phase=err(ex);paint();}else status.textContent=tr(err(ex));}}
 }
 function activate(k){if(!visible||kind!==k){kind=k;visible=true;filter=emptyFilter();keyword="";sort="created-desc";render();void load();}else render();}
 function deactivate(){visible=false;epoch++;ctrl?.abort();clearTimeout(timer);close();result=null;stack=[];}
 return {root,activate,deactivate};
}
