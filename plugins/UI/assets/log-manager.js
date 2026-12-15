/** Log Manager V1.3 — explicit MainCore read-only console. */
import {node,button,dropdown,closeDropdown,icon} from "./components.js";
import {MAX_BYTES,PAGE_SIZE,COMPONENTS,FILTERS,emptyFilters,makeSnapshot,rangeOf,dateKey,timeKey,dayRange,queryLogs,timeline,eventChain,selectScope,exportPlan,exportBlob,prepareDelete} from "./log-model.js";
export function createLogManager({tr,offline,logSync=null}){
 const root=node("section","lm-page"),heading=node("div","lm-heading"),title=node("h2","","Log"),notice=node("p","lm-notice"),tools=node("div","lm-tools"),search=node("div","lm-search"),chips=node("div","lm-chips"),timebar=node("div","lm-time"),chart=node("div","lm-chart"),summary=node("div","lm-summary"),list=node("div","lm-list"),pager=node("div","lm-pager"),status=node("p","lm-notice");
 status.setAttribute("role","status");heading.append(title,node("span","pm-demo","TRLOG"));root.append(heading,notice,tools,search,chips,timebar,chart,summary,list,pager,status);
 const dialog=node("dialog","lm-dialog");dialog.setAttribute("aria-labelledby","lm-title");root.append(dialog);
 let snapshot=makeSnapshot([]),filters=emptyFilters(),keyword="",start="",end="",range={start:null,end:null},day=dateKey(Date.now()),order="desc",operation="",page=0,batch=false,selected=new Set(),modal=null,trigger=null,filterDraft=null,detail=null,scope="current",format="raw",exStart="",exEnd="",generation=0,last="",busy=false;
 let visible=false,timer=null,controller=null,syncBusy=false,paused=false,syncState="lmUnavailable",syncEpoch=0,watermark=null;
 const btn=(key,fn,cls="button")=>button(tr(key),fn,cls);
 const allLabel=()=>tr("lmAll");
 const componentLabel=id=>COMPONENTS.includes(id)?id+"： "+tr("lmComp"+id):id;
 const valueLabel=(k,v)=>v==="all"?allLabel():v==="non-http"?tr("lmNonHttp"):k==="component"?componentLabel(v):v;
 const current=()=>queryLogs(snapshot,{filters,keyword,range,operation,order});
 function note(key){last=key;status.textContent=tr(key);console.info("UI log: "+key);}
 function close(){generation++;busy=false;closeDropdown();if(dialog.open)dialog.close();modal=null;}
 dialog.addEventListener("cancel",e=>{e.preventDefault();close();});
 dialog.addEventListener("close",()=>{if(trigger?.isConnected)trigger.focus();else tools.querySelector("button")?.focus();});
 function open(view,from){if(!logSync)return;modal=view;trigger=from;paintDialog();if(!dialog.open)dialog.showModal();dialog.querySelector("[data-lm-focus]")?.focus();}
 function field(type,label,value,change){const wrap=node("label","lm-field",tr(label));const input=node("input","pm-input");input.type=type;if(type==="datetime-local")input.step="0.001";input.value=value;input.setAttribute("aria-label",tr(label));input.addEventListener("change",()=>change(input.value));wrap.append(input);return wrap;}
 function refresh(){page=0;renderResults();}
 function applyTime(a,b){try{range=rangeOf(a,b);start=a;end=b;operation="";refresh();return true;}catch{note("lmInvalidTime");return false;}}
 function render(){
  notice.textContent=tr(logSync?syncState:"lmUnavailable");root.setAttribute("aria-label","Log");
  tools.replaceChildren();search.replaceChildren();timebar.replaceChildren();
  if(!logSync){chips.replaceChildren();chart.replaceChildren();summary.replaceChildren();list.replaceChildren();pager.replaceChildren();return;}
  const syncButton=btn("lmSyncNow",()=>void synchronize());syncButton.id="lm-sync";syncButton.disabled=syncBusy;
  const pause=btn(paused?"lmResume":"lmPause",()=>{paused=!paused;render();if(!paused)void synchronize();});pause.id="lm-pause";
  const select=btn(batch?"lmCancelSelection":"lmBatch",()=>{batch=!batch;selected.clear();render();});select.id="lm-batch";select.setAttribute("aria-pressed",String(batch));
  const dl=btn(batch?"lmDownloadSelected":"lmDownload",()=>{scope=batch?"selected":"current";format="raw";exStart="";exEnd="";open("export",dl);});dl.id="lm-download";
  const del=btn(batch?"lmDeleteSelected":"lmDelete",()=>{scope=batch?"selected":"current";exStart="";exEnd="";open("delete",del);});del.id="lm-delete";
  tools.append(syncButton,pause,select,dl,del);
  const q=node("input","pm-input");q.type="search";q.id="lm-keyword";q.value=keyword;q.placeholder=tr("lmSearch");q.setAttribute("aria-label",tr("lmSearch"));q.addEventListener("input",()=>{keyword=q.value;operation="";refresh();});
  const f=btn("lmFilter",()=>{filterDraft={...filters};open("filter",f);});f.id="lm-filter";
  const clear=btn("lmClear",()=>{filters=emptyFilters();keyword="";start="";end="";range={start:null,end:null};operation="";page=0;render();});
  search.append(q,f,clear);
  const dayControls=node("div","lm-day");const shift=n=>{day=dateKey(dayRange(day).start+n*86400000);render();};
  const prev=button("‹",()=>shift(-1)),next=button("›",()=>shift(1));prev.setAttribute("aria-label",tr("lmPrevious"));next.setAttribute("aria-label",tr("lmNext"));
  const date=node("input","pm-input");date.type="date";date.value=day;date.setAttribute("aria-label",tr("lmDay"));date.addEventListener("change",()=>{try{dayRange(date.value);day=date.value;renderResults();}catch{note("lmInvalidTime");}});
  dayControls.append(prev,date,next);
  const from=field("datetime-local","lmStart",start,v=>{start=v;}),to=field("datetime-local","lmEnd",end,v=>{end=v;});
  const apply=btn("lmApply",()=>{if(applyTime(from.querySelector("input").value,to.querySelector("input").value))renderResults();});
  timebar.append(dayControls,node("span","lm-zone","UTC+08:00"),from,to,apply);
  renderResults();status.textContent=last?tr(last):"";
 }
 function renderResults(){
  if(!logSync)return;
  const rows=current(),base=queryLogs(snapshot,{filters,keyword,order,operation});
  chips.replaceChildren();for(const k of FILTERS)if(filters[k]!=="all"){const b=button(valueLabel(k,filters[k])+" ×",()=>{filters={...filters,[k]:"all"};refresh();},"button lm-chip");chips.append(b);}
  if(operation)chips.append(button("Operation: "+operation+" ×",()=>{operation="";refresh();},"button lm-chip"));
  const bins=timeline(base,day),max=Math.max(1,...bins.map(b=>b.normal+b.warn+b.error));chart.replaceChildren();
  for(let i=0;i<24;i++){const b=bins[i],n=b.normal+b.warn+b.error;
   const x=button("",()=>{range=dayRange(day,i);start=new Date(range.start+8*3600000).toISOString().slice(0,16);end=new Date(range.end+8*3600000).toISOString().slice(0,23);operation="";page=0;render();},"lm-hour");
   x.title=String(i).padStart(2,"0")+":00 · INFO/DEBUG "+b.normal+" WARN "+b.warn+" ERROR "+b.error;x.setAttribute("aria-label",x.title);
   const stack=node("span","lm-stack");stack.style.height=(n/max*100)+"%";
   for(const k of ["normal","warn","error"]){const seg=node("span","lm-"+k);seg.style.flex=String(b[k]);if(b[k])stack.append(seg);}x.append(stack);chart.append(x);}
  summary.replaceChildren(node("span","",tr("lmResults")+" "+rows.length));
  const sorting=btn(order==="desc"?"lmNewest":"lmOldest",()=>{order=order==="desc"?"asc":"desc";refresh();});summary.append(sorting);
  if(batch){const label=node("label","pm-checklabel",tr("lmSelectAll"));const a=node("input","");a.type="checkbox";a.id="lm-all";a.checked=rows.length>0&&rows.every(r=>selected.has(r.id));a.indeterminate=rows.some(r=>selected.has(r.id))&&!a.checked;a.addEventListener("change",()=>{for(const r of rows)a.checked?selected.add(r.id):selected.delete(r.id);renderResults();});label.prepend(a);summary.append(label,node("span","",tr("lmSelected")+" "+selected.size));}
  const dl=tools.querySelector("#lm-download"),del=tools.querySelector("#lm-delete");if(dl)dl.disabled=batch?!selected.size:!snapshot.rows.length;if(del)del.disabled=batch?!selected.size:!snapshot.rows.length;
  const pages=Math.max(1,Math.ceil(rows.length/PAGE_SIZE));page=Math.min(page,pages-1);list.replaceChildren();
  for(const r of rows.slice(page*PAGE_SIZE,(page+1)*PAGE_SIZE)){
   const line=node("div","lm-row");line.dataset.event=r.id;
   if(batch){const check=node("input","");check.type="checkbox";check.checked=selected.has(r.id);check.setAttribute("aria-label",r.id);check.addEventListener("change",()=>{check.checked?selected.add(r.id):selected.delete(r.id);renderResults();});line.append(check);}
   const body=button("",()=>{detail=r;open("detail",body);},"lm-event");
   const meta=node("div","lm-meta");const level=node("span","lm-level",r.level);level.dataset.level=r.level;meta.append(node("span","",dateKey(r.time)+" "+timeKey(r.time)),level);
   const msg=node("div","lm-message",r.message||r.raw.type||r.id);
   const info=node("div","lm-meta",[componentLabel(r.component),r.agent,r.method,r.status??"",r.duration===null?"":r.duration+" ms"].filter(x=>x!=="").join(" · "));
   body.append(meta,msg,info);line.append(body);list.append(line);
  }
  if(!rows.length)list.append(node("p","pm-empty",tr("empty")));
  pager.replaceChildren();const p=btn("lmPrevious",()=>{page--;renderResults();}),n=btn("lmNext",()=>{page++;renderResults();});p.disabled=page===0;n.disabled=page>=pages-1;pager.append(p,node("span","",(page+1)+" / "+pages),n);
 }
 function head(key){const h=node("header","dialog-heading"),t=node("h2","",tr(key));t.id="lm-title";const x=button("",close,"button icon-button");x.append(icon("close"));x.setAttribute("aria-label",tr("close"));x.dataset.lmFocus="";h.append(t,x);dialog.append(h);}
 function actions(...buttons){const x=node("div","pm-actions");x.append(...buttons);return x;}
 function paintDialog(){
  closeDropdown();dialog.replaceChildren();
  if(modal==="filter"){
   head("lmFilter");const grid=node("div","lm-filter-grid");
   const vals={level:["DEBUG","INFO","WARN","ERROR",...snapshot.rows.map(r=>r.level)],method:["GET","POST","PUT","PATCH","DELETE","HEAD","OPTIONS","non-http",...snapshot.rows.map(r=>r.method)],status:["2xx","3xx","4xx","5xx","non-http",...snapshot.rows.map(r=>r.status===null?"":String(r.status))],agent:snapshot.rows.map(r=>r.agent),component:[...COMPONENTS,...snapshot.rows.map(r=>r.component)]};
   const keys={level:"lmLevel",method:"lmMethod",status:"lmHttpStatus",agent:"lmAgent",component:"lmComponent"};
   for(const k of FILTERS){const wrap=node("div","lm-filter-field");wrap.dataset.filter=k;const options=["all",...new Set(vals[k].filter(v=>v&&v!=="all"))].map(value=>({value,label:valueLabel(k,value)}));
    wrap.append(node("span","",tr(keys[k])),dropdown(tr(keys[k]),options,filterDraft[k],v=>{filterDraft={...filterDraft,[k]:v};paintDialog();dialog.querySelector('[data-filter="'+k+'"] .button')?.focus();}));grid.append(wrap);}
   dialog.append(grid,actions(btn("lmReset",()=>{filterDraft=emptyFilters();paintDialog();}),btn("lmApply",()=>{filters={...filterDraft};operation="";close();refresh();})));return;
  }
  if(modal==="detail"){
   head("lmDetail");const r=detail;dialog.append(node("p","lm-message",r.message),node("pre","lm-json",JSON.stringify(r.raw,null,2)));
   if(r.operation){const chain=eventChain(snapshot,r.operation);dialog.append(node("h3","","Event Chain"),node("p","lm-notice",chain.incomplete?tr("lmIncomplete"):tr("lmChainVisible")));
    const c=node("ol","lm-chain");for(const row of chain.rows.slice(0,200))c.append(node("li","",row.id+" · "+row.level+" · "+row.message));dialog.append(c);
    if(chain.rows.length>200)dialog.append(node("p","lm-notice",tr("lmMore")+" "+(chain.rows.length-200)));
    dialog.append(btn("lmTrace",()=>{operation=r.operation;close();refresh();}));}
   return;
  }
  const deleting=modal==="delete";head(deleting?"lmDelete":"lmDownload");
  const choices=["current","selected","all"].map(value=>({value,label:tr("lmScope"+value)}));
  dialog.append(dropdown(tr("lmScope"),choices,scope,v=>{scope=v;paintDialog();}));
  const a=field("datetime-local","lmStart",exStart,v=>{exStart=v;estimate();}),b=field("datetime-local","lmEnd",exEnd,v=>{exEnd=v;estimate();});dialog.append(a,b);
  if(!deleting)dialog.append(dropdown(tr("lmFormat"),["raw","dictionary","gzip"].map(value=>({value,label:value==="raw"?"JSON":value==="dictionary"?"Dictionary JSON":"Dictionary / JSON + GZIP"})),format,v=>{format=v;paintDialog();}));
  const stats=node("pre","lm-estimate");dialog.append(stats);
  const go=btn(deleting?"lmDelete":"lmDownload",async()=>{
   if(deleting||busy)return;let plan;try{plan=exportPlan(selectScope(snapshot,current(),selected,scope,rangeOf(a.querySelector("input").value,b.querySelector("input").value)),format);}catch{note("lmInvalidTime");return;}
   const epoch=++generation;busy=true;go.disabled=true;
   try{const blob=await exportBlob(plan);if(epoch!==generation)return;const url=URL.createObjectURL(blob);const link=node("a","");link.href=url;link.download="cluster-log."+ (plan.format==="gzip"?"json.gz":"json");root.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);stats.textContent+= "\n"+tr("lmActual")+" "+blob.size+" B";note("lmExported");}
   catch{if(epoch===generation){stats.textContent=tr("lmExportFailed");note("lmExportFailed");}}finally{if(epoch===generation){busy=false;go.disabled=false;}}
  });
  go.id=deleting?"lm-confirm-delete":"lm-confirm-download";dialog.append(actions(btn("pmCancel",close),go));
  function estimate(){try{
   const records=selectScope(snapshot,current(),selected,scope,rangeOf(a.querySelector("input").value,b.querySelector("input").value));
   if(deleting){stats.textContent=tr("lmSelected")+" "+records.length+"\n"+tr("lmDeleteDisabled");go.disabled=true;return;}
   const p=exportPlan(records,format);stats.textContent=tr("lmResults")+" "+p.count+"\nJSON "+p.rawBytes+" B\nDictionary "+p.dictBytes+" B\n"+tr("lmSavings")+" "+(100*p.savings).toFixed(1)+"%"+(p.fallback?"\n"+tr("lmFallback"):"")+(format==="gzip"?"\n"+tr("lmEstimate"):"");go.disabled=!p.count||busy||(format==="gzip"&&typeof CompressionStream!=="function");
  }catch{stats.textContent=tr("lmInvalidTime");go.disabled=true;}}
  estimate();
 }
 function schedule(){
  clearTimeout(timer);timer=null;
  if(visible&&logSync&&!paused)timer=setTimeout(()=>void synchronize(),3000);
 }
 async function synchronize(){
  if(!visible||!logSync||syncBusy||dialog.open){schedule();return;}
  clearTimeout(timer);syncBusy=true;const epoch=++syncEpoch;controller=new AbortController();
  syncState="lmSyncing";notice.textContent=tr(syncState);const b=tools.querySelector("#lm-sync");if(b)b.disabled=true;
  try{
   const result=await logSync.pull(controller.signal);
   if(epoch!==syncEpoch||!visible)return;
   if(!dialog.open&&result.watermark!==watermark){
    const first=watermark===null;watermark=result.watermark;snapshot=result.snapshot;
    const valid=new Set(snapshot.rows.map(r=>r.id));selected=new Set([...selected].filter(x=>valid.has(x)));
    if(first&&snapshot.rows.length)day=dateKey(Math.max(...snapshot.rows.map(r=>r.time)));
    renderResults();
   }
   syncState="lmSynced";
  }catch(e){
   if(epoch!==syncEpoch)return;
   syncState=e.message==="LOG_LIMIT"?"lmSyncLimit":"lmSyncFailed";
   snapshot=makeSnapshot([]);watermark=null;selected.clear();if(dialog.open)close();if(visible)renderResults();
   logSync.reset();
   if(e.message==="LOG_LIMIT")paused=true;
  }finally{
   syncBusy=false;controller=null;if(visible){notice.textContent=tr(syncState);const x=tools.querySelector("#lm-sync");if(x)x.disabled=false;const p=tools.querySelector("#lm-pause");if(p)p.textContent=tr(paused?"lmResume":"lmPause");schedule();}
  }
 }
 function activate(){if(!visible){visible=true;render();void synchronize();}else render();}
 function deactivate(){visible=false;syncEpoch++;clearTimeout(timer);timer=null;controller?.abort();close();}
 return {root,render,close,activate,deactivate};
}
