/** Log Manager: whole-history query, on-demand bounded pages. */
import {node,button,dropdown,closeDropdown,icon} from "./components.js";
import {PAGE_SIZE,COMPONENTS,FILTERS,emptyFilters,rangeOf,dateKey,timeKey,dayRange,exportPlan,exportBlob,eventChain} from "./log-model.js";
export function createLogManager({tr,offline,logSync=null}){
 const root=node("section","lm-page"),heading=node("div","lm-heading"),title=node("h2","","Log"),notice=node("p","lm-notice"),tools=node("div","lm-tools"),search=node("div","lm-search"),chips=node("div","lm-chips"),timebar=node("div","lm-time"),chart=node("div","lm-chart"),summary=node("div","lm-summary"),list=node("div","lm-list"),pager=node("div","lm-pager"),status=node("p","lm-notice");
 status.setAttribute("role","status");heading.append(title,node("span","pm-demo","TRLOG"));root.append(heading,notice,tools,search,chips,timebar,chart,summary,list,pager,status);
 const dialog=node("dialog","lm-dialog");dialog.setAttribute("aria-labelledby","lm-title");root.append(dialog);
 let result=null,filters=emptyFilters(),keyword="",start="",end="",range={start:null,end:null},day=dateKey(Date.now()),order="desc",operation="",page=0,batch=false,selected=new Set(),modal=null,trigger=null,filterDraft=null,detail=null,scope="current",format="raw",exStart="",exEnd="",generation=0,last="",busy=false;
 let facets=null,facetState="",facetController=null,selectController=null,selectBusy=false,chainController=null,fullSelection=null;
 let visible=false,timer=null,controller=null,syncBusy=false,paused=false,syncState="lmUnavailable",syncEpoch=0,watermark=null,cursors=[null],debounce=null,exportController=null;
 const btn=(key,fn,cls="button")=>button(tr(key),fn,cls);
 const allLabel=()=>tr("lmAll");
 const componentLabel=id=>COMPONENTS.includes(id)?id+"： "+tr("lmComp"+id):id;
 const valueLabel=(k,v)=>v==="all"?allLabel():v==="non-http"?tr("lmNonHttp"):k==="component"?componentLabel(v):v;
 const current=()=>result?.rows??[];
 const queryKey=()=>JSON.stringify([watermark,args()]);
 const args=()=>({keyword,...filters,operation,start:range.start===null?null:String(range.start),end:range.end===null?null:String(range.end),day:String(dayRange(day).start),order,limit:PAGE_SIZE,stats:"1"});
 function note(key){last=key;status.textContent=tr(key);console.info("UI log: "+key);}
 function close(){generation++;facetController?.abort();facetController=null;chainController?.abort();chainController=null;exportController?.abort();exportController=null;busy=false;closeDropdown();if(dialog.open){dialog.close();if(trigger?.isConnected)trigger.focus();else tools.querySelector("button")?.focus();}modal=null;}
 dialog.addEventListener("cancel",e=>{e.preventDefault();close();});

 function open(view,from){if(!logSync)return;modal=view;trigger=from;paintDialog();if(!dialog.open)dialog.showModal();dialog.querySelector("[data-lm-focus]")?.focus();}
 function field(type,label,value,change){const wrap=node("label","lm-field",tr(label));const input=node("input","pm-input");input.type=type;if(type==="datetime-local")input.step="0.001";input.value=value;input.setAttribute("aria-label",tr(label));input.addEventListener("change",()=>change(input.value));wrap.append(input);return wrap;}
 function refresh(){selectController?.abort();selectController=null;selectBusy=false;clearTimeout(debounce);page=0;cursors=[null];watermark=null;void loadPage();}
 function applyTime(a,b){try{range=rangeOf(a,b);start=a;end=b;operation="";refresh();return true;}catch{note("lmInvalidTime");return false;}}
 function render(){
  notice.textContent=tr(logSync?syncState:"lmUnavailable");root.setAttribute("aria-label","Log");
  tools.replaceChildren();search.replaceChildren();timebar.replaceChildren();
  if(!logSync){chips.replaceChildren();chart.replaceChildren();summary.replaceChildren();list.replaceChildren();pager.replaceChildren();return;}
  const syncButton=btn("lmSyncNow",()=>void synchronize());syncButton.id="lm-sync";syncButton.disabled=syncBusy;
  const pause=btn(paused?"lmResume":"lmPause",()=>{paused=!paused;render();if(!paused)void synchronize();});pause.id="lm-pause";
  const select=btn(batch?"lmCancelSelection":"lmBatch",()=>{selectController?.abort();selectController=null;selectBusy=false;batch=!batch;selected.clear();fullSelection=null;render();});select.id="lm-batch";select.setAttribute("aria-pressed",String(batch));
  const dl=btn(batch?"lmDownloadSelected":"lmDownload",()=>{scope=batch?"selected":"current";format="raw";exStart="";exEnd="";open("export",dl);});dl.id="lm-download";
  const del=btn(batch?"lmDeleteSelected":"lmDelete",()=>{scope=batch?"selected":"current";exStart="";exEnd="";open("delete",del);});del.id="lm-delete";
  tools.append(syncButton,pause,select,dl,del);
  const q=node("input","pm-input");q.type="search";q.id="lm-keyword";q.value=keyword;q.placeholder=tr("lmSearch");q.setAttribute("aria-label",tr("lmSearch"));q.maxLength=4096;q.addEventListener("input",()=>{keyword=q.value;operation="";clearTimeout(debounce);syncEpoch++;controller?.abort();result=null;renderResults();debounce=setTimeout(refresh,180);});
  const f=btn("lmFilter",()=>{filterDraft={...filters};facets=null;facetState="lmFacetLoading";open("filter",f);void loadFacets();});f.id="lm-filter";
  const clear=btn("lmClear",()=>{filters=emptyFilters();keyword="";start="";end="";range={start:null,end:null};operation="";page=0;render();refresh();});
  const trace=btn("lmTrace",()=>{
   const id=q.value.trim();
   if(!id||id.length>128){q.focus();return;}
   operation=id;keyword="";filters=emptyFilters();start="";end="";range={start:null,end:null};
   close();render();refresh();
  });
  trace.id="lm-find-trace";trace.disabled=!q.value.trim();
  q.addEventListener("input",()=>{trace.disabled=!q.value.trim()||q.value.trim().length>128;});
  search.append(q,f,clear);tools.append(trace);
  const dayControls=node("div","lm-day");const shift=n=>{day=dateKey(dayRange(day).start+n*86400000);render();refresh();};
  const prev=button("‹",()=>shift(-1)),next=button("›",()=>shift(1));prev.setAttribute("aria-label",tr("lmPrevious"));next.setAttribute("aria-label",tr("lmNext"));
  const date=node("input","pm-input");date.type="date";date.value=day;date.setAttribute("aria-label",tr("lmDay"));date.addEventListener("change",()=>{try{dayRange(date.value);day=date.value;refresh();}catch{note("lmInvalidTime");}});
  dayControls.append(prev,date,next);
  const from=field("datetime-local","lmStart",start,v=>{start=v;}),to=field("datetime-local","lmEnd",end,v=>{end=v;});
  const apply=btn("lmApply",()=>{if(applyTime(from.querySelector("input").value,to.querySelector("input").value))renderResults();});
  timebar.append(dayControls,node("span","lm-zone","UTC+08:00"),from,to,apply);
  renderResults();status.textContent=last?tr(last):"";
 }
 async function loadFacets(){
  const through=watermark;if(through===null||!logSync.facets){facetState="lmFacetUnavailable";if(modal==="filter")paintDialog();return;}
  facetController?.abort();const ctl=new AbortController();facetController=ctl;
  try{const d=await logSync.facets(through,ctl.signal);if(ctl.signal.aborted||modal!=="filter"||watermark!==through)return;facets=d;facetState=Object.values(d.truncated).some(Boolean)?"lmFacetLimited":"";}
  catch{if(ctl.signal.aborted||modal!=="filter")return;facetState="lmFacetUnavailable";}
  if(modal==="filter"&&!ctl.signal.aborted){const active=document.activeElement;const key=active?.closest("[data-filter]")?.dataset.filter;if(!dialog.querySelector(".dropdown-list:not([hidden])")){paintDialog();if(key)dialog.querySelector(`[data-filter="${key}"] .button`)?.focus();}else{const note=dialog.querySelector("[data-facet-status]");if(note)note.textContent=tr(facetState||"lmFacetReady");const refresh=dialog.querySelector("[data-facet-refresh]");if(refresh)refresh.hidden=!facets;}}
 }
 async function selectAll(checked){
  if(selectBusy||!result||!batch)return;
  const snapshot=result,through=watermark,epoch=syncEpoch;
  if(snapshot.stats.total>10000){note("lmSelectionLimit");renderResults();return;}
  const key=queryKey();const apply=ids=>{const next=new Set(selected);for(const id of ids)checked?next.add(id):next.delete(id);if(next.size>10000){note("lmSelectionLimit");return;}selected=next;fullSelection=checked?{key,ids:[...ids]}:null;};
  if(fullSelection?.key===key){apply(fullSelection.ids);renderResults();return;}
  if(snapshot.stats.total===snapshot.rows.length){apply(snapshot.rows.map(r=>r.id));renderResults();return;}
  if(!logSync.selectIds||through===null){note("lmSelectionFailed");renderResults();return;}
  const ctl=new AbortController();selectController=ctl;selectBusy=true;renderResults();
  try{const ids=await logSync.selectIds({...args(),through},ctl.signal);if(!ctl.signal.aborted&&epoch===syncEpoch&&result===snapshot&&batch){if(ids.length!==snapshot.stats.total)throw Error("STALE_SELECTION");apply(ids);}}
  catch(e){if(!ctl.signal.aborted&&epoch===syncEpoch)note(e.message==="RESOURCE_LIMIT"?"lmSelectionLimit":"lmSelectionFailed");}
  finally{if(selectController===ctl){selectController=null;selectBusy=false;if(visible)renderResults();}}
 }
 function renderResults(){
  if(!logSync)return;
  const rows=current();
  chips.replaceChildren();for(const k of FILTERS)if(filters[k]!=="all"){const b=button(valueLabel(k,filters[k])+" ×",()=>{filters={...filters,[k]:"all"};refresh();},"button lm-chip");chips.append(b);}
  if(operation)chips.append(button("Operation: "+operation+" ×",()=>{operation="";refresh();},"button lm-chip"));
  const bins=result?.stats?.bins??Array.from({length:24},()=>({normal:0,warn:0,error:0})),max=Math.max(1,...bins.map(b=>b.normal+b.warn+b.error));chart.replaceChildren();
  for(let i=0;i<24;i++){const b=bins[i],n=b.normal+b.warn+b.error;
   const x=button("",()=>{range=dayRange(day,i);start=new Date(range.start+8*3600000).toISOString().slice(0,16);end=new Date(range.end+8*3600000).toISOString().slice(0,23);operation="";page=0;render();refresh();},"lm-hour");
   x.title=String(i).padStart(2,"0")+":00 · INFO/DEBUG "+b.normal+" WARN "+b.warn+" ERROR "+b.error;x.setAttribute("aria-label",x.title);
   const stack=node("span","lm-stack");stack.style.height=(n/max*100)+"%";
   for(const k of ["normal","warn","error"]){const seg=node("span","lm-"+k);seg.style.flex=String(b[k]);if(b[k])stack.append(seg);}x.append(stack);chart.append(x);}
  summary.replaceChildren(node("span","",tr("lmResults")+" "+(result?.stats?.total??"—")),node("span","","WARN "+(result?.stats?.warn??"—")),node("span","","ERROR "+(result?.stats?.error??"—")));
  const sorting=btn(order==="desc"?"lmNewest":"lmOldest",()=>{order=order==="desc"?"asc":"desc";refresh();});summary.append(sorting);
  if(batch){const label=node("label","pm-checklabel",tr("lmSelectResults"));const a=node("input","");a.type="checkbox";a.id="lm-all";a.checked=!!result?.stats?.total&&((fullSelection?.key===queryKey()&&fullSelection.ids.length===result.stats.total&&fullSelection.ids.every(id=>selected.has(id)))||(result.stats.total===rows.length&&rows.every(r=>selected.has(r.id))));a.indeterminate=rows.some(r=>selected.has(r.id))&&!a.checked;a.disabled=selectBusy||!result?.stats?.total;a.addEventListener("change",()=>void selectAll(a.checked));label.prepend(a);summary.append(label,node("span","",tr("lmSelected")+" "+selected.size));}
  const dl=tools.querySelector("#lm-download"),del=tools.querySelector("#lm-delete");if(dl)dl.disabled=selectBusy||(batch?!selected.size:!result?.stats?.total);if(del)del.disabled=selectBusy||(batch?!selected.size:!result?.stats?.total);
  list.replaceChildren();
  for(const r of rows){
   const line=node("div","lm-row");line.dataset.event=r.id;
   if(batch){const check=node("input","");check.type="checkbox";check.checked=selected.has(r.id);check.setAttribute("aria-label",r.id);check.addEventListener("change",()=>{if(check.checked&&selected.size>=10000){note("lmSelectionLimit");renderResults();return;}check.checked?selected.add(r.id):selected.delete(r.id);renderResults();});line.append(check);}
   const body=button("",()=>{detail=r;open("detail",body);},"lm-event");
   const meta=node("div","lm-meta");const level=node("span","lm-level",r.level);level.dataset.level=r.level;meta.append(node("span","",r.time===null?tr("lmUnknownTime"):dateKey(r.time)+" "+timeKey(r.time)),level);
   const msg=node("div","lm-message",r.message||[r.raw.operation||r.raw.ec_id||r.raw.type,r.raw.status].filter(v=>typeof v==="string").join(" · ")||r.id);
   const before=r.raw.before_revision||r.raw.before_sha256,after=r.raw.after_revision||r.raw.after_sha256;
   if(before||after)msg.append(node("div","lm-notice",[before,after].map(x=>typeof x==="string"?x.slice(0,12):"—").join(" → ")));
   const info=node("div","lm-meta",[componentLabel(r.component),r.agent,r.method,r.status??"",r.duration===null?"":r.duration+" ms"].filter(x=>x!=="").join(" · "));
   body.append(meta,msg,info);line.append(body);list.append(line);
  }
  if(!rows.length)list.append(node("p","pm-empty",tr(result?"empty":syncState)));
  pager.replaceChildren();const p=btn("lmPrevious",()=>{page--;void loadPage();}),n=btn("lmNext",()=>{const next=result?.next;if(!next)return;cursors[page+1]=next;page++;void loadPage();});p.disabled=page===0||syncBusy;n.disabled=!result?.next||syncBusy;pager.append(p,node("span","",String(page+1)),n);
 }
 function head(key){const h=node("header","dialog-heading"),t=node("h2","",tr(key));t.id="lm-title";const x=button("",close,"button icon-button");x.append(icon("close"));x.setAttribute("aria-label",tr("close"));x.dataset.lmFocus="";h.append(t,x);dialog.append(h);}
 function actions(...buttons){const x=node("div","pm-actions");x.append(...buttons);return x;}
 function paintDialog(){
  closeDropdown();dialog.replaceChildren();
  if(modal==="filter"){
   head("lmFilter");const grid=node("div","lm-filter-grid");
   const vals={level:["DEBUG","INFO","WARN","ERROR",...current().map(r=>r.level)],method:["GET","POST","PUT","PATCH","DELETE","HEAD","OPTIONS","non-http",...current().map(r=>r.method)],status:["2xx","3xx","4xx","5xx","non-http",...current().map(r=>r.status===null?"":String(r.status))],agent:current().map(r=>r.agent),component:[...COMPONENTS,...current().map(r=>r.component)]};
   const keys={level:"lmLevel",method:"lmMethod",status:"lmHttpStatus",agent:"lmAgent",component:"lmComponent"};
   for(const k of FILTERS){const wrap=node("div","lm-filter-field");wrap.dataset.filter=k;const options=["all",...new Set([...vals[k],...(facets?.options?.[k]??[]),filterDraft[k]].filter(v=>v&&v!=="all"))].map(value=>({value,label:valueLabel(k,value)}));
    wrap.append(node("span","",tr(keys[k])),dropdown(tr(keys[k]),options,filterDraft[k],v=>{filterDraft={...filterDraft,[k]:v};paintDialog();dialog.querySelector('[data-filter="'+k+'"] .button')?.focus();}));grid.append(wrap);}
   const facetNote=node("p","lm-notice",facetState?tr(facetState):"");facetNote.dataset.facetStatus="";const optionsRefresh=btn("lmFacetReady",()=>{paintDialog();});optionsRefresh.hidden=!facets;optionsRefresh.dataset.facetRefresh="";dialog.append(grid,facetNote,optionsRefresh,actions(btn("lmReset",()=>{filterDraft=emptyFilters();paintDialog();}),btn("lmApply",()=>{filters={...filterDraft};operation="";close();refresh();})));return;
  }
  if(modal==="detail"){
   head("lmDetail");const r=detail;dialog.append(node("p","lm-message",r.message),node("pre","lm-json",JSON.stringify(r.raw,null,2)));
   if(r.operation){const chain=node("div","lm-chain-preview"),load=btn("lmChainPreview",async()=>{if(watermark===null||!logSync.collectRows)return;load.disabled=true;chainController?.abort();const ctl=new AbortController();chainController=ctl;const token=watermark;chain.textContent=tr("lmSyncing");try{const rows=await logSync.collectRows({operation:r.operation,through:token,order:"asc"},ctl.signal);if(ctl.signal.aborted||modal!=="detail"||detail!==r)return;const map=new Map(),ambiguous=new Set();for(const x of rows){const id=x.raw.event_id;if(typeof id==="string"&&id){if(map.has(id))ambiguous.add(id);else map.set(id,x.id);}}const linked=rows.map(x=>({...x,parent:x.parent?(ambiguous.has(x.parent)?"unresolved:"+x.parent:map.get(x.parent)??"unresolved:"+x.parent):""}));const ordered=eventChain({rows:linked},r.operation);chain.replaceChildren(node("p","lm-notice",tr(ordered.incomplete?"lmChainIncomplete":"lmChainVisible")+" · "+ordered.rows.length));const ol=node("ol","lm-chain");for(const x of ordered.rows.slice(0,100))ol.append(node("li","",x.id+" · "+(x.message||x.raw.type||"")));chain.append(ol);if(ordered.rows.length>100)chain.append(node("p","lm-notice",tr("lmChainLimited")));}catch{if(!ctl.signal.aborted)chain.textContent=tr("lmExportFailed");}finally{if(!ctl.signal.aborted)load.disabled=false;}});dialog.append(node("h3","","Event Chain"),node("p","lm-notice",tr("lmTraceGlobal")),load,chain);dialog.append(btn("lmTrace",()=>{operation=r.operation;keyword="";filters=emptyFilters();start="";end="";range={start:null,end:null};close();render();refresh();}));}
   return;
  }
  const deleting=modal==="delete";head(deleting?"lmDelete":"lmDownload");
  const choices=["current","selected","all"].map(value=>({value,label:tr("lmScope"+value)}));
  dialog.append(dropdown(tr("lmScope"),choices,scope,v=>{scope=v;paintDialog();}));
  const a=field("datetime-local","lmStart",exStart,v=>{exStart=v;estimate();}),b=field("datetime-local","lmEnd",exEnd,v=>{exEnd=v;estimate();});dialog.append(a,b);
  if(!deleting)dialog.append(dropdown(tr("lmFormat"),["raw","dictionary","gzip"].map(value=>({value,label:value==="raw"?"JSON":value==="dictionary"?"Dictionary JSON":"Dictionary / JSON + GZIP"})),format,v=>{format=v;paintDialog();}));
  const stats=node("pre","lm-estimate");dialog.append(stats);
  const exportArgs=()=>{
   const r=rangeOf(a.querySelector("input").value,b.querySelector("input").value),base=scope==="current"?args():{order,stats:"0"};
   const lo=scope==="current"&&range.start!==null?(r.start===null?range.start:Math.max(range.start,r.start)):r.start;
   const hi=scope==="current"&&range.end!==null?(r.end===null?range.end:Math.min(range.end,r.end)):r.end;
   if(lo!==null&&hi!==null&&lo>hi)throw Error("INVALID_TIME");
   return {...base,start:lo===null?null:String(lo),end:hi===null?null:String(hi),through:watermark,ids:scope==="selected"?[...selected].map(x=>x.slice(4)).join(","):null};
  };
  const go=btn(deleting?"lmDelete":"lmDownload",async()=>{
   if(deleting||busy)return;let payload;try{payload=exportArgs();}catch{note("lmInvalidTime");return;}
   const epoch=++generation;busy=true;go.disabled=true;exportController=new AbortController();stats.textContent=tr("lmSyncing");
   try{const records=await logSync.collect(payload,exportController.signal);if(epoch!==generation)return;if(!records.length){stats.textContent=tr("empty");return;}
    const plan=exportPlan(records,format),blob=await exportBlob(plan);if(epoch!==generation)return;
    const url=URL.createObjectURL(blob),link=node("a","");link.href=url;link.download="cluster-log."+ (plan.format==="gzip"?"json.gz":"json");root.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
    stats.textContent=tr("lmResults")+" "+plan.count+"\nJSON "+plan.rawBytes+" B\nDictionary "+plan.dictBytes+" B\n"+tr("lmActual")+" "+blob.size+" B";note("lmExported");}
   catch(e){if(epoch===generation)stats.textContent=tr(e.message==="EXPORT_LIMIT"?"lmExportLimit":"lmExportFailed");}
   finally{if(epoch===generation){busy=false;exportController=null;go.disabled=false;}}
  });
  go.id=deleting?"lm-confirm-delete":"lm-confirm-download";dialog.append(actions(btn("pmCancel",close),go));
  function estimate(){try{exportArgs();const n=scope==="selected"?selected.size:scope==="current"?result?.stats?.total:null;
   stats.textContent=(n===null||n===undefined?"":tr("lmResults")+" "+n+"\n")+tr(deleting?"lmDeleteDisabled":"lmExportBound");
   go.disabled=deleting||busy||scope==="selected"&&!selected.size||format==="gzip"&&typeof CompressionStream!=="function";
  }catch{stats.textContent=tr("lmInvalidTime");go.disabled=true;}}
  estimate();
 }
 function schedule(){
  clearTimeout(timer);timer=null;if(visible&&logSync&&!paused&&page===0)timer=setTimeout(()=>void poll(),3000);
 }
 async function poll(){
  if(!visible||!logSync||syncBusy||selectBusy||dialog.open||paused||page!==0){schedule();return;}
  const epoch=syncEpoch;try{controller=new AbortController();const high=await logSync.head(controller.signal,watermark);if(visible&&epoch===syncEpoch&&!paused&&page===0&&high!==watermark){watermark=null;cursors=[null];void loadPage();return;}}
  catch{if(visible&&epoch===syncEpoch){syncState="lmSyncFailed";notice.textContent=tr(syncState);}}
  schedule();
 }
 async function synchronize(){if(!visible||!logSync||dialog.open)return;clearTimeout(debounce);page=0;cursors=[null];watermark=null;await loadPage();}
 async function loadPage(){
  if(!visible||!logSync)return;selectController?.abort();selectController=null;selectBusy=false;clearTimeout(timer);controller?.abort();const epoch=++syncEpoch;controller=new AbortController();syncBusy=true;
  const token=watermark,cursor=cursors[page]??null;
  result=null;syncState="lmSyncing";notice.textContent=tr(syncState);renderResults();const b=tools.querySelector("#lm-sync");if(b)b.disabled=true;
  try{
   const r=await logSync.query({...args(),through:token,cursor},controller.signal);if(epoch!==syncEpoch||!visible)return;
   watermark=r.through;result=r;syncState="lmSynced";
  }catch(e){if(epoch!==syncEpoch)return;result=null;syncState="lmSyncFailed";if(e.message==="LOG_CURSOR_RESET"){page=0;cursors=[null];watermark=null;selected.clear();fullSelection=null;}}
  finally{if(epoch===syncEpoch){syncBusy=false;controller=null;if(visible){notice.textContent=tr(syncState);renderResults();const b=tools.querySelector("#lm-sync");if(b)b.disabled=false;schedule();}}}
 }
 function activate(){if(!visible){visible=true;render();void synchronize();}else render();}
 function deactivate(){selected.clear();fullSelection=null;selectController?.abort();selectController=null;selectBusy=false;visible=false;syncEpoch++;clearTimeout(timer);clearTimeout(debounce);timer=null;controller?.abort();controller=null;syncBusy=false;close();result=null;watermark=null;}
 return {root,render,close,activate,deactivate};
}
