/** Stage 04 shell: no core calls; all navigation is a bounded local UI state. */
import {node,button,brandLogo,stateView} from "./components.js";
import {createPermission} from "./permission.js";
import {createLogManager} from "./log-manager.js";
import {createListManager} from "./list-manager.js";
export const ROUTES=Object.freeze(["permission","log","tags","grammars","system"]);
export const DEFAULT_ROUTE="permission";
export const routeFromHash=hash=>typeof hash==="string"&&ROUTES.includes(hash.slice(1))&&hash.startsWith("#")?hash.slice(1):DEFAULT_ROUTE;
const NS="http"+"://www.w3.org/2000/svg";
const PATHS=Object.freeze({
  permission:["M12 3L21 7V12Q21 18 12 22Q3 18 3 12V7Z M8 12L11 15L16 9"],
  log:["M5 5Q5 3 7 3H17Q19 3 19 5V19Q19 21 17 21H7Q5 21 5 19Z","M9 7H15M9 11H15M9 15H13"],
  tags:["M3 4H12L21 13L13 21L3 11Z","M8.7 8A1.2 1.2 0 1 1 6.3 8A1.2 1.2 0 1 1 8.7 8"],
  grammars:["M7 3H5Q3 3 3 7V10L1 12L3 14V17Q3 21 5 21H7M17 3H19Q21 3 21 7V10L23 12L21 14V17Q21 21 19 21H17M9 9H15M9 15H15"],
  system:["M4 5H6M10 5H20M4 12H14M18 12H20M4 19H8M12 19H20","M10 5A2 2 0 1 1 6 5A2 2 0 1 1 10 5M18 12A2 2 0 1 1 14 12A2 2 0 1 1 18 12M12 19A2 2 0 1 1 8 19A2 2 0 1 1 12 19"],
  gear:["M9 3H15L16 6L19 6.5L22 11L20 13L20 16L16 20L13 19L10 21L6 18L6 15L3 13L4 8L8 7Z","M15.8 12A3.3 3.3 0 1 1 9.2 12A3.3 3.3 0 1 1 15.8 12"],
  edge:["M15 5L8 12L15 19"]
});
export function lineIcon(name){
  const svg=document.createElementNS(NS,"svg");svg.setAttribute("viewBox","0 0 24 24");svg.setAttribute("class","shell-icon");svg.setAttribute("aria-hidden","true");
  if(Object.hasOwn(PATHS,name))for(const d of PATHS[name]){const path=document.createElementNS(NS,"path");path.setAttribute("d",d);svg.append(path);}
  return svg;
}
export function createShell(body,{tr,getPreferences,updatePreferences,onSettings,offline=false,logSync=null,logsOnly=false,gateway=null}){
  let active=logsOnly?"log":routeFromHash(location.hash),disposed=false;
  const top=node("header","shell-top");
  const logo=brandLogo();logo.width=32;logo.height=32;logo.alt="";
  const brand=node("div","shell-brand");
  brand.append(node("div","shell-brand-name","Cluster Memory"),node("div","shell-sub","MANAGEMENT CONSOLE"));
  const gear=button("",()=>onSettings(gear),"button shell-gear");gear.id="app-settings";gear.append(lineIcon("gear"));
  top.append(logo,brand,gear);
  const layout=node("div","shell-layout");
  const side=node("nav","shell-side");side.id="cm-sidebar";
  const inner=node("div","shell-side-inner");
  const navTitle=node("div","shell-nav-title");
  const navList=node("div","shell-nav-list");
  const navButtons=new Map();
  for(const id of ROUTES){
    const b=button("",()=>navigate(id),"shell-nav");b.dataset.route=id;
    const label=node("span","shell-nav-label");b.append(lineIcon(id),label);navButtons.set(id,{b,label});if(logsOnly&&id!=="log")b.disabled=true;navList.append(b);
  }
  const sideFoot=node("div","shell-side-foot");
  const envLabel=node("div","shell-sub");
  const envValue=node("span","");
  sideFoot.append(envLabel,envValue);inner.append(navTitle,navList,sideFoot);side.append(inner);
  const edge=button("",()=>updatePreferences({sidebarOpen:!getPreferences().sidebarOpen}),"shell-edge");edge.id="sidebar-edge";edge.setAttribute("aria-controls",side.id);
  const grip=node("span","shell-edge-grip");grip.append(lineIcon("edge"));edge.append(grip);
  const workspace=node("section","shell-workspace");workspace.setAttribute("aria-labelledby","workspace-title");
  const crumb=node("div","shell-crumb");crumb.setAttribute("aria-hidden","true");
  const placeholder=node("div","shell-placeholder");
  const ghost=brandLogo("workspace-logo");ghost.width=65;ghost.height=65;ghost.alt="";
  const title=node("h1","shell-page-title");title.id="workspace-title";title.tabIndex=-1;
  const reserved=node("p","shell-reserved");
  const status=stateView("unavailable","");status.id="status";
  placeholder.append(ghost,title,reserved,status);
  const permission=createPermission({tr,offline}),logs=createLogManager({tr,offline,logSync});const lists=createListManager({tr,navigate,gateway});const system=systemPanel(tr,gateway);workspace.append(system.root,crumb,placeholder,permission.root,logs.root,lists.root);
  layout.append(side,edge,workspace);
  const foot=node("footer","shell-foot");foot.append(node("span","","CLUSTER MEMORY"),node("span","","UI V1.3"));
  body.classList.add("shell-app");body.replaceChildren(top,layout,foot);
  function render(){
    const p=getPreferences(),open=p.sidebarOpen===true;
    body.dataset.open=String(open);
    if(!open&&side.contains(document.activeElement))edge.focus();
    side.inert=!open;side.setAttribute("aria-hidden",String(!open));edge.setAttribute("aria-expanded",String(open));
    edge.setAttribute("aria-label",tr(open?"collapse":"expand"));edge.title=tr(open?"collapse":"expand");
    gear.setAttribute("aria-label",tr("settings"));gear.title=tr("settings");
    navTitle.textContent=tr("navigation");side.setAttribute("aria-label",tr("navigation"));
    envLabel.textContent=tr("environment");envValue.textContent=tr(gateway?"sysLimit":"localWorkspace");
    for(const [id,{b,label}] of navButtons){label.textContent=tr(id);b.title=tr(id);if(id===active)b.setAttribute("aria-current","page");else b.removeAttribute("aria-current");}
    crumb.textContent="Memory / "+tr(active);title.textContent=tr(active);reserved.textContent=tr("placeholder");
    status.textContent=tr(offline?"unavailable":"noLive");
    status.dataset.code=offline?"NOT_CONNECTED":"RESERVED";
    system.root.hidden=active!=="system";if(active==="system")void system.show();else system.stop();placeholder.hidden=active==="system"||active==="permission"||active==="log"||active==="tags"||active==="grammars";lists.root.hidden=active!=="tags"&&active!=="grammars";permission.root.hidden=active!=="permission";logs.root.hidden=active!=="log";
    if(active==="permission")permission.render();else permission.close();
    if(active==="log")logs.activate();else logs.deactivate();
    if(active==="tags"||active==="grammars")lists.activate(active==="tags"?"tag":"grammar");else lists.deactivate();
  }
  function navigate(id){
    if(disposed||!ROUTES.includes(id)||(logsOnly&&id!=="log"))return false;
    if(active!==id){active=id;location.hash=id;render();console.info("UI navigation: ROUTE_CHANGED");}
    return true;
  }
  function syncHash(){
    if(disposed)return;
    const next=logsOnly?"log":routeFromHash(location.hash);
    if(location.hash!=="#"+next)history.replaceState(null,"","#"+next);
    if(active!==next){active=next;render();}
  }
  window.addEventListener("hashchange",syncHash);syncHash();render();
  return {render,navigate,dispose(){disposed=true;logs.deactivate();lists.deactivate();window.removeEventListener("hashchange",syncHash);}};
}

function systemPanel(tr,gateway){
 const root=node("section","sys-panel"),tabs=node("div","sys-tabs"),content=node("div","sys-content");
 root.append(tabs,node("p","sl-notice",tr("sysLimit")),content);
 let current="sysOverview",controller,epoch=0,busy=false;
 const routes={sysOverview:"runtime.status",sysSpaces:"spaces.list",sysAgent:"agents.status",sysPerf:"metrics.read",sysDiag:"owner.descriptor"};
 function stop(){epoch++;controller?.abort();content.replaceChildren();}
 async function show(key=current,notice=null){
  stop();current=key;const run=epoch;controller=new AbortController();
  root.children[1].textContent=tr("sysLimit");tabs.replaceChildren();
  for(const id of Object.keys(routes)){
   const t=button(tr(id),()=>show(id),"button");t.dataset.panel=id;t.setAttribute("aria-pressed",String(id===key));tabs.append(t);
  }
  tabs.append(button(tr("sysRefresh"),()=>show()));
  const status=node("p","sl-notice",tr("slLoading"));status.setAttribute("role","status");content.append(status);
  function card(label,value){
   const tile=node("div","sys-card");
   tile.append(node("small","",label),node("strong","",value==null?tr("sl_unavailable"):String(value)));
   content.append(tile);
  }
  const start=performance.now();
  const response=await gateway?.request(routes[key],{},controller.signal);
  if(run!==epoch)return;
  const data=response?.ok?response.data:null;
  status.textContent=data?tr("slReady"):tr("sl_unavailable");
  if(key==="sysOverview"){
   card("MainCore",data?.maincore);card("B · V",data?.policy_version);
   for(const id of ["A","B","C","D","E","F","G","RDS","CLIHelp","HTTPGateway","UI"])card(id.length===1?id+" · "+tr("lmComp"+id):id,data?.disabled?.includes(id)?null:data?.components?.[id]);
  }else if(key==="sysSpaces"){
   if(data?.spaces?.length===0)status.textContent=tr("empty");
   const capabilities=await gateway?.request("capabilities.describe",{},controller.signal);
   if(run!==epoch)return;
   const canMount=!!gateway?.mutate&&capabilities?.ok&&capabilities.data?.capabilities?.["spaces.mount"]?.available===true;
   const canUnmount=!!gateway?.mutate&&capabilities?.ok&&capabilities.data?.capabilities?.["spaces.unmount"]?.available===true;
   const controls=[];
   async function change(cap,payload){
    if(busy)return;
    busy=true;controls.forEach(x=>x.disabled=true);status.textContent=tr("slLoading");
    let response;
    try{response=await gateway.mutate(cap,payload);}catch{response={ok:false,code:"OUTCOME_UNKNOWN"};}
    finally{busy=false;}
    if(run!==epoch)return;
    // Do not replay on a network failure: list current state first.
    await show(key,response?.ok?tr("spaceDone"):tr("spaceCheck")+" · "+(response?.code??"OUTCOME_UNKNOWN"));
   }
   const form=node("div","sys-card");
   form.append(node("strong","",tr("spaceMount")),node("p","sl-notice",tr("spaceReadOnly")));
   const idLabel=node("label","",tr("spaceId")),id=node("input","");id.id="mount-storage-id";id.maxLength=64;id.autocomplete="off";idLabel.htmlFor=id.id;
   const pathLabel=node("label","",tr("spacePath")),path=node("input","");path.id="mount-source-path";path.maxLength=4096;path.autocomplete="off";pathLabel.htmlFor=path.id;
   const add=button(tr("spaceMount"),()=>{
    if(!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(id.value)||!path.value){status.textContent=tr("spaceInput");return;}
    if(confirm(tr("spaceReadOnly")))void change("spaces.mount",{storage_id:id.value,source:path.value});
   });add.id="mount-submit";add.disabled=!canMount||busy;controls.push(add);
   id.disabled=path.disabled=!canMount||busy;
   form.append(idLabel,id,pathLabel,path,add);
   if(!canMount)form.append(node("p","sl-notice",tr("spaceOptIn")));
   content.append(form);
   for(const space of data?.spaces??[]){
    card(space.storage_id,[space.state,space.mode,space.format].filter(Boolean).join(" · "));
    const remove=button(tr("spaceUnmount"),()=>{if(confirm(tr("spaceKeepSource")+" · "+space.storage_id))void change("spaces.unmount",{storage_id:space.storage_id});});
    remove.dataset.unmount=space.storage_id;remove.disabled=!canUnmount||busy;controls.push(remove);content.lastElementChild.append(remove);
   }
   if(notice)status.textContent=notice;
  }else if(key==="sysAgent"){
   card("RWXD",data?.rwxd);card("UTC",data?.expires?new Date(data.expires*1000).toISOString():null);
   const revoke=button(tr("sysRevoke"),async()=>{
    if(!confirm(tr("sysRevoke")))return;
    revoke.disabled=true;
    if(await gateway.revoke())location.replace(location.pathname);
    else status.textContent=tr("slFailed");
   });
   revoke.disabled=!gateway?.revoke;content.append(revoke);
  }else if(key==="sysPerf"){
   if(data)card("HTTP · ms",(performance.now()-start).toFixed(1));
   for(const k of ["requests","active","bytes","bytes_per_second","cpu_seconds","rss_bytes","completed_api_requests","failed_api_requests","busy_connections","api_error_rate","latency_samples","p50_ms","p95_ms","p99_ms"])card(k,data?.[k]);
   requestAnimationFrame(a=>requestAnimationFrame(b=>{if(run===epoch)card("UI · ms",(b-a).toFixed(2));}));
   const dfcs=await gateway?.request("dfcs.stats",{},controller.signal);
   if(run!==epoch)return;
   const d=dfcs?.ok&&dfcs.data?.scope==="current_session"&&dfcs.data?.pools?.length===16?dfcs.data:null;
   card("DFCS · current_session · bytes",d?.active_bytes);
   card("DFCS · capacity_bytes",d?.capacity_bytes);
   card("DFCS · max_entries",d?.max_entries);
   for(const pool of d?.pools??[]){
    if(pool.accessible!==true){card("RWXD · "+pool.rwxd,null);continue;}
    card("RWXD · "+pool.rwxd,"UD "+(pool.modes?.UD??0)+" / GT "+(pool.modes?.GT??0)+" · "+pool.bytes+" B");
    card(pool.rwxd+" · first_delivery_mean_ms",pool.first_delivery_mean_ms);
    card(pool.rwxd+" · due_wait_mean_ms",pool.due_wait_mean_ms);
   }
  }else{
   card("HTTP",gateway?location.origin:null);card("B · V",data?.policy_version);
   card("Owner · Ed25519",data?.enabled);card("Owner · IPC",null);
   for(const action of ["sysStop","sysUpdate"]){
    const x=button(tr(action),()=>{});x.disabled=true;x.title=tr("sysLimit");content.append(x);
   }
  }
 }
 return {root,show,stop};
}
