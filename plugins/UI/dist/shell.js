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
  const permission=createPermission({tr,offline}),logs=createLogManager({tr,offline,logSync});const lists=createListManager({tr,navigate,gateway});workspace.append(crumb,placeholder,permission.root,logs.root,lists.root);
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
    envLabel.textContent=tr("environment");envValue.textContent=tr("localWorkspace");
    for(const [id,{b,label}] of navButtons){label.textContent=tr(id);b.title=tr(id);if(id===active)b.setAttribute("aria-current","page");else b.removeAttribute("aria-current");}
    crumb.textContent="Memory / "+tr(active);title.textContent=tr(active);reserved.textContent=tr("placeholder");
    status.textContent=tr(offline?"unavailable":"noLive");
    status.dataset.code=offline?"NOT_CONNECTED":"RESERVED";
    placeholder.hidden=active==="permission"||active==="log"||active==="tags"||active==="grammars";lists.root.hidden=active!=="tags"&&active!=="grammars";permission.root.hidden=active!=="permission";logs.root.hidden=active!=="log";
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
