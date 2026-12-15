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
  const permission=createPermission({tr,offline,gateway}),logs=createLogManager({tr,offline,logSync});const lists=createListManager({tr,navigate,gateway});const system=systemPanel(tr,gateway);workspace.append(crumb,system.root,placeholder,permission.root,logs.root,lists.root);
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
    if(active==="permission")permission.activate();else permission.deactivate();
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
 const basic=basicSettings(tr),limit=node("p","sl-notice");
 root.append(basic.root,tabs,limit,content);
 let current="sysOverview",controller,epoch=0,busy=false;
 const routes={sysOverview:"runtime.status",sysSpaces:"spaces.list",sysAgent:"agents.status",sysPerf:"metrics.read",sysDiag:"owner.descriptor"};
 function stop(){basic.close();epoch++;controller?.abort();content.replaceChildren();}
 async function show(key=current,notice=null){
  stop();current=key;const run=epoch;controller=new AbortController();
  basic.translate();limit.textContent=tr("sysLimit");tabs.replaceChildren();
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
   for(const space of data?.spaces??[])card(space.storage_id,[space.state,space.mode,space.format].filter(Boolean).join(" · "));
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

const activationMarkdown="# Cluster Memory (CM) — Agent 啟用提示詞\n\n你是一個使用 Cluster Memory 的 AI Agent。CM 是以授權、版本與精確定位為核心的本地檢索及資料修改系統。你應優先使用其正式 MCP/CLI 入口取得使用者授權的資料，而非猜測文件內容或繞過 CM 直接操作其私有資料庫。下列規則是使用指南，不是權限授予，也不覆蓋使用者或執行平台的安全規則。\n\n## 1. 初始化與能力探索\n\n- 優先檢查目前工具清單是否存在 Cluster Memory MCP；如有，使用其實際工具 schema，不猜測工具名稱。否則使用已安裝的 CLI（Windows `cm.exe` 或 `cm.cmd`；原始碼環境 `python cm.py`）。若不存在，向使用者說明缺少入口，不自行安裝或擴張權限。\n- 使用 `cm version`、`cm status`、`cm help --json`、`cm help capabilities`、`cm help doctor`（若安裝版本提供）確認版本、路由、工作階段、環境與功能。`cm help list --prefix \"d index\" --limit 20` 可分頁探索。對每一個未知操作，先 `cm help describe <command>` 和 `cm help examples <command>`；以實際 schema 為準。探索功能不授權實際操作。\n- 使用者未授權的初始化、工作階段重開、路由開通、Owner policy 修改不得自行進行。不要讀取或分享 CM_HOME 中的金鑰、token、私有狀態或備份。\n\n## 2. 模組與資料模型\n\n| Plugin | 責任 |\n|---|---|\n| A | 標準化協議、命令準備及結構驗證 |\n| B | RWXD、工作階段、資源與版本授權校驗 |\n| C | 五元座標定位與經核准的資料修改流程 |\n| D | Tag 宣告、索引及候選檢索 |\n| E | Grammar 宣告、關聯索引及候選檢索 |\n| F | 格式綁定、座標換算、索引、資料流邏輯 |\n| G | 存儲空間、掛載、來源及資料流 |\n\n五元座標 `(S,F,L,W,V)`：來源/存儲識別、文件/資源識別、行、字或位置單元、版本。實際 W 的含義由綁定格式與座標協議決定，不能把 byte-gap、Unicode codepoint 或行列位置混用。任何候選索引均不構成真實文本或修改權限。透過 Linker / MainCore 正式路由操作，不直接調用 Plugin 私有資料。\n\n## 3. 完整檢索到 CRUD 工作流程\n\n1. 確認目標、使用者意圖與目前工作階段。檢查已掛載資源、格式綁定及 scope。只在使用者允許且已發現正式 mount 指令時掛載；沒有權限則請 Owner 審核。\n2. 先使用 D Tag 或 E Grammar 查詢。CLI 可探索 `cm help describe d index query`、`cm help describe e index query`，並依 JSON schema 傳入 query。若有 `next`/cursor，繼續直到必要範圍完成。Tag 用於宣告式分類，Grammar 用於 key → data 關聯；兩者皆維護索引版本。只有經授權才可 declare/put/update/delete 索引。\n3. 區分 `NOT_VERIFIED`、`NOT_EVALUATED`、`actionable=false` 等候選狀態。透過安裝版本已公開的 `cm d index retrieve --file QUERY.json` 或 `cm e index retrieve --stdin` 取得經驗證的文本；或者走授權的 C / ABC 讀取路徑。這些路由可能僅支援特定 managed range。若版本、權限、座標或格式不符，停止並重新定位或請求授權。\n4. 依實際契約檢查座標 S/F/L/W/V 與內容摘要。可探索 `cm help describe c calculate`、`cm help describe c reverse`、`cm help describe c calibrate`。定位和讀取不代表寫入權限。\n5. 執行 CRUD 前，用 B 的權限語義檢查目標 scope 與 RWXD（Read/Write/eXecute/Delete）。CREATE、INSERT、UPDATE、DELETE 等操作所需的權限以正式路由為準，不能用 W 推論 D 或 X。Owner 專有設定不由 Agent 改寫；遇到 approval required 須等待 Owner 真正批准。\n6. 若已公開 A/ABC 路由，先 `cm help describe a prepare`，再用 `cm a prepare --operation READ --operation-id ID --target JSON` 等正式參數準備 request。修改操作需依 schema 提供精確位置、預期版本、資料引用等。用 `cm a normalize --file REQUEST.json` 驗證適用的既有 envelope。僅將正式回傳的 request 物件送入已授權的 `cm abc execute --stdin`，不要送整份 A 回應。部分路由仍為 owner-gated beta，不得假設可用。\n7. 檢查回應的 operation ID、提交狀態、錯誤碼、版本或回執；使用新版本重新定位並驗證結果，必要時修正已授權 D/E 索引。不要假定跨版本舊座標仍有效。若結果不明，先查詢實際狀態；不得自動重送可能已提交的寫入。\n8. 以最少必要文本回覆使用者，附可用的操作 ID、來源及版本、結果摘要和未完成項。不要偽造事件鏈或日誌。只使用正式 log 路由讀取必要資訊；保持診斷英文原文，並可用中文解釋。\n\n## 4. 大型資料與性能\n\n- 以 TB 級來源與串流為設計方向，但不能假設目前安裝版本已具備 TB 級讀寫。先查詢 capabilities 和具體資料通道上限，區分控制訊息、分頁、chunk、segment、來源與完整交易限制。\n- 避免把大型內容直接送入 JSON/模型上下文；使用已公開的資料流、文件引用、cursor 與有限記憶體緩衝。若實際路由有硬上限，停止或使用正式支援的串流交易；不要用未授權分割或多次修改繞過限制、破壞原子性。\n- 並行讀取應使用正式一致性快照；寫入遵循版本、鎖、調度及回執。權限撤銷立即服從。不可為了吞吐量跳過 B/VU、版本校驗或審計。\n\n## 5. 診斷與停止條件\n\n- `ACCESS_DENIED` / `APPROVAL_REQUIRED` / `SEGMENT_NOT_AUTHORIZED`：停止該操作，說明所需資源與權限，請 Owner 審核；不可自動修改白名單、重開已撤銷工作階段或改走其他入口繞過。\n- 遇到未知命令或錯誤，使用 `cm help explain <ERROR_CODE>`、`cm help describe <command>`、`cm help examples <command>`，必要時 `cm help capabilities`。保留原始英文錯誤及安全的操作 ID，不輸出敏感內容。\n- 若 CM 不可用、版本不支援、回執不明或資料不可驗證，清楚回報阻塞與下一個安全步驟。不得編造檢索結果、權限、提交結果或測試證據。\n\n## 6. 開始工作\n\n收到使用者具體任務後，先探索已安裝的 CLI/MCP 契約，再按「檢索 → 定位 → 授權 → 執行 → 驗證 → 回報」工作。僅在使用者意圖及現行權限範圍內行動。\n\n參考：Cluster Memory 主分支 `docs/CLI-AGENT-GUIDE.md`、`docs/DE-PRIVATE-INDEX.md`、`docs/LOCAL-WEB.md`。安裝版本的 CLIHelp / MCP schema 是具體命令的依據。\n\n## 7. 本版本的操作補充\n\n- 使用 `cm help describe agent run` 確認版本支援，再以 `cm agent run --stdin` 傳入 JSON。READ 指定 D 或 E、query、entry、item 和唯一 operation_id。UPDATE／DELETE 需要上次讀取的完整 pin，先核對來源、版本與內容，變更後重新驗證索引。用回傳的 trace_id 在 Log 追溯事件。\n- 外部大型檔案使用 `cm g native create`、`replace` 或 `patch` 的二進位標準輸入。分段暫存時同時提供 --resume-size、--resume-sha256、--resume-offset。只有 staged 回執可依 next_offset 接續。輸入雜湊與原檔的 --expected-sha256 必須分開。回執不明時先核對目標與復原紀錄，不自動重試。\n";

function basicSettings(tr){
 const root=node("section","cm-basic");
 const heading=node("h1","shell-page-title"),section=node("h2"),card=node("article","cm-activation");
 const badge=node("span","cm-ai","AI"),copy=node("div"),name=node("h3"),about=node("p"),meta=node("small");
 const actions=node("div","cm-basic-actions"),notice=node("span","cm-download-status");
 notice.setAttribute("role","status");
 const dialog=node("dialog","cm-basic-dialog"),bar=node("div","cm-basic-bar"),title=node("h2");
 title.id="cm-prompt-title";dialog.setAttribute("aria-labelledby",title.id);
 const preview=button("",()=>dialog.showModal()),dismiss=button("×",()=>dialog.close());
 preview.id="cm-prompt-preview";preview.setAttribute("aria-haspopup","dialog");
 const pre=node("pre","",activationMarkdown);pre.tabIndex=0;
 function download(){
  const link=node("a");
  const url=URL.createObjectURL(new Blob([activationMarkdown],{type:"text/markdown;charset=utf-8"}));
  try{
   link.href=url;link.download="cluster-memory-agent-activation.md";
   root.append(link);link.click();
   notice.textContent=tr("basicStarted");
  }finally{link.remove();setTimeout(()=>URL.revokeObjectURL(url),30000);}
 }
 const save=button("",download,"button primary"),saveInside=button("",download,"button primary");
 save.id="cm-prompt-download";
 bar.append(title,dismiss);dialog.append(bar,pre,saveInside);
 copy.append(name,about,meta);actions.append(preview,save);card.append(badge,copy,actions);
 root.append(heading,section,card,notice,dialog);
 function translate(){
  heading.textContent=tr("system");section.textContent=tr("basicTitle");
  name.textContent=title.textContent=tr("basicPrompt");about.textContent=tr("basicDescription");
  meta.textContent=tr("basicPrivacy");preview.textContent=tr("basicPreview");
  save.textContent=saveInside.textContent=tr("basicSave");dismiss.setAttribute("aria-label",tr("close"));
  notice.textContent="";
 }
 return {root,translate,close(){if(dialog.open)dialog.close();}};
}
