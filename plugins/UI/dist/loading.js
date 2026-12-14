/** Loading V3. Real status only; animation never changes progress. */
import {initialState,failState,fromSnapshot,applyEvent,percent,label,safeError} from "./loading-state.js";
import {node,button,brandLogo} from "./components.js";
import {readPreferences} from "./preferences.js";
import {applyTheme,tokensFor} from "./theme.js";
export function mountLoading({adapter,onReady,subscribe=null,retry=null}){
  const host=document.getElementById("loading-root");
  if(!host)throw new Error("Loading host missing");
  const content=document.getElementById("design-root");
  if(content)content.hidden=true;
  const dialog=document.getElementById("settings-dialog");
  if(dialog?.open)dialog.close();
  const prefs=readPreferences();
  applyTheme(document.documentElement,tokensFor(prefs.theme,prefs.custom));
  const logo=brandLogo("loading-logo");
  const details=node("div","loading-details");
  const brand=node("div","loading-brand","Cluster Memory");
  const group=node("div","loading-progress");
  const bar=node("div","loading-track");
  bar.setAttribute("role","progressbar");bar.setAttribute("aria-label","Initialization");
  bar.setAttribute("aria-valuemin","0");bar.setAttribute("aria-valuemax","100");
  const fill=node("div","loading-fill");bar.append(fill);
  const status=node("div","loading-status"),statusText=node("span","loading-label"),number=node("span","loading-number");
  status.setAttribute("role","status");status.setAttribute("aria-live","polite");status.append(statusText,number);
  const error=node("p","loading-error");error.setAttribute("role","alert");error.hidden=true;
  const retryButton=button("Retry",()=>void reconnect(),"button loading-retry");retryButton.hidden=true;
  group.append(bar,status);details.append(brand,group,error,retryButton);host.replaceChildren(logo,details);host.hidden=false;
  let s=initialState(),generation=0,stop=null,disposed=false,started=performance.now(),lastPhase=null,retiredRun=null,retryAllowed=false;
  const trlog=(event)=>console.info("UI initialization: "+event+" duration_ms="+Math.round(performance.now()-started));
  function render(){
    const n=percent(s), phase=s.phase, src=phase==="running"||phase==="waiting"?"./loading-logo.svg":"./logo.svg";
    if(logo.getAttribute("src")!==src)logo.src=src;
    fill.style.width=n+"%";bar.setAttribute("aria-valuenow",String(n));statusText.textContent=label(s);number.textContent=n+"%";
    error.hidden=phase!=="failed";error.textContent=phase==="failed"?safeError(s.error):"";
    retryButton.hidden=phase!=="failed"||!retryAllowed||typeof retry!=="function";
    if(lastPhase!==phase){lastPhase=phase;if(phase==="ready"||phase==="failed")trlog(phase.toUpperCase());}
    if(phase==="ready"){
      host.hidden=true;dispose();if(content)content.hidden=false;onReady?.();
    }
  }
  function dispose(){disposed=true;generation++;if(typeof stop==="function")stop();stop=null;}
  function receive(e,epoch){if(disposed||epoch!==generation)return;s=applyEvent(s,e);render();}
  function lose(epoch){if(disposed||epoch!==generation)return;s=failState(s,"CONNECTION_LOST");retryAllowed=false;render();}
  async function connect(request){
    const epoch=++generation;started=performance.now();lastPhase=null;retryAllowed=false;
    if(typeof stop==="function")stop();stop=null;
    s=initialState();render();trlog("START");
    try{
      const result=await request();
      if(disposed||epoch!==generation)return;
      if(!result||result.ok!==true){s=failState(s,result?.code??"RUNTIME_UNAVAILABLE");retryAllowed=result?.retryable===true;render();return;}
      // A generic runtime status is not an initialization snapshot.
      const next=fromSnapshot(result.data);
      if(next.runId===retiredRun)throw new Error("Replayed initialization run");
      s=next;retryAllowed=result.retryable===true;
      render();
      if(s.phase==="running"&&!disposed){
        if(typeof subscribe!=="function"){s=failState(s,"NOT_CONNECTED");retryAllowed=false;render();return;}
        const cleanup=subscribe(s.runId,e=>receive(e,epoch),()=>lose(epoch));
        if(disposed||epoch!==generation){if(typeof cleanup==="function")cleanup();}
        else stop=cleanup;
      }
    }catch{
      if(disposed||epoch!==generation)return;
      s=failState(s,"INVALID_EVENT");retryAllowed=false;render();
    }
  }
  async function reconnect(){
    if(disposed||s.phase!=="failed"||!retryAllowed||typeof retry!=="function")return;
    retiredRun=s.runId;trlog("RETRY");
    // Adapter must return a new authorized snapshot; never replay mount/CRUD.
    await connect(()=>retry(retiredRun));
  }
  void connect(()=>adapter.request("runtime.status",{}));
  return {dispose};
}
