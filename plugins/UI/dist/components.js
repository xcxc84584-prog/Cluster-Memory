/** Shared safe DOM primitives; render user data as text only. */
export function node(tag,cls,text) {
  const el=document.createElement(tag);
  if(cls) el.className=cls;
  if(text!==undefined) el.textContent=text;
  return el;
}
export function button(label,action,cls="button") {
  const b=node("button",cls,label);
  b.type="button";
  b.addEventListener("click",action);
  return b;
}
export function brandLogo(cls="brand-logo") {
  const img=node("img",cls);
  img.src="./logo.svg";
  img.alt="Cluster Memory";
  img.width=112;
  img.height=112;
  return img;
}
const ICONS={close:"×",back:"‹",next:"›",settings:"⚙"};
export function icon(name) {
  const el=node("span","icon",Object.hasOwn(ICONS,name)?ICONS[name]:"");
  el.setAttribute("aria-hidden","true");
  return el;
}
export function stateView(kind,message) {
  const allowed=["empty","loading","error","unavailable"];
  const el=node("div","state "+(allowed.includes(kind)?kind:"unavailable"),message);
  el.setAttribute("role",kind==="error"?"alert":"status");
  if(kind==="loading") el.setAttribute("aria-busy","true");
  return el;
}
export class DialogHost {
  constructor(dialog,render) {
    this.dialog=dialog;this.render=render;this.stack=[];
    dialog.addEventListener("cancel",e=>{e.preventDefault();this.back();});
    dialog.addEventListener("close",()=>{this.stack=[];this.trigger?.focus();});
  }
  open(page,trigger) {
    if(this.dialog.open) return;
    this.trigger=trigger;this.stack=[page];this.draw();this.dialog.showModal();this.focus();
  }
  push(page) { this.stack.push(page);this.draw();this.focus(); }
  back() {
    if(this.stack.length>1) {this.stack.pop();this.draw();this.focus();}
    else this.dialog.close();
  }
  draw() { this.render(this.stack[this.stack.length-1]); }
  focus() { this.dialog.querySelector("[data-dialog-focus]")?.focus(); }
}
let activeDropdown=null, dropdownId=0;
export function dropdown(label,options,value,choose) {
  const host=node("div","dropdown");
  const trigger=button(options.find(o=>o.value===value)?.label??label,()=>toggle());
  trigger.setAttribute("aria-label",label);
  trigger.setAttribute("aria-haspopup","listbox");
  trigger.setAttribute("aria-expanded","false");
  const list=node("div","dropdown-list");
  list.id="cm-dropdown-"+(++dropdownId);list.hidden=true;
  list.setAttribute("role","listbox");list.setAttribute("aria-label",label);
  trigger.setAttribute("aria-controls",list.id);
  let index=Math.max(0,options.findIndex(o=>o.value===value));
  const items=options.map(o=>{
    const b=button(o.label,()=>{close(false);choose(o.value);},"dropdown-option");
    b.setAttribute("role","option");b.setAttribute("aria-selected",String(o.value===value));
    b.tabIndex=-1;list.append(b);return b;
  });
  function outside(e) { if(!host.contains(e.target)) close(false); }
  function close(returnFocus=true) {
    list.hidden=true;trigger.setAttribute("aria-expanded","false");
    document.removeEventListener("pointerdown",outside);
    if(activeDropdown===close)activeDropdown=null;
    if(returnFocus&&trigger.isConnected)trigger.focus();
  }
  function open() {
    activeDropdown?.(false);activeDropdown=close;
    list.hidden=false;trigger.setAttribute("aria-expanded","true");
    document.addEventListener("pointerdown",outside);
    items[index]?.focus();
    const r=list.getBoundingClientRect();
    if(r.bottom>window.innerHeight-8)list.classList.add("up");
  }
  function toggle(){ if(list.hidden)open();else close(); }
  host.addEventListener("keydown",e=>{
    if(e.key==="Escape"&&!list.hidden){e.preventDefault();e.stopPropagation();close();return;}
    if(!["ArrowDown","ArrowUp","Home","End"].includes(e.key))return;
    e.preventDefault();
    if(list.hidden){open();return;}
    index=e.key==="Home"?0:e.key==="End"?items.length-1:(index+(e.key==="ArrowDown"?1:-1)+items.length)%items.length;
    items[index]?.focus();
  });
  host.append(trigger,list);return host;
}
export function closeDropdown() { activeDropdown?.(false); }
