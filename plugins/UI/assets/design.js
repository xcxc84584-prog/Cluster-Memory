/** Stage 02 composition. UI preferences never authorize core operations. */
import {PRESETS,tokensFor,applyTheme,rgbToHSV,hsvToRGB,hexToRGB,rgbToHex} from "./theme.js";
import {LOCALES,LOCALE_NAMES,t} from "./i18n.js";
import {readPreferences,savePreferences} from "./preferences.js";
import {node,button,brandLogo,icon,stateView,DialogHost,dropdown,closeDropdown} from "./components.js";
const clamp=(x,a,b)=>Math.min(b,Math.max(a,x));
export function mountDesign() {
  let prefs=readPreferences();
  const root=document.documentElement, dialog=document.getElementById("settings-dialog");
  const body=document.getElementById("design-root");
  if(!body || !dialog) return;
  const tr=key=>t(prefs.locale,key);
  function apply() {
    root.lang=prefs.locale;
    applyTheme(root,tokensFor(prefs.theme,prefs.custom));
    for(const el of body.querySelectorAll("[data-i18n]"))el.textContent=tr(el.dataset.i18n);
  }
  function update(patch) { prefs={...prefs,...patch};apply();savePreferences(prefs); }
  const text=(tag,key,cls)=>{const el=node(tag,cls,tr(key));el.dataset.i18n=key;return el;};
  const launch=button("",()=>host.open("settings",launch));
  launch.append(icon("settings"),text("span","settings"));
  body.replaceChildren(brandLogo(),node("h1","","Cluster Memory"),text("p","stage"),stateView("unavailable",tr("unavailable")),text("p","noLive"),launch);
  const status=body.querySelector("[role=status]");status.id="status";status.dataset.i18n="unavailable";
  const host=new DialogHost(dialog,render);
  function render(page) {
    closeDropdown();dialog.replaceChildren();
    const heading=node("header","dialog-heading");
    const title=node("h2","",tr(page==="settings"?"settings":page==="palette"?"palette":"custom"));
    title.id="dialog-title";
    const close=button("",()=>host.back(),"button icon-button");
    close.append(icon("close"));close.setAttribute("aria-label",tr("close"));close.dataset.dialogFocus="";
    heading.append(title,close);dialog.append(heading);
    if(page==="settings") {
      const language=node("div","setting-row");
      language.append(node("span","",tr("language")),dropdown(tr("language"),LOCALES.map(value=>({value,label:LOCALE_NAMES[value]})),prefs.locale,value=>{update({locale:value});host.draw();host.focus();}));
      const palette=node("div","setting-row");
      const next=button(tr(prefs.theme),()=>host.push("palette"));next.append(icon("next"));
      palette.append(node("span","",tr("palette")),next);dialog.append(language,palette);return;
    }
    if(page==="palette") {
      const grid=node("div","palette-grid");
      for(const preset of PRESETS) {
        const card=button("",()=>{update({theme:preset.id});for(const other of grid.querySelectorAll("button"))other.setAttribute("aria-pressed",String(other.dataset.theme===prefs.theme));},"theme-card");
        card.dataset.theme=preset.id;card.setAttribute("aria-pressed",String(prefs.theme===preset.id));
        const swatch=node("span","swatch");swatch.style.backgroundColor=preset.bg;
        const panel=node("span","swatch-panel");panel.style.backgroundColor=preset.surface;
        const lines=node("span","swatch-lines");lines.style.color=preset.text;
        const accent=node("span","swatch-accent");accent.style.backgroundColor=preset.primary;
        panel.append(lines,accent);swatch.append(panel);card.append(swatch,node("span","theme-name",tr(preset.id)));grid.append(card);
      }
      dialog.append(grid,button(tr("custom"),()=>host.push("custom"),"button full"));return;
    }
    // Use current base as a draft; entering/back alone never changes the theme.
    let hsv=rgbToHSV(hexToRGB(tokensFor(prefs.theme,prefs.custom).bg)), rgb=hsvToRGB(hsv.h,hsv.s,hsv.v);
    const sv=node("div","sv-plane");sv.tabIndex=0;sv.setAttribute("role","group");sv.setAttribute("aria-label",tr("saturation")+" / "+tr("value"));sv.dataset.picker="sv";
    const point=node("span","sv-point");sv.append(point);
    const hue=node("input","hue");hue.type="range";hue.min="0";hue.max="359";hue.step="1";hue.setAttribute("aria-label",tr("hue"));
    const rgbRow=node("div","rgb-row"), inputs=["R","G","B"].map((label,i)=>{
      const wrap=node("label","rgb-label",label);
      const input=node("input","rgb-input");input.type="number";input.min="0";input.max="255";input.step="1";input.inputMode="numeric";input.setAttribute("aria-label",label);
      wrap.append(input);rgbRow.append(wrap);
      input.addEventListener("input",()=>{
        if(input.value==="")return;
        const value=Number(input.value);
        if(!Number.isInteger(value)||value<0||value>255)return;
        rgb[i]=value;hsv=rgbToHSV(rgb,hsv.h);commit();sync(input);
      });
      input.addEventListener("blur",()=>{input.value=String(rgb[i]);});
      return input;
    });
    const hex=node("output","hex-value");
    function commit(){update({theme:"custom",custom:rgbToHex(rgb)});}
    function sync(skip) {
      sv.style.setProperty("--hue",String(hsv.h));
      point.style.left=(100*hsv.s)+"%";point.style.top=(100*(1-hsv.v))+"%";
      hue.value=String(Math.min(359,Math.round(hsv.h)));
      inputs.forEach((input,i)=>{if(input!==skip)input.value=String(rgb[i]);});
      hex.textContent=rgbToHex(rgb);
      sv.setAttribute("aria-label",tr("saturation")+" "+Math.round(hsv.s*100)+"%, "+tr("value")+" "+Math.round(hsv.v*100)+"%");
    }
    function fromHSV(){rgb=hsvToRGB(hsv.h,hsv.s,hsv.v);commit();sync();}
    function setPoint(e) {
      const box=sv.getBoundingClientRect();if(!box.width||!box.height)return;
      hsv.s=clamp((e.clientX-box.left)/box.width,0,1);hsv.v=clamp(1-(e.clientY-box.top)/box.height,0,1);fromHSV();
    }
    let pointer=null;
    sv.addEventListener("pointerdown",e=>{if(pointer!==null||e.button!==0)return;pointer=e.pointerId;sv.setPointerCapture(pointer);setPoint(e);});
    sv.addEventListener("pointermove",e=>{if(pointer===e.pointerId)setPoint(e);});
    for(const event of ["pointerup","pointercancel","lostpointercapture"])sv.addEventListener(event,e=>{if(pointer===e.pointerId)pointer=null;});
    sv.addEventListener("keydown",e=>{
      const delta=e.shiftKey?.1:.01;
      if(e.key==="ArrowLeft")hsv.s=clamp(hsv.s-delta,0,1);
      else if(e.key==="ArrowRight")hsv.s=clamp(hsv.s+delta,0,1);
      else if(e.key==="ArrowUp")hsv.v=clamp(hsv.v+delta,0,1);
      else if(e.key==="ArrowDown")hsv.v=clamp(hsv.v-delta,0,1);
      else return;
      e.preventDefault();fromHSV();
    });
    hue.addEventListener("input",()=>{hsv.h=Number(hue.value);fromHSV();});
    dialog.append(sv,hue,rgbRow,hex,button(tr("back"),()=>host.back(),"button full"));sync();
  }
  apply();
}
