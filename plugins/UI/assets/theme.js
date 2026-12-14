/** Shared design registry. Pure transformations; no DOM or authority. */
export const PRESETS = Object.freeze([
  ["black", "#141414", "#242424", "#F1F1F1", "#929292"],
  ["white", "#F2F2F2", "#FFFFFF", "#222222", "#777777"],
  ["gray", "#D8D9DD", "#EBECEE", "#3D444D", "#77818B"],
  ["blue", "#DBE5ED", "#EFF4FA", "#334B61", "#688AA3"],
  ["green", "#DCE4D5", "#EFF3E9", "#394C34", "#73946B"],
  ["lavender", "#E7E1EF", "#F5F1FA", "#574368", "#947AAF"],
  ["beige", "#F9F8E8", "#F6F2E8", "#554638", "#A88C70"],
  ["pink", "#F0DADB", "#FFF0F0", "#734C54", "#B77D86"],
  ["purple", "#101018", "#191622", "#F2EEFC", "#9568ED"]
].map(([id,bg,surface,text,primary]) => Object.freeze({id,bg,surface,text,primary})));
export const DEFAULT_THEME = "purple";
export const TOKEN_KEYS = Object.freeze(["bg","surface","text","muted","primary","highlight","secondary"]);
export const isHex = value => typeof value === "string" && /^#[0-9a-f]{6}$/i.test(value);
export const validRGB = rgb => Array.isArray(rgb) && rgb.length === 3 && rgb.every(x => Number.isInteger(x) && x >= 0 && x <= 255);
export const isTheme = id => id === "custom" || PRESETS.some(p => p.id === id);
export function hexToRGB(hex) {
  if (!isHex(hex)) throw new RangeError("Invalid RGB hex");
  return [1,3,5].map(i => parseInt(hex.slice(i,i+2),16));
}
export function rgbToHex(rgb) {
  if (!validRGB(rgb)) throw new RangeError("Invalid RGB channels");
  return "#" + rgb.map(x => x.toString(16).padStart(2,"0")).join("").toUpperCase();
}
export function hsvToRGB(h,s,v) {
  if (![h,s,v].every(Number.isFinite) || h < 0 || h >= 360 || s < 0 || s > 1 || v < 0 || v > 1)
    throw new RangeError("Invalid HSV channels");
  const c = v*s, x = c*(1-Math.abs((h/60)%2-1)), m = v-c;
  const a = [[c,x,0],[x,c,0],[0,c,x],[0,x,c],[x,0,c],[c,0,x]][Math.floor(h/60)];
  return a.map(y => Math.round((y+m)*255));
}
export function rgbToHSV(rgb, retainedHue = 0) {
  if (!validRGB(rgb)) throw new RangeError("Invalid RGB channels");
  const [r,g,b] = rgb.map(x => x/255), max = Math.max(r,g,b), min = Math.min(r,g,b), d = max-min;
  let h = Number.isFinite(retainedHue) && retainedHue >= 0 && retainedHue < 360 ? retainedHue : 0;
  if (d) {
    h = max === r ? 60*((g-b)/d%6) : max === g ? 60*((b-r)/d+2) : 60*((r-g)/d+4);
    h = (h+360)%360;
  }
  return {h,s:max===0?0:d/max,v:max};
}
export function luminance(hex) {
  const rgb=hexToRGB(hex).map(x => x/255).map(x => x<=.04045?x/12.92:((x+.055)/1.055)**2.4);
  return .2126*rgb[0]+.7152*rgb[1]+.0722*rgb[2];
}
export const contrast = (a,b) => (Math.max(luminance(a),luminance(b))+.05)/(Math.min(luminance(a),luminance(b))+.05);
function mix(a,b,t) {
  const x=hexToRGB(a), y=hexToRGB(b);
  return rgbToHex(x.map((v,i)=>Math.round(v+(y[i]-v)*t)));
}
function score(c,bg,surface) { return Math.min(contrast(c,bg),contrast(c,surface)); }
function endpoint(bg,surface) { return score("#000000",bg,surface)>=score("#FFFFFF",bg,surface)?"#000000":"#FFFFFF"; }
export function readable(candidate,bg,surface,target) {
  if (score(candidate,bg,surface)>=target) return candidate;
  const end=endpoint(bg,surface);
  for(let i=1;i<=100;i++) {
    const c=mix(candidate,end,i/100);
    if(score(c,bg,surface)>=target) return c;
  }
  return end;
}
export function tokensFor(id, custom) {
  if (!isTheme(id)) throw new RangeError("Unknown theme");
  if (id==="custom" && !isHex(custom)) throw new RangeError("Invalid theme base");
  const preset=PRESETS.find(p=>p.id===id), bg=preset?preset.bg:custom.toUpperCase();
  const dark=luminance(bg)<.179;
  let surface=preset?preset.surface:mix(bg,dark?"#FFFFFF":"#000000",dark?.045:.035);
  // Close to the black/white transition, keep a safe common foreground.
  if(score(endpoint(bg,surface),bg,surface)<4.5) surface=bg;
  const end=endpoint(bg,surface);
  const text=readable(preset?preset.text:mix(bg,end,.85),bg,surface,4.5);
  const muted=readable(id==="purple"?"#9789AC":mix(bg,text,.65),bg,surface,4.5);
  const primary=readable(preset?preset.primary:mix(bg,end,.48),bg,surface,3);
  const highlight=readable(id==="purple"?"#C4A5FF":mix(bg,text,.7),bg,surface,3);
  const secondary=readable(id==="purple"?"#7545D9":mix(primary,text,.18),bg,surface,3);
  return Object.freeze({bg,surface,text,muted,primary,highlight,secondary});
}
export function applyTheme(root,tokens) {
  for(const key of TOKEN_KEYS) root.style.setProperty("--"+key,tokens[key]);
  root.style.setProperty("--error",readable("#D94B68",tokens.bg,tokens.surface,4.5));
  root.style.setProperty("--warn",readable("#C68725",tokens.bg,tokens.surface,4.5));
  root.style.setProperty("--info",readable("#688AA3",tokens.bg,tokens.surface,4.5));
  root.style.colorScheme=luminance(tokens.bg)<.179?"dark":"light";
}
