/** UI-only preference CP / VU / AE / TrLog. No credentials or core state. */
import {isHex,isTheme,DEFAULT_THEME} from "./theme.js";
import {isLocale} from "./i18n.js";
export const STORAGE_KEY="cluster-memory-ui-v12";
export const SCHEMA="ui-preferences/1";
export const DEFAULTS=Object.freeze({schema:SCHEMA,locale:"zh-TW",theme:DEFAULT_THEME,custom:"#101018",sidebarOpen:true});
export function validatePreferences(input) {
  if (!input || typeof input!=="object" || Array.isArray(input)) return null;
  const legacy=input.schema===undefined;
  if (!legacy && input.schema!==SCHEMA) return null;
  const locale=legacy?input.lang:input.locale, sidebarOpen=legacy?input.open:input.sidebarOpen;
  if(!isLocale(locale)||!isTheme(input.theme)||!isHex(input.custom)||typeof sidebarOpen!=="boolean") return null;
  return {schema:SCHEMA,locale,theme:input.theme,custom:input.custom.toUpperCase(),sidebarOpen};
}
function diagnostic(code) { console.warn("UI preference: "+code); }
export function readPreferences(storageProvider=()=>window.localStorage) {
  try {
    const raw=storageProvider().getItem(STORAGE_KEY);
    if(raw===null) return {...DEFAULTS};
    if(raw.length>2048) { diagnostic("INVALID_STORED_PREFERENCES"); return {...DEFAULTS}; }
    const valid=validatePreferences(JSON.parse(raw));
    if(valid) return valid;
    diagnostic("INVALID_STORED_PREFERENCES");
  } catch { diagnostic("PREFERENCES_READ_FAILED"); }
  return {...DEFAULTS};
}
export function savePreferences(input,storageProvider=()=>window.localStorage) {
  const valid=validatePreferences(input);
  if(!valid || input.schema!==SCHEMA) { diagnostic("INVALID_PREFERENCES"); return false; }
  try {
    storageProvider().setItem(STORAGE_KEY,JSON.stringify(valid));
    return true;
  } catch { diagnostic("PREFERENCES_WRITE_FAILED"); return false; }
}
