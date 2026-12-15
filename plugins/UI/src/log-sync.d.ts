import type {GatewayAdapter} from "./gateway-client.js";
export interface LogSync {pull(signal?:AbortSignal):Promise<{snapshot:unknown;changed:boolean;watermark:string}>;reset():void}
export function createLogSync(adapter:GatewayAdapter|null): LogSync|null;

export interface LogBrowser {head(signal?:AbortSignal):Promise<string>;query(payload:Record<string,unknown>,signal?:AbortSignal):Promise<unknown>;collect(payload:Record<string,unknown>,signal?:AbortSignal):Promise<unknown[]>}
export function createLogBrowser(adapter:GatewayAdapter|null):LogBrowser|null;
