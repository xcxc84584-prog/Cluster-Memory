import type {GatewayAdapter} from "./gateway-client.js";
export interface LogSync {pull(signal?:AbortSignal):Promise<{snapshot:unknown;changed:boolean;watermark:string}>;reset():void}
export function createLogSync(adapter:GatewayAdapter|null): LogSync|null;
