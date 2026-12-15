export interface GatewayAdapter { request(cap:string,payload?:Readonly<Record<string,unknown>>,signal?:AbortSignal):Promise<{ok:boolean;data?:unknown;code?:string}> }
export function accessFromLocation():string|null;
export function connectGateway(bootstrap:string|null):Promise<GatewayAdapter|null>;
export function createGatewayAdapter(token:string|null):GatewayAdapter|null;
