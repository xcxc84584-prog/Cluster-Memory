export interface LogSync {pull(signal?:AbortSignal):Promise<{snapshot:unknown;changed:boolean;watermark:string}>;reset():void}
export function accessFromLocation(): string|null;
export function createLogSync(token:string|null): LogSync|null;
