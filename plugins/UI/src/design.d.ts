import type {LogSync} from "./log-sync.js";
import type {GatewayAdapter} from "./gateway-client.js";
export function mountDesign(options?: {offline?: boolean; logSync?: LogSync|null; logsOnly?: boolean; gateway?:GatewayAdapter|null}): void;
