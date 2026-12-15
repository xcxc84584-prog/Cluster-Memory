import type {LogBrowser} from "./log-sync.js";
import type {GatewayAdapter} from "./gateway-client.js";
export function mountDesign(options?: {offline?: boolean; logSync?: LogBrowser|null; logsOnly?: boolean; gateway?:GatewayAdapter|null}): void;
