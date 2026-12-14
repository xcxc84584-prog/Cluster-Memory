import { UnavailableAdapter } from "./adapter.js";
import { mountDesign } from "./design.js";
mountDesign();
const adapter = new UnavailableAdapter();
const status = document.getElementById("status");
async function initialize() {
    const result = await adapter.request("runtime.status", {});
    if (status && !result.ok) {
        status.dataset.code = result.code;
    }
}
void initialize();
