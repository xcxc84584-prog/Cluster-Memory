import { UnavailableAdapter } from "./adapter.js";
const adapter = new UnavailableAdapter();
const status = document.getElementById("status");
async function initialize() {
    const result = await adapter.request("runtime.status", {});
    if (status && !result.ok) {
        status.textContent = result.message;
    }
}
void initialize();
