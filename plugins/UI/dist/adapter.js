export function unavailable() {
    return { ok: false, code: "NOT_CONNECTED", message: "Runtime is not connected. No live data or authority is available." };
}
export class UnavailableAdapter {
    async request(_capability, _payload) {
        return unavailable();
    }
}
