export type Unavailable = { ok: false; code: "NOT_CONNECTED"; message: string };
export type AdapterResult<T> = { ok: true; data: T } | Unavailable;
export interface UIAdapter {
    request<T>(capability: string, payload: Readonly<Record<string, unknown>>): Promise<AdapterResult<T>>;
}
export function unavailable(): Unavailable {
    return { ok: false, code: "NOT_CONNECTED", message: "Runtime is not connected. No live data or authority is available." };
}
export class UnavailableAdapter implements UIAdapter {
    async request<T>(_capability: string, _payload: Readonly<Record<string, unknown>>): Promise<AdapterResult<T>> {
        return unavailable();
    }
}
