import { UnavailableAdapter } from "./adapter.js";
import { mountDesign } from "./design.js";
import { mountLoading } from "./loading.js";
import { createLogBrowser } from "./log-sync.js";
import { accessFromLocation, connectGateway } from "./gateway-client.js";
const adapter = new UnavailableAdapter();
const view = new URLSearchParams(location.search).get("view");
if (view === "local") {
    const connection = connectGateway(accessFromLocation());
    const init = {
        async request<T>() {
            const gateway = await connection;
            const result = await gateway?.request("runtime.init");
            if (!result?.ok) return adapter.request<T>("runtime.status", {});
            return {ok:true as const, data:result.data as T};
        }
    };
    mountLoading({adapter:init, onReady: () => {
        void connection.then(gateway => mountDesign({ logSync: createLogBrowser(gateway), gateway }));
    }});
}
else if (view === "gateway") {
    void connectGateway(accessFromLocation()).then(gateway => {
        mountDesign({ logSync: createLogBrowser(gateway), gateway });
    });
}
else if (view === "design") {
    mountDesign({ offline: true });
}
else {
    mountLoading({ adapter, onReady: mountDesign });
}
