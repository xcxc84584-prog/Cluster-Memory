import { UnavailableAdapter } from "./adapter.js";
import { mountDesign } from "./design.js";
import { mountLoading } from "./loading.js";
import { createLogBrowser } from "./log-sync.js";
import { accessFromLocation, connectGateway } from "./gateway-client.js";
const adapter = new UnavailableAdapter();
const view = new URLSearchParams(location.search).get("view");
if (view === "gateway") {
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
