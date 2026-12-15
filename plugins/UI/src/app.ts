import { UnavailableAdapter } from "./adapter.js";
import { mountDesign } from "./design.js";
import { mountLoading } from "./loading.js";
import { accessFromLocation, createLogSync } from "./log-sync.js";
const adapter = new UnavailableAdapter();
const view = new URLSearchParams(location.search).get("view");
if (view === "logs") {
    // Dedicated read-only console, not a claim of full runtime Ready.
    mountDesign({ logSync: createLogSync(accessFromLocation()), logsOnly: true });
}
else if (view === "design") {
    mountDesign({ offline: true });
}
else {
    mountLoading({ adapter, onReady: mountDesign });
}
