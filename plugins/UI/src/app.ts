import { UnavailableAdapter } from "./adapter.js";
import { mountDesign } from "./design.js";
import { mountLoading } from "./loading.js";
const adapter = new UnavailableAdapter();
if (new URLSearchParams(location.search).get("view") === "design") {
    // Explicit offline design inspection, not runtime readiness.
    mountDesign({ offline: true });
}
else {
    mountLoading({ adapter, onReady: mountDesign });
}
