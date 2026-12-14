import type { UIAdapter } from "./adapter.js";
export function mountLoading(options: {adapter: UIAdapter; onReady?: () => void}): {dispose(): void};
