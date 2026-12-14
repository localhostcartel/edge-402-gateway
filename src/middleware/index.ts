export {
  classifyRequest,
  deriveClientId,
  isProtectedPath,
  resolveRoutePrice,
} from "./classifier.js";
export {
  checkAndIncrementRateLimit,
  enforceNonceReplayProtection,
} from "./kv-guard.js";
export type { ReplayCheckResult } from "./kv-guard.js";
