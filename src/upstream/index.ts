export {
  BASE_ENV_KEYS,
  DEFAULT_KILL_WAIT_MS,
  DEFAULT_MAX_MESSAGE_BYTES,
  DEFAULT_STDIN_GRACE_MS,
  DEFAULT_TERM_GRACE_MS,
  WicketStdioTransport,
  escapeControlChars,
  groupAlive,
  minimalChildEnv,
} from './stdio-transport.js';
export type { StdioTransportOptions } from './stdio-transport.js';

export {
  DEFAULT_PROBE_TIMEOUT_MS,
  classifyAuthError,
  createAuthObservingFetch,
  createSdkLogger,
  extractAuthScheme,
  formatAuthRequiredMessage,
  hasInsufficientScopeChallenge,
  probeHttpEra,
  probeStdioEra,
} from './era-probe.js';
export type {
  AuthChallengeInfo,
  EraVerdict,
  HttpProbeOptions,
  ProbeOutcome,
  StdioProbeOptions,
  StdioProbeResult,
} from './era-probe.js';

export { DEFAULT_LEGACY_TTL_MS, EraCache, resolveStateDir } from './era-cache.js';
export type { CachedEraLookup, EraCacheOptions } from './era-cache.js';

export { ListChangeWatcher } from './list-changes.js';
export type { ListChangeReason, ListChangeWatcherOptions } from './list-changes.js';

export {
  MAX_INPUT_SCHEMA_BYTES,
  MAX_JSON_NESTING_DEPTH,
  MAX_LIST_PAGES,
  MAX_TOOLS_PER_SERVER,
  UpstreamConnection,
  exceedsJsonDepth,
} from './connection.js';
export type {
  OfferedCapabilities,
  SchemaLimitViolation,
  UpstreamConnectionOptions,
  UpstreamFailureReason,
  UpstreamSnapshot,
  UpstreamState,
  UpstreamStatus,
} from './connection.js';

export { DEFAULT_CLOSE_ALL_TIMEOUT_MS, UpstreamManager } from './manager.js';
export type { ToolsChangedListener, UpstreamManagerOptions } from './manager.js';
