/**
 * Public exports for the client-facing MCP proxy (Lane A, Milestone A3).
 */
export { installStdoutGuard, isStdoutGuardInstalled, protocolStdout, saveStdoutWrite } from './stdout-guard.js';

export {
  MAX_WICKET_INSTRUCTIONS_CHARS,
  SurfaceBuilder,
  WICKET_META_KEY,
  buildWicketInstructions,
  escapeControlText,
  formatRefusalResult,
  formatUpstreamResult,
  supportsToolListChanged,
} from './surface.js';
export type { SurfaceCatalogView } from './surface.js';

export {
  ANTHROPIC_ALWAYS_LOAD_KEY,
  MAX_META_TOOLS_TOKEN_BUDGET,
  META_TOOL_CALL,
  META_TOOL_DESCRIBE,
  META_TOOL_SEARCH,
  META_TOOL_STATUS,
  getDirectMetaTools,
  getSearchMetaTools,
  handleWicketDescribe,
  handleWicketSearch,
  handleWicketStatus,
  parseWicketCallArgs,
} from './meta-tools.js';
export type {
  ApprovalAvailabilityMode,
  MetaToolCatalog,
  ParsedWicketCall,
  UpstreamStatusProvider,
  WicketStatusInput,
  WicketStatusPayload,
  WicketStatusServerEntry,
} from './meta-tools.js';

export {
  CONFIRM_INPUT_KEY,
  buildConfirmInputRequired,
  createConfirmStateSigner,
  extractConfirmReply,
  isConfirmStatePayload,
  parseConfirmAnswer,
} from './confirm-state.js';
export type { ConfirmStateSignerOptions } from './confirm-state.js';

export {
  DEFAULT_CONFIRM_MAX_ROUNDS,
  clientSupportsFormElicitation,
  createProxySdkLogger,
  createWicketServerFactory,
  serveWicketStdio,
} from './server.js';
export type {
  ProxyCatalog,
  ServeWicketStdioOptions,
  ServerFactoryHooks,
  WicketProxyDeps,
  WicketStdioHandle,
} from './server.js';

export {
  DEFAULT_HTTP_HEADERS_TIMEOUT_MS,
  DEFAULT_HTTP_KEEP_ALIVE_TIMEOUT_MS,
  DEFAULT_HTTP_REQUEST_TIMEOUT_MS,
  LOOPBACK_HOST,
  MAX_HTTP_BODY_BYTES,
  MIN_HTTP_TOKEN_LENGTH,
  hasOriginHeader,
  isAllowedLoopbackHost,
  startWicketHttpServer,
  verifyBearerTokenDigest,
} from './http.js';
export type { WicketHttpServerHandle, WicketHttpServerOptions } from './http.js';
