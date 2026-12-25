/** Public API of the integrity module: RFC 8785 canonical JSON, lockfile, diff, and schema validation. */
export {
  assertNoUnpairedSurrogates,
  CanonicalJsonError,
  canonicalizeJson,
  compareUtf16,
  createDefinitionHasher,
  hashCanonicalJson,
  MAX_CANONICAL_DEPTH,
  projectLaunchSettings,
  projectToolDefinition,
  sha256Text,
} from './canonical.js';
export {
  checkUnversionedRunner,
  diffLockfile,
  diffServer,
  diffToolDefinitions,
  escapeForTerminal,
  findHiddenUnicode,
  LONG_DESCRIPTION_CHARS,
  scanXMcpHeaders,
  TOOL_NAME_PATTERN,
} from './diff.js';
export type {
  DiffOptions,
  HeaderAnnotationChange,
  ServerDiff,
  ToolDefinitionDiff,
  ToolDiffField,
  XMcpHeaderDeclaration,
  XMcpHeaderScanResult,
} from './diff.js';
export {
  buildPinnedServer,
  buildPinnedTool,
  createPinStore,
  formatLockfile,
  loadLockfile,
  loadPinStore,
  LOCKFILE_VERSION,
  LockfileError,
  MAX_LOCKFILE_BYTES,
  openLockfile,
  parseLockfileJson,
  readLockfileFile,
  SERVER_ID_PATTERN,
  SHA256_HASH_PATTERN,
  verifyLockfileTool,
  verifyServerLaunchPin,
  verifyToolPin,
  writeLockfileAtomic,
} from './lockfile.js';
export type { LockfileErrorCode, LockfileOptions, PinVerificationResult } from './lockfile.js';
export {
  createRe2Ajv,
  createRe2RegExpEngine,
  createSchemaValidator,
  DEFAULT_MAX_ARGUMENT_DEPTH,
  DEFAULT_MAX_ARRAY_ITEMS,
  DEFAULT_MAX_OBJECT_KEYS,
  inspectSchemaExpansion,
  MAX_EXPANDED_SCHEMA_NODES,
  MAX_SCHEMA_BYTES,
  MAX_SCHEMA_DEPTH,
  requiresStrictTopLevelKeys,
} from './schema-validator.js';
export type { SchemaValidatorOptions } from './schema-validator.js';
