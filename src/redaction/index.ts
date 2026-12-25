/**
 * Public exports of the redaction module (design 6.9).
 */
export {
  buildKnownValuesIndex,
  configuredValuesFromConfig,
  deriveSubparts,
  isBenignEnvName,
  isBenignHeaderName,
  isSensitiveName,
  MIN_KNOWN_SECRET_LENGTH,
  splitNameParts,
} from './known-values.js';
export type { KnownValuesIndex, KnownValuesOptions, MatchSpan } from './known-values.js';

export {
  applySpans,
  compileCustomRedactRules,
  detectorsForTool,
  ENTROPY_THRESHOLD,
  findHighEntropySpans,
  isDecodableJwt,
  KNOWN_FORMAT_DETECTORS,
  MIN_ENTROPY_LENGTH,
  resolveSpans,
  runPatternDetector,
  shannonEntropy,
} from './detectors.js';
export type { CompiledCustomRedactRule, PatternDetector } from './detectors.js';

export {
  createRedactor,
  createRedactorFactory,
  createRedactorFromConfig,
  escapeControlAndInvisible,
  MAX_ERROR_DATA_BYTES,
  MAX_ERROR_MESSAGE_CHARS,
  truncateCodeUnits,
} from './redact.js';
export type { RedactorOptions, WicketRedactor } from './redact.js';
