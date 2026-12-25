/**
 * Public exports of the audit module (design 4.8, 6.10).
 */
export {
  AuditWriteError,
  buildConfirmStateRejectedRecord,
  buildDecisionRecord,
  buildOutcomeRecord,
  canonicalJsonForDigest,
  computeArgsDigest,
  CONFIRM_OUTCOME_CODES,
  createAuditWriter,
  ensureSecureDir,
  isConfirmOutcomeCode,
  loadOrCreateHmacKey,
  MAX_AUDIT_ARG_STRING_CHARS,
  normalizeConfigHashSegment,
  ReceiptIdGenerator,
  resolveAuditDir,
  resolveHmacKeyPath,
  resolveStateDir,
  truncateAuditJsonStrings,
} from './writer.js';
export type {
  ConfirmOutcomeCode,
  ConfirmStateRejectedInput,
  DecisionRecordInput,
  FileAuditWriter,
  FileAuditWriterOptions,
  OutcomeRecordInput,
  StatePathOptions,
} from './writer.js';

export {
  formatAuditRecord,
  isDeniedRecord,
  MAX_AUDIT_LINE_BYTES,
  parseAuditLine,
  parseSince,
  READ_CHUNK_BYTES,
  readAuditRecords,
  summarizeAuditRecords,
  tailAuditRecords,
} from './reader.js';
export type { AuditFilterOptions, AuditSummary, ReadAuditResult, TailAuditOptions } from './reader.js';
