/**
 * Public exports of the offline policy testing module (design 4.6).
 */
export { createCoverageTracker, findUnmatchedSelectors, formatCoverageReport } from './coverage.js';
export type { CoverageReport, CoverageTracker, RuleCoverageEntry, UnmatchedSelector } from './coverage.js';
export {
  createVirtualPathInspector,
  evaluateSingleCall,
  formatSingleCallTrace,
  formatSuiteReport,
  loadSuiteFile,
  MAX_SUITE_FILE_BYTES,
  normalizeVirtualPath,
  parseSuiteYaml,
  runPolicySuite,
  SuiteParseError,
} from './suite.js';
export type {
  CachedToolResolver,
  CaseEvaluationResult,
  EvaluateSingleCallOptions,
  PolicyTestCase,
  PolicyTestSuite,
  RunPolicySuiteOptions,
  SchemaCheckResult,
  SingleCallEvaluation,
  SuiteIssue,
  SuiteRunResult,
  SuiteRunSummary,
  TestCaseExpect,
} from './suite.js';
