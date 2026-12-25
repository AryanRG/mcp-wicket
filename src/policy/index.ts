/** Public API of the policy engine. No filesystem, process, network or SDK access (design 7.2). */
export { compilePolicy, PolicyCompileError } from './compile.js';
export type { CompiledPolicy, CompiledRule, PolicyInput } from './compile.js';
export { createPolicyEngine } from './evaluate.js';
export type { PolicyEngineOptions } from './evaluate.js';
export { foldText, isUnclearText } from './fold.js';
export type { ConditionValidators, Polarity, Verdict } from './operators.js';
export { MAX_PATH_CHARS, MAX_PATH_SEGMENTS, parsePath, PathSyntaxError } from './path.js';
export type { ParsedPath, PathSegment } from './path.js';
export {
  compileFoldedGlob,
  compileGlob,
  compilePolicyRegex,
  compileSearchPattern,
  compileToolSelector,
  fullMatch,
  MAX_INPUT_BYTES,
  MAX_PATTERN_CHARS,
  PatternError,
  search,
  selectorMayMatchServer,
  withinInputLimit,
} from './safe-regex.js';
export type { MatchResult, PolicyPattern, SearchPattern } from './safe-regex.js';
export {
  BUILTIN_PURE_FUNCTIONS,
  createConditionValidators,
  createFsPathValidator,
  createSqlValidator,
  createUrlValidator,
  MAX_AST_DEPTH,
  MAX_AST_NODES,
  MAX_SYMLINK_HOPS,
  validateFsPath,
  validateSql,
  validateSqlAst,
  validateUrl,
} from './validators/index.js';
export type { ValidatorPorts } from './validators/index.js';
