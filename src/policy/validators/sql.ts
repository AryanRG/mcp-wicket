/**
 * Structural PostgreSQL read-only SQL validator (design 6.6).
 * Pure policy logic: parsing goes through the injected SqlParser port.
 */
import type { SqlCheck } from '../../contracts/config.js';
import type { SqlParser } from '../../contracts/ports.js';
import type { Json } from '../../contracts/types.js';
import type { Verdict } from '../operators.js';

/** Hard AST walk bounds (design 6.6). Exceeding either returns unclear. */
export const MAX_AST_NODES = 20_000;
export const MAX_AST_DEPTH = 256;

const MAX_SQL_BYTES = 256 * 1024;

/** Allowlist of read-only PostgreSQL AST wrapper node types. Any other node fails closed. */
const ALLOWED_NODES: ReadonlySet<string> = new Set([
  'SelectStmt',
  'ResTarget',
  'A_Const',
  'A_Star',
  'A_Expr',
  'A_ArrayExpr',
  'A_Indirection',
  'A_Indices',
  'ColumnRef',
  'ParamRef',
  'String',
  'Integer',
  'Float',
  'Boolean',
  'BitString',
  'List',
  'RangeVar',
  'RangeSubselect',
  'RangeFunction',
  'JoinExpr',
  'Alias',
  'BoolExpr',
  'NullTest',
  'BooleanTest',
  'CaseExpr',
  'CaseWhen',
  'CoalesceExpr',
  'MinMaxExpr',
  'NullIfExpr',
  'RowExpr',
  'SubLink',
  'FuncCall',
  'TypeCast',
  'TypeName',
  'SortBy',
  'WindowDef',
  'WithClause',
  'CommonTableExpr',
  'CollateClause',
  'GroupingSet',
  'GroupingFunc',
  'NamedArgExpr',
  'SQLValueFunction',
]);

/**
 * Struct fields that libpg-query emits without a wrapper type key. Any unwrapped struct under a
 * field name not listed here is rejected so unexpected AST shapes fail closed.
 */
const INLINE_FIELDS: Readonly<Record<string, string>> = {
  withClause: 'WithClause',
  larg: 'SelectStmt',
  rarg: 'SelectStmt',
  alias: 'Alias',
  typeName: 'TypeName',
  over: 'WindowDef',
  ival: 'Integer',
  fval: 'Float',
  sval: 'String',
  boolval: 'Boolean',
  bsval: 'BitString',
  intoClause: 'IntoClause',
  returningClause: 'ReturningClause',
  relation: 'RangeVar',
  rel: 'RangeVar',
};

/** Only these EXPLAIN options are permitted. ANALYZE is rejected in every form (design 6.6). */
const ALLOWED_EXPLAIN_OPTIONS: ReadonlySet<string> = new Set(['costs', 'verbose', 'format']);
const ALLOWED_EXPLAIN_ARG_TYPES: ReadonlySet<string> = new Set(['String', 'Integer', 'Boolean', 'Float']);

/** Date/time SQLValueFunction ops only. User/role/catalog/schema ops are rejected. */
const ALLOWED_SQL_VALUE_OPS: ReadonlySet<string> = new Set([
  'SVFOP_CURRENT_DATE',
  'SVFOP_CURRENT_TIME',
  'SVFOP_CURRENT_TIME_N',
  'SVFOP_CURRENT_TIMESTAMP',
  'SVFOP_CURRENT_TIMESTAMP_N',
  'SVFOP_LOCALTIME',
  'SVFOP_LOCALTIME_N',
  'SVFOP_LOCALTIMESTAMP',
  'SVFOP_LOCALTIMESTAMP_N',
]);

/**
 * Built-in allowlist of lowercase pure PostgreSQL functions (design 6.6).
 * Excludes file I/O, config/session mutators, large objects, XML queries, sequences, locks,
 * sleep, backend control, dblink, repeat/generate_series DoS generators and metadata leaks.
 */
export const BUILTIN_PURE_FUNCTIONS: ReadonlySet<string> = new Set([
  // Aggregates
  'count',
  'sum',
  'avg',
  'min',
  'max',
  'bool_and',
  'bool_or',
  'every',
  'bit_and',
  'bit_or',
  'bit_xor',
  'string_agg',
  'array_agg',
  'json_agg',
  'jsonb_agg',
  'json_object_agg',
  'jsonb_object_agg',
  'percentile_cont',
  'percentile_disc',
  'stddev',
  'stddev_pop',
  'stddev_samp',
  'variance',
  'var_pop',
  'var_samp',
  // Window functions
  'row_number',
  'rank',
  'dense_rank',
  'percent_rank',
  'cume_dist',
  'ntile',
  'lag',
  'lead',
  'first_value',
  'last_value',
  'nth_value',
  // Math
  'abs',
  'cbrt',
  'ceil',
  'ceiling',
  'degrees',
  'div',
  'exp',
  'floor',
  'ln',
  'log',
  'log10',
  'mod',
  'pi',
  'power',
  'radians',
  'round',
  'scale',
  'sign',
  'sqrt',
  'trunc',
  'width_bucket',
  'acos',
  'asin',
  'atan',
  'atan2',
  'cos',
  'cot',
  'sin',
  'tan',
  // String (pure, bounded output)
  'lower',
  'upper',
  'initcap',
  'length',
  'char_length',
  'character_length',
  'octet_length',
  'bit_length',
  'btrim',
  'ltrim',
  'rtrim',
  'left',
  'right',
  'substr',
  'substring',
  'strpos',
  'position',
  'replace',
  'reverse',
  'split_part',
  'concat',
  'concat_ws',
  'ascii',
  'chr',
  'starts_with',
  'translate',
  'md5',
  'to_hex',
  // Date and time
  'date_trunc',
  'date_part',
  'extract',
  'age',
  'make_date',
  'make_time',
  'make_timestamp',
  'make_timestamptz',
  'make_interval',
  'to_char',
  'to_date',
  'to_timestamp',
  'to_number',
  'timezone',
  'isfinite',
  'now',
  // Array and JSON inspection
  'array_length',
  'array_lower',
  'array_upper',
  'array_ndims',
  'array_dims',
  'cardinality',
  'array_position',
  'array_positions',
  'array_to_string',
  'string_to_array',
  'unnest',
  'json_typeof',
  'jsonb_typeof',
  'json_array_length',
  'jsonb_array_length',
  'json_extract_path',
  'jsonb_extract_path',
  'json_extract_path_text',
  'jsonb_extract_path_text',
  'json_object_keys',
  'jsonb_object_keys',
  'json_each',
  'jsonb_each',
  'json_each_text',
  'jsonb_each_text',
  'json_array_elements',
  'jsonb_array_elements',
  'json_array_elements_text',
  'jsonb_array_elements_text',
  'to_json',
  'to_jsonb',
]);

type JsonMap = { readonly [key: string]: Json };

function isObject(value: Json | undefined): value is JsonMap {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isTypeKey(key: string): boolean {
  return /^[A-Z]/.test(key);
}

function extractStringList(value: Json | undefined): readonly string[] | undefined {
  if (!Array.isArray(value)) return undefined;
  const out: string[] = [];
  for (const item of value) {
    if (!isObject(item)) return undefined;
    const keys = Object.keys(item);
    if (keys.length !== 1 || keys[0] !== 'String') return undefined;
    const inner = item['String'];
    if (!isObject(inner) || typeof inner['sval'] !== 'string') return undefined;
    out.push(inner['sval']);
  }
  return out;
}

function checkFuncCall(node: JsonMap, allowFunctions: ReadonlySet<string>): 'pass' | 'fail' {
  const names = extractStringList(node['funcname']);
  if (names === undefined || names.length === 0) return 'fail';
  let name: string | undefined;
  if (names.length === 1) name = names[0];
  else if (names.length === 2 && names[0] === 'pg_catalog') name = names[1];
  else return 'fail';
  if (name === undefined) return 'fail';
  return BUILTIN_PURE_FUNCTIONS.has(name) || allowFunctions.has(name) ? 'pass' : 'fail';
}

function checkUnqualifiedOperator(node: JsonMap, field: string): 'pass' | 'fail' {
  if (!Object.hasOwn(node, field)) return 'pass';
  const names = extractStringList(node[field]);
  return names !== undefined && names.length === 1 ? 'pass' : 'fail';
}

function checkTypedNode(type: string, node: Json, allowFunctions: ReadonlySet<string>): 'pass' | 'fail' {
  if (!ALLOWED_NODES.has(type)) return 'fail';
  if (!isObject(node)) return 'fail';
  if (type === 'SelectStmt') {
    if (Object.hasOwn(node, 'intoClause') || Object.hasOwn(node, 'lockingClause')) return 'fail';
    return 'pass';
  }
  if (type === 'FuncCall') return checkFuncCall(node, allowFunctions);
  if (type === 'A_Expr') return checkUnqualifiedOperator(node, 'name');
  if (type === 'SortBy') return checkUnqualifiedOperator(node, 'useOp');
  if (type === 'SubLink') return checkUnqualifiedOperator(node, 'operName');
  if (type === 'SQLValueFunction') {
    const op = node['op'];
    return typeof op === 'string' && ALLOWED_SQL_VALUE_OPS.has(op) ? 'pass' : 'fail';
  }
  return 'pass';
}

interface WalkFrame {
  readonly value: Json;
  readonly depth: number;
  /** True for array elements (NULL placeholders) and bodies of already-validated wrapped nodes (such as A_Star: {}). */
  readonly allowEmpty: boolean;
  /** True when a non-empty object must be a single-key typed wrapper (root and array elements). */
  readonly expectWrapped: boolean;
}

function walkAst(root: Json, allowFunctions: ReadonlySet<string>): Verdict {
  const stack: WalkFrame[] = [{ value: root, depth: 0, allowEmpty: false, expectWrapped: true }];
  let nodes = 0;

  while (stack.length > 0) {
    const frame = stack.pop();
    if (frame === undefined) break;
    const { value, depth, allowEmpty, expectWrapped } = frame;
    if (value === null || typeof value !== 'object') continue;
    nodes += 1;
    if (nodes > MAX_AST_NODES || depth > MAX_AST_DEPTH) return 'unclear';

    if (Array.isArray(value)) {
      for (let i = value.length - 1; i >= 0; i -= 1) {
        const item = value[i];
        if (item !== undefined) stack.push({ value: item, depth: depth + 1, allowEmpty: true, expectWrapped: true });
      }
      continue;
    }

    if (!isObject(value)) continue;
    const keys = Object.keys(value);
    if (keys.length === 0) {
      if (allowEmpty) continue;
      return 'fail';
    }

    const first = keys[0];
    if (keys.length === 1 && first !== undefined && isTypeKey(first)) {
      const inner = value[first];
      if (inner === undefined) return 'fail';
      if (checkTypedNode(first, inner, allowFunctions) !== 'pass') return 'fail';
      stack.push({ value: inner, depth: depth + 1, allowEmpty: true, expectWrapped: false });
      continue;
    }

    if (expectWrapped) return 'fail';

    for (const key of keys) {
      if (isTypeKey(key)) return 'fail';
      const child = value[key];
      if (child === undefined || child === null || typeof child !== 'object') continue;
      let childAllowEmpty = false;
      let childExpectWrapped = false;
      if (isObject(child)) {
        const childKeys = Object.keys(child);
        const childFirst = childKeys[0];
        const wrapped = childKeys.length === 1 && childFirst !== undefined && isTypeKey(childFirst);
        if (wrapped) {
          childExpectWrapped = true;
        } else {
          const inlineType = INLINE_FIELDS[key];
          if (inlineType === undefined) return 'fail';
          if (checkTypedNode(inlineType, child, allowFunctions) !== 'pass') return 'fail';
          // Protobuf omits default scalar fields (0, false, ""), leaving an empty inline struct.
          childAllowEmpty = true;
        }
      }
      stack.push({ value: child, depth: depth + 1, allowEmpty: childAllowEmpty, expectWrapped: childExpectWrapped });
    }
  }
  return 'pass';
}

function checkExplainOptionArg(arg: Json | undefined): boolean {
  if (arg === undefined) return true;
  if (!isObject(arg)) return false;
  const keys = Object.keys(arg);
  const type = keys[0];
  if (keys.length !== 1 || type === undefined || !ALLOWED_EXPLAIN_ARG_TYPES.has(type)) return false;
  const inner = arg[type];
  if (!isObject(inner)) return false;
  return Object.values(inner).every((value) => value === null || typeof value !== 'object');
}

function checkExplainOptions(options: Json | undefined): boolean {
  if (options === undefined) return true;
  if (!Array.isArray(options)) return false;
  for (const option of options) {
    if (!isObject(option)) return false;
    const keys = Object.keys(option);
    if (keys.length !== 1 || keys[0] !== 'DefElem') return false;
    const def = option['DefElem'];
    if (!isObject(def)) return false;
    const defname = def['defname'];
    if (typeof defname !== 'string' || !ALLOWED_EXPLAIN_OPTIONS.has(defname)) return false;
    for (const key of Object.keys(def)) {
      if (key !== 'defname' && key !== 'arg' && key !== 'defaction' && key !== 'location' && key !== 'arg_location') {
        return false;
      }
    }
    if (!checkExplainOptionArg(def['arg'])) return false;
  }
  return true;
}

/** Validates a parsed PostgreSQL AST against a SqlCheck. Pure function, exported for unit tests. */
export function validateSqlAst(ast: Json, check: SqlCheck): Verdict {
  if (!isObject(ast) || !Array.isArray(ast['stmts'])) return 'unclear';
  const stmts = ast['stmts'];
  if (stmts.length !== 1) return 'fail';

  const rawStmt = stmts[0];
  const stmt = isObject(rawStmt) ? rawStmt['stmt'] : undefined;
  if (!isObject(stmt)) return 'unclear';

  const keys = Object.keys(stmt);
  const rootType = keys[0];
  if (keys.length !== 1 || rootType === undefined) return 'unclear';
  const root = stmt[rootType];
  if (!isObject(root)) return 'unclear';

  const allowFunctions = new Set(check.allowFunctions);

  if (rootType === 'SelectStmt') {
    return walkAst(stmt, allowFunctions);
  }

  if (rootType === 'ExplainStmt') {
    for (const key of Object.keys(root)) {
      if (key !== 'query' && key !== 'options') return 'fail';
    }
    const query = root['query'];
    if (!isObject(query) || Object.keys(query).length !== 1 || !isObject(query['SelectStmt'])) return 'fail';
    if (!checkExplainOptions(root['options'])) return 'fail';
    return walkAst(query, allowFunctions);
  }

  if (rootType === 'VariableShowStmt') {
    if (!check.allowShow) return 'fail';
    const showKeys = Object.keys(root);
    if (showKeys.length !== 1 || showKeys[0] !== 'name' || typeof root['name'] !== 'string') return 'fail';
    return 'pass';
  }

  return 'fail';
}

/** Validates one SQL string against a SqlCheck using the injected SqlParser. */
export async function validateSql(value: string, check: SqlCheck, parser: SqlParser): Promise<Verdict> {
  if (check.dialect !== 'postgres' || check.mode !== 'read_only') return 'unclear';
  if (!Number.isInteger(check.maxBytes) || check.maxBytes < 1 || check.maxBytes > MAX_SQL_BYTES) return 'unclear';
  // Pre-parse checks: NUL byte or oversized UTF-8 never reaches libpg-query (design 6.6).
  if (value.includes('\u0000')) return 'unclear';
  if (Buffer.byteLength(value, 'utf8') > check.maxBytes) return 'unclear';
  if (value.trim() === '') return 'fail';

  let parsed: Awaited<ReturnType<SqlParser['parse']>>;
  try {
    parsed = await parser.parse(value);
  } catch {
    return 'unclear';
  }
  if (!parsed.ok) return 'unclear';
  return validateSqlAst(parsed.ast, check);
}

/** Builds the ConditionValidators['sql'] hook backed by a SqlParser. */
export function createSqlValidator(parser: SqlParser): (value: string, check: SqlCheck) => Promise<Verdict> {
  return (value, check) => validateSql(value, check, parser);
}
