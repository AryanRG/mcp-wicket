/**
 * Condition validators for fs_path, url and sql (design 6.6).
 * Pure policy logic: filesystem inspection and SQL parsing come in through injected ports.
 */
import type { PathInspector, SqlParser } from '../../contracts/ports.js';
import type { ConditionValidators } from '../operators.js';
import { createFsPathValidator, MAX_SYMLINK_HOPS, validateFsPath } from './fs-path.js';
import {
  BUILTIN_PURE_FUNCTIONS,
  createSqlValidator,
  MAX_AST_DEPTH,
  MAX_AST_NODES,
  validateSql,
  validateSqlAst,
} from './sql.js';
import { createUrlValidator, validateUrl } from './url.js';

export {
  BUILTIN_PURE_FUNCTIONS,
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
};

export interface ValidatorPorts {
  readonly pathInspector?: PathInspector;
  readonly sqlParser?: SqlParser;
}

/**
 * Builds ConditionValidators from injected ports. `url` is always included; `fsPath` and `sql`
 * are included when their corresponding port is provided.
 */
export function createConditionValidators(ports: ValidatorPorts = {}): ConditionValidators {
  return Object.freeze<ConditionValidators>({
    url: createUrlValidator(),
    ...(ports.pathInspector === undefined ? {} : { fsPath: createFsPathValidator(ports.pathInspector) }),
    ...(ports.sqlParser === undefined ? {} : { sql: createSqlValidator(ports.sqlParser) }),
  });
}
