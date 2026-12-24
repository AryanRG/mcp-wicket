/**
 * The YAML form of wicket.yaml (design 4.9): key names, types and per-effect rule shapes.
 * scripts/check-generated.mjs imports this file directly, so it has no relative runtime imports.
 *
 * Checks that need more than one value, compiled patterns or expanded variables are in load.ts.
 * Every message here is fixed text. Messages must never contain a configured value.
 */
import * as z from 'zod';

const GIB = 1024 ** 3;
const SQL_MAX_BYTES = 256 * 1024;
/** Longest pattern or glob. Same limit as in policy/safe-regex.ts. */
const MAX_PATTERN = 1024;

const SERVER_ID = /^(?!wicket$)[a-z][a-z0-9-]{0,23}$/;
const RULE_ID = /^(?!default$)[a-z][a-z0-9-]{0,63}$/;
const CANONICAL_TOOL = /^[a-z][a-z0-9-]{0,23}\.[A-Za-z0-9_.-]{1,128}$/;
const TOOL_SELECTOR = /^[A-Za-z0-9_.*?-]+$/;
const DURATION = /^(?:[1-9][0-9]{0,7}ms|[1-9][0-9]{0,4}s|[1-9][0-9]{0,3}m|[1-9][0-9]?h)$/;
const SIZE = /^(?:[1-9][0-9]{0,9}B|[1-9][0-9]{0,6}KiB|[1-9][0-9]{0,3}MiB|1GiB)$/;
const SQL_SIZE = /^(?:[1-9][0-9]{0,5}B|[1-9][0-9]{0,2}KiB)$/;
/** One executable. White space is accepted only in a path, after the first separator. */
const COMMAND = /^(?:[^\s\p{Cc}]+|[^\s\p{Cc}/\\]*[/\\]\P{Cc}*)$/u;
const ENV_NAME = /^[^=\s\p{Cc}]+$/u;
const HEADER_NAME = /^(?![Mm][Cc][Pp]-)[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
/** An absolute POSIX path without a `..` segment. */
const ABSOLUTE_PATH = /^(?![\s\S]*\/\.\.(?:\/|$))\/[^\\\p{Cc}]*$/u;
/** No empty, `.` or `..` segment, so no leading or trailing slash either. */
const RELATIVE_GLOB = /^(?!(?:[\s\S]*\/)?\.{0,2}(?:\/|$))[^\\\p{Cc}]+$/u;
const HOST = /^(?:\[[0-9a-f:.]+\]|(?:\*\.)?[^\s\p{Cc}/?#@%\\:*[\]]*[^\s\p{Cc}/?#@%\\:*[\].])$/u;
const SCHEME = /^[a-z][a-z0-9+.-]*$/;
const FUNCTION_NAME = /^[\p{L}_][\p{L}\p{N}_$]*$/u;
const PATTERN_NAME = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;
/** The path grammar of policy/path.ts, for editors only. load.ts uses the real parser. */
const PATH_PATTERN = (() => {
  const name = '[A-Za-z_][A-Za-z0-9_-]*';
  const quoted = '"(?:[^"\\\\]|\\\\.)*"';
  return `^(?:${name}|\\[${quoted}\\])(?:\\.${name}|\\[(?:${quoted}|0|[1-9][0-9]*|\\*)\\])*$`;
})();

const oneOf = (values: readonly string[]): string => `expected one of: ${values.join(', ')}`;

/** Error for a union that is selected by one key. */
const discriminator = (values: readonly string[]) => (issue: { readonly code?: string | undefined }) =>
  issue.code === 'invalid_type' ? 'expected a mapping' : oneOf(values);

function choice<const T extends readonly [string, ...string[]]>(values: T): z.ZodEnum<{ [K in T[number]]: K }> {
  return z.enum(values, { error: oneOf(values) });
}

function text(pattern: RegExp, message: string): z.ZodString {
  return z.string({ error: message }).regex(pattern, { error: message });
}

const flag = (): z.ZodBoolean => z.boolean({ error: 'expected true or false' });

const plainText = (): z.ZodString => z.string({ error: 'expected a string' });

function count(max: number = Number.MAX_SAFE_INTEGER): z.ZodInt {
  const error = max === Number.MAX_SAFE_INTEGER ? 'expected a positive integer' : `expected 1 to ${String(max)}`;
  return z.int({ error }).min(1, { error }).max(max, { error });
}

const duration = () => text(DURATION, 'expected a duration such as 500ms, 30s, 5m or 1h, at most 24h');

function size(max: number, pattern: RegExp, limit: string) {
  const error = `expected a positive number of bytes or a size such as 64KiB, at most ${limit}`;
  return z.union([z.int({ error }).min(1, { error }).max(max, { error }), text(pattern, error)], { error });
}

const byteSize = () => size(GIB, SIZE, '1GiB');

const scalar = z
  .union([z.string(), z.number(), z.boolean(), z.null()], { error: 'expected a string, number, true, false or null' })
  .meta({ id: 'scalar', description: 'A JSON scalar. Types are compared exactly, so 1 and "1" differ.' });

const pattern = () =>
  z
    .string({ error: 'expected a string' })
    .min(1, { error: 'must not be empty' })
    .max(MAX_PATTERN, { error: `must not be longer than ${String(MAX_PATTERN)} characters` });

function list<T extends z.ZodType>(item: T, expected: string): z.ZodArray<T> {
  return z.array(item, { error: `expected a list of ${expected}` });
}

const strict = <T extends z.core.$ZodLooseShape>(shape: T) => z.strictObject(shape, { error: 'expected a mapping' });

const serverCommon = {
  start: choice(['lazy', 'eager']).optional().meta({ description: 'When to start the server.', default: 'lazy' }),
  required: flag().optional().meta({ description: 'Stop if this server is not available.', default: false }),
  connect_timeout: duration().optional().meta({ description: 'Time limit for connecting.', default: '30s' }),
  call_timeout: duration().optional().meta({ description: 'Time limit for one tool call.', default: '5m' }),
  idle_timeout: z
    .union([z.literal('off'), duration()], { error: 'expected off or a duration such as 10m, at most 24h' })
    .optional()
    .meta({ description: 'Stop the server after this time without calls. Loses session state.', default: 'off' }),
  summary: plainText().optional().meta({ description: 'Short text that helps the model find this server.' }),
  allow_unknown_arguments: flag().optional().meta({
    description: 'Accept arguments that the tool schema does not declare.',
    default: false,
  }),
};

const stdioServer = strict({
  transport: z.literal('stdio').meta({ description: 'Start a local process.' }),
  command: text(COMMAND, 'expected one executable without arguments. Put the arguments in args').meta({
    description: 'One executable. Not a shell string. Variables are not expanded here.',
  }),
  args: list(plainText(), 'strings').optional().meta({ description: 'Arguments. ${VAR} is expanded.', default: [] }),
  env: z
    .record(
      text(ENV_NAME, 'an environment name must not be empty or contain =, white space or control characters'),
      z.string({ error: 'expected a string. Put quotes around the value' }),
      { error: 'expected a mapping of names to strings' },
    )
    .optional()
    .meta({ description: 'Environment variables for the server. ${VAR} is expanded in the values.' }),
  ...serverCommon,
}).meta({ id: 'stdioServer' });

const httpServer = strict({
  transport: z.literal('http').meta({ description: 'Connect over Streamable HTTP.' }),
  url: z
    .string({ error: 'expected a URL' })
    .min(1, { error: 'must not be empty' })
    .meta({ description: 'HTTPS URL. HTTP is accepted for loopback addresses only. ${VAR} is expanded.' }),
  headers: z
    .record(
      text(HEADER_NAME, 'a header name must be a valid HTTP token and must not start with Mcp-'),
      z.string({ error: 'expected a string. Put quotes around the value' }),
      { error: 'expected a mapping of names to strings' },
    )
    .optional()
    .meta({ description: 'Static request headers. ${VAR} is expanded in the values.' }),
  ...serverCommon,
}).meta({ id: 'httpServer' });

const fsPathCheck = strict({
  within: list(
    text(ABSOLUTE_PATH, 'expected an absolute path without .. segments, backslashes or control characters'),
    'absolute directories',
  )
    .min(1, { error: 'must not be empty' })
    .meta({ description: 'Absolute root directories. The path must be a root or inside one.' }),
  base: text(ABSOLUTE_PATH, 'expected an absolute path without .. segments, backslashes or control characters')
    .optional()
    .meta({ description: 'Directory for relative paths. Without it, a relative path never passes.' }),
  exclude_globs: list(
    pattern().regex(RELATIVE_GLOB, {
      error: 'expected a glob relative to the within directories, without empty, . or .. segments or backslashes',
    }),
    'globs',
  )
    .optional()
    .meta({ description: 'Forbidden locations, relative to each within directory.', default: [] }),
  resolve_symlinks: flag().optional().meta({
    description: 'Follow links before the check. Must be false for HTTP servers.',
    default: true,
  }),
}).meta({ id: 'fsPathCheck', description: 'Resolved filesystem path check. allow and require rules only.' });

const sqlCheck = strict({
  dialect: z.literal('postgres', { error: 'only postgres is supported' }),
  mode: z.literal('read_only', { error: 'only read_only is supported' }),
  allow_functions: list(text(FUNCTION_NAME, 'expected a function name without a schema'), 'function names')
    .optional()
    .meta({ description: 'Extra functions, by unqualified name. Compared exactly.', default: [] }),
  allow_show: flag().optional().meta({ description: 'Accept SHOW statements.', default: false }),
  max_bytes: size(SQL_MAX_BYTES, SQL_SIZE, '256KiB')
    .optional()
    .meta({ description: 'Longest accepted statement.', default: '64KiB' }),
}).meta({ id: 'sqlCheck', description: 'Structural SQL check. Use a read-only database role as well.' });

function urlCheck(schemes: z.ZodType<string>, id: string, description: string) {
  return strict({
    schemes: list(schemes, 'schemes').min(1, { error: 'must not be empty' }).optional(),
    hosts: list(
      text(
        HOST,
        'expected a host name or IP address without scheme, port, user name or trailing dot. *. is accepted at the start only',
      ),
      'host names',
    )
      .min(1, { error: 'must not be empty' })
      .optional()
      .meta({ description: 'Host names, IP addresses, or *. and a parent domain.' }),
    ports: z
      .union([z.array(count(65_535)).min(1), z.array(z.literal('*')).min(1).max(1)], {
        error: 'expected a nonempty list of ports from 1 to 65535, or ["*"] alone',
      })
      .optional()
      .meta({ description: 'Port numbers, or ["*"] for any port.' }),
  }).meta({ id, description, minProperties: 1 });
}

const grantUrlCheck = urlCheck(
  choice(['http', 'https', 'ws', 'wss']),
  'urlCheckInAllowAndRequire',
  'Parsed URL check. Omitted schemes mean https only. Omitted ports mean the default port only.',
);
const restrictUrlCheck = urlCheck(
  text(SCHEME, 'expected a scheme in lowercase without a colon, such as https'),
  'urlCheckInDenyAndConfirm',
  'Parsed URL check. Omitted schemes and ports mean any.',
);

const baseOperators = {
  equals: scalar.optional(),
  not_equals: scalar.optional(),
  in: list(scalar, 'scalars').min(1, { error: 'must not be empty' }).optional(),
  not_in: list(scalar, 'scalars').min(1, { error: 'must not be empty' }).optional(),
  glob: pattern().optional().meta({ description: 'Matches the full string. * excludes /, ** includes it.' }),
  not_glob: pattern().optional(),
  regex: pattern().optional().meta({ description: 'RE2 syntax. Matches the full string.' }),
  not_regex: pattern().optional(),
  range: strict({
    min: z.number({ error: 'expected a number' }).optional(),
    max: z.number({ error: 'expected a number' }).optional(),
  })
    .optional()
    .meta({ description: 'Inclusive numeric bounds.', minProperties: 1 }),
  max_length: z
    .int({ error: 'expected an integer of 0 or more' })
    .min(0, { error: 'expected an integer of 0 or more' })
    .optional()
    .meta({ description: 'Longest accepted string or array.' }),
  exists: flag().optional().meta({ description: 'Whether the path is present. null counts as present.' }),
};

/** Operator keys of a condition. fs_path and sql are for allow and require only. */
export const BASE_OPERATORS = [
  'equals',
  'not_equals',
  'in',
  'not_in',
  'glob',
  'not_glob',
  'regex',
  'not_regex',
  'range',
  'max_length',
  'exists',
  'url',
] as const;
export const GRANT_OPERATORS = [...BASE_OPERATORS, 'fs_path', 'sql'] as const;

const conditionPath = plainText().min(1, { error: 'must not be empty' }).max(1024).meta({
  description: 'Argument path, such as owner, options.force, files[0].path, files[*].path or ["odd.key"].',
  pattern: PATH_PATTERN,
});
const allowEmpty = flag().optional().meta({
  description: 'An empty array is harmless. Valid only on a path with [*].',
  default: false,
});

/** Exactly one operator. */
function oneOperator(operators: readonly string[]): readonly object[] {
  return operators.map((operator) => ({ required: [operator] }));
}

const grantCondition = strict({
  path: conditionPath,
  optional: flag().optional().meta({ description: 'The condition passes if the path is absent.', default: false }),
  allow_empty: allowEmpty,
  ...baseOperators,
  url: grantUrlCheck.optional(),
  fs_path: fsPathCheck.optional(),
  sql: sqlCheck.optional(),
}).meta({
  id: 'conditionInAllowAndRequire',
  description: 'A path and exactly one operator.',
  oneOf: oneOperator(GRANT_OPERATORS),
  // exists cannot be combined with optional: true.
  not: { required: ['exists', 'optional'], properties: { optional: { const: true } } },
});

const restrictCondition = strict({
  path: conditionPath,
  optional: z.literal(false, { error: 'optional: true is valid only in allow and require rules' }).optional(),
  allow_empty: allowEmpty,
  ...baseOperators,
  url: restrictUrlCheck.optional(),
}).meta({
  id: 'conditionInDenyAndConfirm',
  description: 'A path and exactly one operator.',
  oneOf: oneOperator(BASE_OPERATORS),
});

const NO_CONDITIONS = 'must not be empty. Omit when for a rule without conditions';

const ruleCommon = {
  id: text(
    RULE_ID,
    'a rule ID must be 1 to 64 lowercase letters, digits or hyphens and start with a letter. default is reserved',
  ).meta({ description: 'Unique name of the rule.' }),
  tools: list(
    text(TOOL_SELECTOR, 'a tool selector may contain only letters, digits and the characters _ . - * ?').max(
      MAX_PATTERN,
      { error: `must not be longer than ${String(MAX_PATTERN)} characters` },
    ),
    'tool selectors',
  )
    .min(1, { error: 'must not be empty. Name the tools that the rule is about' })
    .meta({ description: 'Tool globs, such as github.get_*. Matched exactly, including letter case.' }),
  reason: plainText().optional().meta({ description: 'Shown when this rule decides.' }),
};
const grantWhen = list(grantCondition, 'conditions')
  .min(1, { error: NO_CONDITIONS })
  .optional()
  .meta({ description: 'Conditions. All must hold.' });
const restrictWhen = list(restrictCondition, 'conditions')
  .min(1, { error: NO_CONDITIONS })
  .optional()
  .meta({ description: 'Conditions. All must hold.' });

const rule = z.discriminatedUnion(
  'effect',
  [
    strict({ ...ruleCommon, effect: z.literal('allow'), when: grantWhen }).meta({ id: 'allowRule' }),
    strict({ ...ruleCommon, effect: z.literal('require'), when: grantWhen }).meta({
      id: 'requireRule',
      description: 'Denies a call to a selected tool unless every condition holds. Never grants access.',
    }),
    strict({ ...ruleCommon, effect: z.literal('deny'), when: restrictWhen }).meta({ id: 'denyRule' }),
    strict({
      ...ruleCommon,
      effect: z.literal('confirm'),
      when: restrictWhen,
      remember: choice(['none', 'session'])
        .optional()
        .meta({ description: 'Whether one approval may cover the session.', default: 'none' }),
    }).meta({ id: 'confirmRule' }),
    strict({
      ...ruleCommon,
      effect: z.literal('redact'),
      patterns: list(
        strict({
          name: text(PATTERN_NAME, 'expected 1 to 64 letters, digits, _ or -, starting with a letter'),
          regex: pattern().meta({ description: 'Matches anywhere in the text.' }),
        }),
        'patterns',
      ).min(1, { error: 'must not be empty' }),
    }).meta({ id: 'redactRule', description: 'Replaces matches in results. Never changes a decision.' }),
  ],
  { error: discriminator(['allow', 'require', 'deny', 'confirm', 'redact']) },
);

export const fileSchema = strict({
  version: z.literal(1, { error: 'expected 1' }).meta({ description: 'Format version.' }),
  unsafe: flag().optional().meta({ description: 'Needed for settings that weaken protection.', default: false }),
  surface: strict({
    mode: choice(['search', 'direct']).optional().meta({
      description: 'search lists a few meta-tools. direct lists every tool.',
      default: 'search',
    }),
    expose: list(text(CANONICAL_TOOL, 'expected <server>.<tool> without wildcards'), 'tool names')
      .optional()
      .meta({ description: 'Extra tools listed directly in search mode.', default: [] }),
    search_limit: count(20).optional().meta({ description: 'Most search results.', default: 8 }),
  }).optional(),
  servers: z
    .record(
      text(
        SERVER_ID,
        'a server ID must be 1 to 24 lowercase letters, digits or hyphens and start with a letter. wicket is reserved',
      ),
      z.discriminatedUnion('transport', [stdioServer, httpServer], { error: discriminator(['stdio', 'http']) }),
      { error: 'expected a mapping of server IDs to servers' },
    )
    .optional(),
  defaults: strict({
    action: choice(['deny', 'confirm', 'allow']).optional().meta({
      description: 'For calls that match no rule. allow needs unsafe: true.',
      default: 'confirm',
    }),
    remember: choice(['none', 'session']).optional().meta({ default: 'session' }),
  }).optional(),
  lock: strict({
    file: z
      .string({ error: 'expected a file name' })
      .regex(/^\P{Cc}+$/u, { error: 'must not be empty or contain control characters' })
      .optional()
      .meta({ description: 'Lockfile with the pinned tool definitions.', default: 'wicket.lock.json' }),
    required: flag().optional().meta({ description: 'false needs unsafe: true.', default: true }),
    on_change: choice(['block', 'warn']).optional().meta({
      description: 'What to do with a changed definition. warn needs unsafe: true.',
      default: 'block',
    }),
    refresh: duration().optional().meta({ default: '10m' }),
  }).optional(),
  confirm: strict({
    unavailable: choice(['deny', 'allow']).optional().meta({
      description: 'When the client cannot ask. allow needs unsafe: true.',
      default: 'deny',
    }),
    timeout: duration().optional().meta({ default: '5m' }),
  }).optional(),
  secrets: strict({
    input: choice(['deny', 'confirm', 'allow']).optional().meta({
      description: 'When a secret is found in tool arguments.',
      default: 'confirm',
    }),
    results: choice(['redact', 'deny', 'allow']).optional().meta({
      description: 'When a secret is found in a result.',
      default: 'redact',
    }),
    entropy: choice(['off', 'audit', 'all']).optional().meta({
      description: 'Where to look for long random strings.',
      default: 'audit',
    }),
    ignore_env: list(
      text(ENV_NAME, 'an environment name must not be empty or contain =, white space or control characters'),
      'variable names',
    )
      .optional()
      .meta({ description: 'Variables that are not secrets.', default: [] }),
  }).optional(),
  audit: strict({
    arguments: choice(['redacted', 'none']).optional().meta({ default: 'redacted' }),
    on_failure: choice(['deny', 'continue']).optional().meta({
      description: 'When a receipt cannot be written.',
      default: 'deny',
    }),
    max_file_size: byteSize().optional().meta({ default: '10MiB' }),
    max_files: count().optional().meta({ default: 10 }),
  }).optional(),
  limits: strict({
    max_argument_bytes: byteSize().optional().meta({ default: '1MiB' }),
    max_result_bytes: byteSize().optional().meta({ default: '10MiB' }),
    max_array_items: count().optional().meta({ description: 'Per array, in arguments.', default: 10_000 }),
    max_object_keys: count().optional().meta({ description: 'Per object, in arguments.', default: 1000 }),
    max_concurrent_calls: count().optional().meta({ default: 16 }),
  }).optional(),
  rules: list(rule, 'rules').optional().meta({ description: 'Policy rules. Their order never matters.' }),
});

/** A structurally valid file, with the YAML key names. */
export type FileConfig = z.infer<typeof fileSchema>;
export type FileServer = NonNullable<FileConfig['servers']>[string];
export type FileRule = NonNullable<FileConfig['rules']>[number];
export type FileCondition = z.infer<typeof grantCondition> | z.infer<typeof restrictCondition>;

type SchemaNode = Record<string, unknown>;

/** Keywords whose value is one schema, a list of schemas, or a mapping of names to schemas. */
const SCHEMA_VALUES = new Set(['items', 'additionalProperties', 'not', 'propertyNames']);
const SCHEMA_LISTS = new Set(['anyOf', 'oneOf', 'allOf', 'prefixItems']);
const SCHEMA_MAPS = new Set(['properties', '$defs']);

/**
 * Prettier puts a short list of plain values on one line, but JSON.stringify does not. The published
 * file must satisfy both, so such lists are written in an equivalent form with objects.
 */
function withoutPlainLists(node: unknown): unknown {
  if (typeof node !== 'object' || node === null || Array.isArray(node)) return node;
  const out: SchemaNode = {};
  const extra: SchemaNode[] = [];
  for (const [key, value] of Object.entries(node)) {
    if (key === 'enum' && Array.isArray(value)) {
      extra.push({ anyOf: value.map((item: unknown) => ({ const: item })) });
    } else if (key === 'type' && Array.isArray(value)) {
      extra.push({ anyOf: value.map((item: unknown) => ({ type: item })) });
    } else if (key === 'required' && Array.isArray(value)) {
      // `properties: { k: false }` is valid only if k is absent, so its negation requires k.
      for (const name of value) extra.push({ not: { properties: { [String(name)]: false } } });
    } else if (SCHEMA_VALUES.has(key)) {
      out[key] = withoutPlainLists(value);
    } else if (SCHEMA_LISTS.has(key) && Array.isArray(value)) {
      out[key] = value.map(withoutPlainLists);
    } else if (SCHEMA_MAPS.has(key) && typeof value === 'object' && value !== null) {
      out[key] = Object.fromEntries(Object.entries(value).map(([name, child]) => [name, withoutPlainLists(child)]));
    } else {
      out[key] = value;
    }
  }
  if (extra.length > 0) out['allOf'] = [...(Array.isArray(out['allOf']) ? (out['allOf'] as unknown[]) : []), ...extra];
  return out;
}

/** The published JSON Schema for editor completion. It cannot express every check of the loader. */
export function buildJsonSchema(): Record<string, unknown> {
  const { $schema, ...schema } = z.toJSONSchema(fileSchema, { target: 'draft-2020-12', io: 'input' });
  return {
    $schema,
    $id: 'https://raw.githubusercontent.com/AryanRG/mcp-wicket/main/schema/wicket.schema.json',
    title: 'wicket.yaml',
    description: 'Configuration of mcp-wicket.',
    ...(withoutPlainLists(schema) as SchemaNode),
  };
}
