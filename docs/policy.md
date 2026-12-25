# Policy Reference (`wicket.yaml`)

> **Authoring guideline (read this first):** Put hard limits in `require`, not only in the conditions of an `allow` rule.
>
> If a condition on an `allow` rule fails, the call falls through to `defaults.action`, which is `confirm` by default. A failed `require` rule always denies the call.

Consider a rule that restricts pull requests to drafts:

```yaml
# Right: a non-draft PR (or a missing draft field) is always denied.
- id: github-draft-prs
  effect: allow
  tools: ["github.create_pull_request"]
  when:
    - { path: owner, equals: acme }
    - { path: repo, in: [web, docs] }

- id: github-prs-must-be-draft
  effect: require
  tools: ["github.create_pull_request"]
  when:
    - { path: draft, equals: true }
  reason: Agents may open draft pull requests only.
```

If `draft: true` had lived only inside `github-draft-prs`, a call with `draft: false` would not match `github-draft-prs` and would fall through to `defaults.action: confirm` instead of being denied. `mcp-wicket test` prints a note whenever a call reaches the default because an `allow` condition did not match.

See [examples/basic/wicket.yaml](../examples/basic/wicket.yaml) and [examples/basic/wicket.test.yaml](../examples/basic/wicket.test.yaml) for a complete, runnable policy and test suite.

---

## Evaluation precedence

Rule order in `wicket.yaml` never changes a decision, `decidedBy`, `decidingRules`, or `matched`. Precedence is fixed:

| Step | Check                                          | Decision          | `decidingRules`                 |
| ---- | ---------------------------------------------- | ----------------- | ------------------------------- |
| 1    | Any `deny` rule matches                        | `deny`            | All matching `deny` rules       |
| 2    | Any applicable `require` rule is not satisfied | `deny`            | All unsatisfied `require` rules |
| 3    | Any `confirm` rule matches                     | `confirm`         | All matching `confirm` rules    |
| 4    | Any `allow` rule matches                       | `allow`           | All matching `allow` rules      |
| 5    | Otherwise                                      | `defaults.action` | `["default"]`                   |

Key properties:

- Conditions inside a single rule's `when` list are combined with logical AND. To express OR, write another rule.
- `require` applies whenever its `tools` selector matches. It never grants access on its own.
- An exception to a `deny` rule must be expressed in that `deny` rule's `when` conditions. An `allow` rule elsewhere cannot override a `deny`.
- `effect: redact` applies to matching tools' results, progress messages, and upstream JSON-RPC errors. It never changes the access decision.
- `decidingRules` and `matched` are sorted by UTF-16 code units of the rule ID. `decidedBy` is `decidingRules[0]`, and its `reason` is shown to the model.
- When `secrets.input` makes the outcome stricter than the policy rules did, `decidingRules` becomes `["secrets.input"]`. When both ask for confirmation, `secrets.input` joins both `decidingRules` and `confirmRules`. A secret-triggered confirmation disables `allow_session`.
- Tool names in `tools` are matched exactly (including case) with glob wildcards `*` and `?`. Server IDs never contain dots, so canonical tool IDs always take the form `<server>.<tool>`.

---

## Condition paths and uncertainty rules

Each condition specifies a `path` and exactly one operator.

### Path grammar

`path` uses a small, deterministic lookup grammar (own properties only, no JSONPath filters or scripts):

- Simple field: `owner`
- Nested object: `options.force`
- Array index: `files[0].path`
- Array wildcard: `files[*].path`
- Quoted key with special characters: `["odd.key"]`

### Missing and unclear values

Parse failures, wrong types, and exceeded evaluation limits are **unclear**. Character checks depend on the operator. For example, `fs_path` and `url` treat control characters as unclear. The `sql` validator checks for NUL bytes and enforces a byte limit before parsing the query and checking its PostgreSQL AST.

| Situation                                    | `allow`          | `require`            | `deny` and `confirm` |
| -------------------------------------------- | ---------------- | -------------------- | -------------------- |
| Path missing, positive operator              | No match         | Not satisfied (deny) | No match             |
| Path missing, `not_*` operator               | No match         | Not satisfied (deny) | Match                |
| Wrong type, parse failure, or limit exceeded | No match         | Not satisfied (deny) | Match                |
| `optional: true` and path missing            | Condition passes | Condition passes     | Config error         |

`exists` is evaluated directly and does not use this table. An explicit JSON `null` is a present value of type `null` (so `exists: true` matches, and string/number operators treat `null` as a wrong type).

### Wildcards (`[*]`), `optional`, and `allow_empty`

- In `allow` and `require`, every element matched by `[*]` must pass, and there must be at least one element.
- In `deny` and `confirm`, any single matching element triggers the rule.
- An empty array (`[]`) counts as a missing path unless `allow_empty: true` is set.
- A missing leaf on any element follows the "Path missing" rows for that element, which causes `allow` and `require` to fail as a whole.
- `optional: true` applies only when the path before the first `[*]` is absent. It never excuses an empty array or an element missing its leaf.
- `allow_empty: true` is valid only on a path containing `[*]`. When set, an empty array passes in `allow`/`require` and does not match in `deny`/`confirm`.
- `exists` cannot be combined with `[*]` or `optional: true`.

Example for a `require` rule with `path: "files[*].path"`:

| Arguments                                                   | Plain        | `optional: true` | `allow_empty: true` |
| ----------------------------------------------------------- | ------------ | ---------------- | ------------------- |
| `{}`                                                        | Fails (deny) | Passes           | Fails (deny)        |
| `{ "files": [] }`                                           | Fails (deny) | Fails (deny)     | Passes              |
| `{ "files": [{ "path": "/work/site/a" }, { "other": 1 }] }` | Fails (deny) | Fails (deny)     | Fails (deny)        |
| `{ "files": "x" }`                                          | Fails (deny) | Fails (deny)     | Fails (deny)        |

### Case folding and invisible Unicode

For `equals`, `in`, `glob`, and their `not_*` counterparts, `mcp-wicket` also compares a case-folded NFKC form whenever that makes the outcome stricter:

- `deny` and `confirm`: positive operators use folded comparison; `not_*` operators use exact comparison.
- `allow` and `require`: positive operators use exact comparison; `not_*` operators use folded comparison.

`regex` and `not_regex` are never folded automatically (use `(?i)` explicitly when needed). For string inputs, `equals`, `in`, `glob`, `regex`, their `not_*` counterparts, `max_length`, `fs_path`, and `url` treat invisible characters such as zero-width spaces, bidirectional controls, and Unicode tags as unclear. The `sql` validator uses its own [SQL checks](#sql). Prefer allowlists so lookalike characters from other scripts fail closed.

---

## Operators

| Operator               | Valid in                | Meaning                                                                                                                                                       |
| ---------------------- | ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `equals`, `not_equals` | All decision rules      | Exact JSON scalar comparison (`string`, `number`, `boolean`, `null`). `1` and `"1"` differ.                                                                   |
| `in`, `not_in`         | All decision rules      | Membership in a non-empty list of JSON scalars.                                                                                                               |
| `glob`, `not_glob`     | All decision rules      | Full-string glob compiled to RE2. `*` excludes `/`, `**` includes `/`, a leading `**/` may match nothing, `?` matches one non-slash character.                |
| `regex`, `not_regex`   | All decision rules      | RE2 syntax (linear time, no backreferences or lookbehind), matched against the **full string**. Patterns are capped at 1,024 characters and inputs at 64 KiB. |
| `range`                | All decision rules      | Inclusive numeric bounds (`min`, `max`, or both).                                                                                                             |
| `max_length`           | All decision rules      | Maximum length of a string or array (integer `>= 0`).                                                                                                         |
| `exists`               | All decision rules      | `true` or `false`. `null` counts as present.                                                                                                                  |
| `fs_path`              | `allow`, `require` only | Structural filesystem path validator. Config error in `deny` and `confirm`.                                                                                   |
| `url`                  | All decision rules      | Structural URL validator with effect-dependent defaults.                                                                                                      |
| `sql`                  | `allow`, `require` only | Structural PostgreSQL read-only AST validator. Config error in `deny` and `confirm`.                                                                          |

### `fs_path`

```yaml
- id: no-env-files
  effect: require
  tools: ["files.*"]
  when:
    - path: path
      fs_path:
        within: ["/work/site"]
        base: "/work/site"
        exclude_globs: ["**/.env*", "private/**"]
        resolve_symlinks: true
```

| Key                | Required | Default | Meaning                                                                                                                                                                     |
| ------------------ | -------- | ------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `within`           | Yes      | -       | Non-empty list of absolute root directories. The path must equal or sit inside at least one root (checked by path segment, so `/work/site-old` is not inside `/work/site`). |
| `base`             | No       | none    | Absolute directory used to resolve relative input paths. If omitted, any relative path is unclear and fails.                                                                |
| `exclude_globs`    | No       | `[]`    | Relative globs forbidden inside each `within` root. Absolute globs are config errors.                                                                                       |
| `resolve_symlinks` | No       | `true`  | Walk and resolve symlinks segment by segment. Must be explicitly `false` on HTTP servers.                                                                                   |

Behavior and limits:

- **Input checks:** control characters (`0x00`-`0x1F`, `0x7F`, `0x80`-`0x9F`), `..` segments, leading `~`, backslashes, percent-encoded separators/dots, and `file:` URLs are unclear. Empty segments, `.` segments, and trailing slashes are normalized before evaluation.
- **Symlink and dangling-link walk:** `mcp-wicket` walks one segment at a time with `lstat` rather than falling back to parent `realpath`. A dangling symlink `/work/site/out.txt -> /tmp/outside/pwn` resolves to `/tmp/outside/pwn` and fails containment even when the target does not exist. Loops or chains over 40 links and unexpected filesystem errors fail closed.
- **Roots:** when `resolve_symlinks: true`, `within` and `base` are walked at evaluation time (handling macOS `/tmp -> /private/tmp`).
- **Exclusions:** every `exclude_globs` entry is tested (case-folded NFKC) against the normalized input path, every intermediate symlink location, the final resolved path, and every parent directory below the containing root.
- **Whole-server `require` rules:** a `require` rule on `files.*` requiring `path` will also deny tools whose path arguments have different names (such as `source` and `destination` on `files.move_file`). Narrow `tools` to the tools that accept `path` and add a separate `require` rule for the other tools.
- **Limitations:** files can change between the check and the upstream call (TOCTOU), and hard links to excluded files cannot be detected by path. Keep filesystem server root restrictions enabled too.

### `url`

```yaml
- id: docs-fetch-https-only
  effect: require
  tools: ["browser.fetch"]
  when:
    - path: url
      url:
        schemes: [https]
        hosts: ["docs.example.com", "*.docs.example.com"]
        ports: [443]
```

At least one of `schemes`, `hosts`, or `ports` is required. Omitted keys default strictly by rule effect so short `deny` rules never fail open:

| Omitted key | In `allow` and `require`                 | In `deny` and `confirm` |
| ----------- | ---------------------------------------- | ----------------------- |
| `schemes`   | `[https]` only                           | Any scheme              |
| `hosts`     | Any host                                 | Any host                |
| `ports`     | Scheme default port only (`80` or `443`) | Any port                |

Checks performed:

- **Raw checks before WHATWG parsing:** rejects `0x00`-`0x20`, `0x7F`-`0x9F`, backslashes, missing `://`, empty authority, or `@`/`%` inside the authority (`https://@host/`, `https://:@host/`, percent-encoded hostnames).
- **Parsed checks:** `allow`/`require` may list only `http`, `https`, `ws`, `wss`. Trailing dots (including Unicode full stops), non-canonical IPv4 forms (decimal, octal, hex, shortened), and IPv4-embedding IPv6 forms (IPv4-mapped `::ffff:0:0/96`, IPv4-compatible, NAT64 `64:ff9b::/96`, 6to4 `2002::/16`) are unclear.
- **Matching:** IP addresses match only exact listed IPs, never wildcards. `*.docs.example.com` matches one or more subdomain labels and does not match `docs.example.com`. Use `ports: ["*"]` to permit any port.
- **Limitations:** `mcp-wicket` does not resolve DNS or inspect server-side HTTP redirects. Prefer host allowlists in `require` over host denylists.

### `sql`

```yaml
- id: warehouse-read-only
  effect: require
  tools: ["warehouse.query"]
  when:
    - path: sql
      sql:
        dialect: postgres
        mode: read_only
        allow_functions: []
        allow_show: false
        max_bytes: 64KiB
```

| Key               | Default  | Meaning                                                                                                       |
| ----------------- | -------- | ------------------------------------------------------------------------------------------------------------- |
| `dialect`         | required | Must be `postgres`. Other dialects are config errors.                                                         |
| `mode`            | required | Must be `read_only`.                                                                                          |
| `allow_functions` | `[]`     | Extra unqualified PostgreSQL function names to allow (compared case-sensitively against AST names).           |
| `allow_show`      | `false`  | When `true`, allows `SHOW` (`VariableShowStmt`). Off by default because `SHOW` can expose settings and paths. |
| `max_bytes`       | `64KiB`  | Maximum UTF-8 byte length (up to `256KiB`).                                                                   |

How validation works:

1. Rejects non-strings, NUL characters (`U+0000`), and inputs over `max_bytes` before calling the parser.
2. Parses the statement with `libpg-query` (PostgreSQL grammar in WebAssembly) inside a dedicated, replaceable worker thread with a 1-second timeout. Traps, worker exits, timeouts, and syntax errors fail closed.
3. Requires **exactly one** top-level statement: `SelectStmt`, `ExplainStmt` wrapping a `SelectStmt` (only `costs`, `verbose`, and `format` options; `ANALYZE` is always rejected even as `ANALYZE false`), or `VariableShowStmt` if `allow_show: true`.
4. Walks the AST iteratively (max 20,000 nodes, max depth 256) against an explicit **allowlist** of read-only node types, rejecting writes in CTEs, `SELECT INTO`, `COPY`, `CALL`, `DO`, `SET`, transactions, locking clauses (`FOR UPDATE`), and schema-qualified operators.
5. Checks every `FuncCall`, including inside `LATERAL`, `RangeFunction`, and `ROWS FROM`. The schema must be absent or `pg_catalog`. The function name in the AST must match a built-in name or an entry in `allow_functions` exactly, including case. Functions such as `pg_write_file`, `set_config`, `lo_import`, `query_to_xml`, `nextval`, `pg_advisory_lock`, `pg_sleep`, and `pg_terminate_backend` are rejected by default.

**Important database defense in depth:** views, casts, custom operators, and PostgreSQL method-syntax column expressions (`SELECT t.danger FROM tbl t`) can invoke database-side functions not visible in SQL syntax. Always pair `sql` rules with a read-only PostgreSQL role.

---

## Custom result redaction (`effect: redact`)

```yaml
- id: hide-emails
  effect: redact
  tools: ["warehouse.query"]
  patterns:
    - { name: email, regex: '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' }
```

- Uses RE2 search semantics (matches anywhere in strings) across tool result text, `structuredContent` values and keys, embedded resources, resource links, `_meta`, `annotations`, progress messages, and upstream JSON-RPC errors.
- Matches are replaced with `[REDACTED:<name>]`.
- Custom rules remain active with `secrets.results: allow`. This setting disables built-in detectors for results and progress messages. Upstream JSON-RPC errors still use both built-in detectors and matching custom rules.

---

## Complete `wicket.yaml` structure

A JSON Schema is published at `schema/wicket.schema.json` for editor validation and completion.

### Top-level sections and defaults

| Section    | Key                    | Default            | Notes                                                                                                                                  |
| ---------- | ---------------------- | ------------------ | -------------------------------------------------------------------------------------------------------------------------------------- |
| root       | `version`              | required (`1`)     | Format version.                                                                                                                        |
| root       | `unsafe`               | `false`            | Required (`true`) to enable `defaults.action: allow`, `confirm.unavailable: allow`, `lock.required: false`, or `lock.on_change: warn`. |
| `surface`  | `mode`                 | `search`           | `search` or `direct`.                                                                                                                  |
| `surface`  | `expose`               | `[]`               | Canonical tool IDs (`server.tool`) exposed directly alongside meta-tools in `search` mode.                                             |
| `surface`  | `search_limit`         | `8`                | Integer `1` to `20`.                                                                                                                   |
| `defaults` | `action`               | `confirm`          | `deny`, `confirm`, or `allow` (`allow` needs `unsafe: true`).                                                                          |
| `defaults` | `remember`             | `session`          | `none` or `session`.                                                                                                                   |
| `lock`     | `file`                 | `wicket.lock.json` | Lockfile path relative to `wicket.yaml`.                                                                                               |
| `lock`     | `required`             | `true`             | `false` needs `unsafe: true`.                                                                                                          |
| `lock`     | `on_change`            | `block`            | `block` or `warn` (`warn` needs `unsafe: true`).                                                                                       |
| `lock`     | `refresh`              | `10m`              | Background tool-list polling interval.                                                                                                 |
| `confirm`  | `unavailable`          | `deny`             | `deny` or `allow` (`allow` needs `unsafe: true`). `--headless` always forces `deny`.                                                   |
| `confirm`  | `timeout`              | `5m`               | Approval lifetime and signed state TTL.                                                                                                |
| `secrets`  | `input`                | `confirm`          | `deny`, `confirm`, or `allow` when a secret appears in arguments. Arguments are never rewritten.                                       |
| `secrets`  | `results`              | `redact`           | `redact`, `deny`, or `allow` for built-in secret detectors on upstream outputs.                                                        |
| `secrets`  | `entropy`              | `audit`            | `off`, `audit`, or `all`.                                                                                                              |
| `secrets`  | `ignore_env`           | `[]`               | Environment variable names excluded from known-secret registration.                                                                    |
| `audit`    | `arguments`            | `redacted`         | `redacted` or `none`.                                                                                                                  |
| `audit`    | `on_failure`           | `deny`             | `deny` or `continue` if a decision receipt cannot be written.                                                                          |
| `audit`    | `max_file_size`        | `10MiB`            | Rotation size per process log file.                                                                                                    |
| `audit`    | `max_files`            | `10`               | Rotated files retained per process.                                                                                                    |
| `limits`   | `max_argument_bytes`   | `1MiB`             | Maximum JSON argument size.                                                                                                            |
| `limits`   | `max_result_bytes`     | `10MiB`            | Maximum upstream result size.                                                                                                          |
| `limits`   | `max_array_items`      | `10000`            | Per-array item cap in arguments.                                                                                                       |
| `limits`   | `max_object_keys`      | `1000`             | Per-object key cap in arguments.                                                                                                       |
| `limits`   | `max_concurrent_calls` | `16`               | Maximum simultaneous in-flight tool calls.                                                                                             |

### `servers` configuration

Each server ID matches `^[a-z][a-z0-9-]{0,23}$` (`wicket` is reserved):

- `transport: stdio`: `command` (single executable, no shell string), `args` (optional), `env` (optional).
- `transport: http`: `url` (HTTPS required except loopback), `headers` (optional; header names starting with `Mcp-` are errors).
- Common server options: `start` (`lazy` | `eager`, default `lazy`), `required` (`false`), `connect_timeout` (`30s`), `call_timeout` (`5m`), `idle_timeout` (`off` or duration), `summary` (text shown in search/instructions), `allow_unknown_arguments` (`false`).

Environment expansion: `${VAR}` and `${VAR:-default}` expand once (without a shell) in `args`, `env`, `url`, and `headers`. Unset variables without a default fail `serve`, `lock`, and `budget`. Offline commands (`test` and `audit`) validate placeholder syntax strictly without requiring upstream `${VAR}` secrets to be exported in CI.

The configuration loader follows symlinks and requires the target to be a regular file. It rejects files over 1 MiB, duplicate keys, unknown keys, custom YAML tags, merge keys (`<<`), duplicate rule IDs, empty `tools: []`, and empty `when: []` with line and column numbers. The separate test-suite reader rejects symlinks to suite files where `O_NOFOLLOW` is available.

---

## Worked examples

Using [examples/basic/wicket.yaml](../examples/basic/wicket.yaml):

| Call                                                           | Decision  | Why                                                                                |
| -------------------------------------------------------------- | --------- | ---------------------------------------------------------------------------------- |
| `github.get_issue`                                             | `allow`   | Matches `github-reads`.                                                            |
| `github.create_pull_request` (`acme/web`, `draft: true`)       | `allow`   | `github-draft-prs` matches and `github-prs-must-be-draft` is satisfied.            |
| `github.create_pull_request` (`acme/web`, `draft` omitted)     | `deny`    | Missing `draft` fails `require` rule `github-prs-must-be-draft`.                   |
| `github.create_pull_request` (`other/web`, `draft: true`)      | `confirm` | `require` passes, no `allow` matches, falls through to `defaults.action: confirm`. |
| `github.merge_pull_request`                                    | `confirm` | Matches `github-merges-need-approval` (`remember: none`).                          |
| `github.delete_file`                                           | `deny`    | Matches `github-no-delete`.                                                        |
| `warehouse.query` (`SELECT count(*) FROM orders`)              | `allow`   | `count` is in the built-in pure function allowlist.                                |
| `warehouse.query` (`SELECT 1; DROP TABLE users`)               | `deny`    | Multiple statements rejected by `warehouse-read-only`.                             |
| `warehouse.query` (`SELECT 1\0; DROP TABLE users`)             | `deny`    | NUL byte rejected before parsing.                                                  |
| `warehouse.query` (`SELECT pg_catalog.pg_sleep(60)`)           | `deny`    | `pg_sleep` is not on the function allowlist even with `pg_catalog`.                |
| `files.read_file` (`/work/site/index.html`)                    | `allow`   | Both `require` rules pass and `file-access` matches.                               |
| `files.read_file` (`/work/site/../.ssh/id_rsa`)                | `deny`    | `..` segment is unclear to `fs_path`.                                              |
| `files.read_file` (`/work/site/.env.local`)                    | `deny`    | Excluded by `no-env-files`.                                                        |
| `files.read_file` (`/work/site/readme.txt` -> `.env`)          | `deny`    | Resolved symlink target matches `**/.env*`.                                        |
| `files.read_file` (`/work/site/out.txt` -> `/tmp/outside/pwn`) | `deny`    | Dangling symlink resolves outside `/work/site`.                                    |
| `files.write_file` (`/work/site/index.html`)                   | `confirm` | `no-env-files` passes, no `allow` rule matches, reaches default.                   |
| `files.move_file` (`source`, `destination`)                    | `deny`    | Missing `path` fails server-wide `require` rule `no-env-files`.                    |
| `browser.fetch` (`https://api.docs.example.com/guide`)         | `allow`   | Matches `docs-fetch-allow` and satisfies `docs-fetch-https-only`.                  |
| `browser.fetch` (`http://169.254.169.254/...`)                 | `deny`    | Matches `block-metadata-address` (and fails `docs-fetch-https-only`).              |

---

## Offline policy testing in CI (`mcp-wicket test`)

`mcp-wicket test` evaluates policies offline with zero network calls, zero upstream servers, zero model calls, and no upstream `${VAR}` secrets exported.

### Running a suite in CI

From the repository root after [building from source](../README.md#quickstart), run the example suite.

```bash
node dist/bin.js test \
  --config examples/basic/wicket.yaml \
  --suite examples/basic/wicket.test.yaml \
  --require-coverage
```

Flags:

- `--suite <path>`: run a YAML test suite (`version: 1`, optional `symlinks` virtual map, `cases` list).
- `--require-coverage` requires `--suite` and exits `1` if any rule has no matching case. With a usable lockfile, it also exits `1` if any tool selector matches no pinned tools. Without one, selector checks are skipped. A match on a `redact` rule covers its selector only. It does not test the resulting redaction.
- `--require-schemas`: exit `1` if any case had its input schema check skipped because the local verified cache did not contain that tool's schema.
- `--json`: emit machine-readable JSON with `schemaVersion: 1`.
- `--tool <server.tool> --args '<json>'` (or `--args @call.json`) prints a single-call trace. A successful evaluation exits `0` for `allow`, `confirm`, or `deny`, unless `--require-schemas` fails because the schema check was skipped (exit `1`). Use `--json` and read `decision` to check the offline policy outcome (the live pipeline separately applies `secrets.input`).

### Virtual symlinks in `tests.yaml`

Add a top-level `symlinks` map to test `fs_path` symlink and dangling-link rules portably without creating symlinks on disk:

```yaml
version: 1
symlinks:
  /work/site/readme.txt: /work/site/.env
  /work/site/out.txt: /tmp/outside/pwn
cases:
  - name: symlink pointing to .env is denied
    tool: files.read_file
    args: { path: /work/site/readme.txt }
    expect: { decision: deny, rules: [no-env-files] }
```

When `symlinks` is present, `mcp-wicket test` resolves paths exclusively against that map and treats every other path as a regular entry. `expect.rule` asserts that the named rule is in `decidingRules`; `expect.rules` asserts the exact sorted `decidingRules` list.

`mcp-wicket audit` also runs offline without requiring upstream `${VAR}` environment variables to be exported.
