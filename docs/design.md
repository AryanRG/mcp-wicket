# mcp-wicket: v0.1 Architecture and Design Specification

| | |
| --- | --- |
| Status | Revised after an independent audit on 2026-12-24 (Appendix C). The defaults in section 9.2 apply unless the maintainer overrides them before M0. |
| Target release | v0.1.0 |
| Repository | `AryanRG/mcp-wicket` |
| npm package | `mcp-wicket` (the registry returned 404 for this name on 2026-12-24, so it was unclaimed) |
| License | Apache-2.0 |
| Protocol baseline | MCP revision `2026-07-28`, plus `2025-11-25` and earlier handshake-based revisions |
| External facts checked | 2026-12-24 (sources in Appendix B) |

The words MUST, SHOULD and MAY are normative. Items marked **Spike** rest on third-party behavior that must be proven in milestone M0 before other code depends on them.

## Contents

1. [Executive summary and positioning](#1-executive-summary-and-positioning)
2. [Language and runtime decision](#2-language-and-runtime-decision)
3. [Scope discipline](#3-scope-discipline)
4. [CLI and config UX](#4-cli-and-config-ux)
5. [Protocol and progressive discovery](#5-protocol-and-progressive-discovery)
6. [Policy engine, security and threat model](#6-policy-engine-security-and-threat-model)
7. [Repository and module layout](#7-repository-and-module-layout)
8. [Verification, CI and cloud-agent workflow](#8-verification-ci-and-cloud-agent-workflow)
9. [Decisions](#9-decisions)

---

## 1. Executive summary and positioning

### 1.1 What it is

`mcp-wicket` is a local proxy between one MCP client and any number of upstream MCP servers. It does two jobs:

1. **Policy.** Every tool call is checked against a version-controlled `wicket.yaml`, including its arguments, before it reaches a server. The result is allow, deny, or ask the user. Each decision leaves a secret-scrubbed receipt.
2. **Context budget.** Upstream tools can sit behind four small meta-tools, so the model loads a tool's schema only when it needs it.

A wicket is a small gate within a larger one. Traffic goes through it one item at a time, and someone can check it.

### 1.2 The problem

**Permissions stop at the tool name.** Clients can usually allow, block or prompt for a tool. Few can express "this query tool, but only for a single read-only statement" or "create pull requests, but only in these repositories and only as drafts". Users choose between approving everything and answering prompts until they stop reading them.

**Tool definitions change after approval.** A server can ship a harmless description, get approved, and later replace it with one that carries instructions to the model. Many setups never notice.

**Schemas consume context.** Without deferral, every connected server puts all its tool definitions into the model's context. The MCP client best-practices guide recommends progressive discovery once definitions occupy a meaningful share of the window (it suggests a threshold of 1% to 5%).

### 1.3 The market has moved, and the design reflects it

Context reduction alone is not a durable reason to exist:

- **Claude Code** enables MCP tool search by default. Only tool names and server instructions load at session start.
- **Cursor** describes dynamic discovery of MCP tools and reports a 46.9% reduction in total agent tokens for runs that called an MCP tool.
- **Codex** is reported to use MCP tool search by default when the model supports it.

Native deferral still has gaps. It varies by model, provider and client. It does not give a team one policy that works across clients. It does not check arguments or pin definitions.

There are also direct open-source neighbors:

| Category | Example | What it already does | What `mcp-wicket` does differently |
| --- | --- | --- | --- |
| Lazy loaders | `mcp-tool-search` | Search, describe and call meta-tools | Adds argument policy, definition pinning, receipts and policy tests |
| Policy proxies | `mcpwall` | Pinning, argument rules, approvals, audit | Focuses on offline policy tests, structural SQL checks, a budget report and npm install |
| Closest overlap | `mcp-policyproxy` (Rust) | Policy, lockfile, lazy loading, redaction, audit | Focuses on policy as tested code, structural validators and `npx` adoption |

The README MUST NOT claim that nobody else combines these features. The comparison above comes from public READMEs, not from testing those projects.

**The position:** *unit-tested permissions for MCP tools, with context savings where your client does not already provide them.*

Three things must be excellent for that position to hold:

1. **Policy as tested code.** `mcp-wicket test` runs offline and deterministically, reports which rules no test exercises, and works as a CI gate.
2. **Structural checks instead of keyword filters.** SQL is parsed by the real PostgreSQL grammar. Paths and URLs are parsed and normalized. A regex that searches for `DROP` is not a security control.
3. **Honest measurement.** `mcp-wicket budget` shows savings against both eager loading and native deferral, including when the saving is small or negative.

### 1.4 README pitch

> # mcp-wicket
>
> **Unit-tested permissions for your MCP tools.**
>
> Your agent can read the production database. Can it run `DELETE`? It can open pull requests. In which repositories?
>
> `mcp-wicket` is a local proxy that checks the arguments of every MCP tool call against a YAML policy you can review, version and test.
>
> ```yaml
> - id: warehouse-read-only
>   effect: require
>   tools: ["warehouse.query"]
>   when:
>     - { path: sql, sql: { dialect: postgres, mode: read_only } }
> ```
>
> - **Argument rules:** SQL, paths, URLs, globs and safe regex.
> - **Rug-pull protection:** changed tool definitions are blocked until you approve the diff.
> - **Policy tests:** run them in CI with no servers and no model.
> - **Smaller tool surface:** put every server behind four meta-tools when your client loads schemas eagerly.
> - **Receipts:** a local, secret-scrubbed log of every decision.
>
> ```bash
> npx mcp-wicket init --from cursor --write
> npx mcp-wicket lock
> npx mcp-wicket budget
> ```
>
> No account, no telemetry, no model calls.
>
> `mcp-wicket` controls calls that pass through it. It is not a sandbox: an agent with a shell can go around it.

The final sentence stays near the top of the README. Any savings figure in the README MUST come from a reproducible fixture in the repository, with the tokenizer named.

---

## 2. Language and runtime decision

### 2.1 Comparison

| Criterion | TypeScript on Node | Rust binary |
| --- | --- | --- |
| Install | `npx mcp-wicket`; many MCP users already have Node | Binary download, package manager or build |
| Protocol | Official SDK v2 implements `2026-07-28` and serves both protocol eras | Official SDK exists; more integration work is ours |
| Startup and memory | Slower and heavier | Better |
| Supply chain | npm dependency tree is a real risk for a security tool | Smaller runtime surface |
| SQL parsing | PostgreSQL grammar available as WebAssembly | PostgreSQL grammar available through bindings |
| Contributor pool | Large overlap with MCP server authors | Smaller overlap |
| Differentiation | Closest full-overlap project found is not on npm | Closest full-overlap project found is already Rust |

### 2.2 Decision

**TypeScript, ESM only, Node `>=22.12`.** Adoption and protocol velocity matter most in v0.1. Tool calls are normally dominated by upstream I/O, so proxy CPU time is unlikely to be the limiting factor.

Two changes from the obvious starting assumptions:

- **Node 20 is not supported.** It reached end of life on 2026-04-30. CI covers Node 22, 24 and 26.
- **The SDK is v2, not `@modelcontextprotocol/sdk`.** That package is now the v1 line. New work uses `@modelcontextprotocol/server`, `@modelcontextprotocol/client` and `@modelcontextprotocol/node`.

A Rust rewrite is reconsidered only if measurements show that Node startup or memory is a leading reason people stop using the tool.

### 2.3 Dependencies

Versions are those published on 2026-12-24. Runtime dependencies are pinned exactly.

| Package | Version | Purpose |
| --- | --- | --- |
| `@modelcontextprotocol/server` | 2.6.0 | Client-facing server, stdio entry, request-state codec |
| `@modelcontextprotocol/client` | 2.6.0 | Upstream connections |
| `@modelcontextprotocol/node` | 2.1.3 | Node HTTP adapter |
| `ajv` | 8.20.0 | JSON Schema validation with a replaceable regex engine |
| `re2js` | 2.13.0 | Linear-time regex for policy rules, globs and upstream schema patterns |
| `libpg-query` | 18.3.0 | PostgreSQL parser compiled to WebAssembly |
| `minisearch` | 7.3.0 | Local BM25-style and fuzzy search |
| `yaml` | 2.9.1 | Config parsing with source positions |
| `smol-toml` | 1.9.1 | Reading Codex config |
| `zod` | 4.6.7 | Validation of our own config |
| `commander` | 15.1.0 | CLI parsing |

Development dependencies: `typescript`, `vitest` 5, `fast-check`, `eslint`, `prettier`, `tsdown` and `gpt-tokenizer`.

Rules:

- `gpt-tokenizer` unpacks to about 28 MB. The build bundles only its `o200k_base` encoder into a lazily loaded chunk and retains its license notice. Users do not install the package.
- `libpg-query` and the tokenizer load only when needed.
- No runtime dependency may have an install script. `npm run check:deps` enforces this by looking only at the lifecycle hooks `preinstall`, `install`, `postinstall` and `prepare`, and at `hasInstallScript` in `package-lock.json`. It must not match on substrings: `yaml` has a harmless script named `docs:install`.
- The build needs a newer Node than the runtime does, because `tsdown` requires 22.18, 24.11 or 26. `CONTRIBUTING.md` states this build floor. The published package keeps `>=22.12`.
- Adding a runtime dependency requires a written reason in the pull request.

---

## 3. Scope discipline

### 3.1 In v0.1

| Area | Included |
| --- | --- |
| Client-facing transports | stdio; Streamable HTTP on loopback only |
| Upstream transports | stdio; Streamable HTTP with static or environment-derived headers |
| MCP features | Tools, progress, cancellation, tool-list changes (delivery depends on era and transport, section 5.9) |
| Surfaces | `search` (meta-tools) and `direct` (namespaced pass-through) |
| Policy | `allow`, `deny`, `confirm`, `require`, `redact` |
| Validators | JSON Schema, scalar comparisons, glob, RE2 regex, path, URL, PostgreSQL read-only |
| Integrity | Lockfile, drift blocking, reviewable diff |
| Receipts | Local JSONL with redaction and rotation |
| Commands | `serve`, `init`, `lock`, `test`, `budget`, `audit` |
| Platforms | Linux and macOS supported |

`lock` is a sixth command beyond the five originally planned. Creating and approving pins is a security decision, so it must not be a side effect of another command.

### 3.2 Deferred to v0.2 or later

| Feature | Why it waits |
| --- | --- |
| Interactive OAuth to upstream servers | Needs secure token storage, browser flows and issuer binding. **This is the largest v0.1 adoption limit** and the first v0.2 milestone. v0.1 detects the case and explains it (section 5.7). |
| Resources and prompts | Each is a separate injection and policy surface |
| Relaying upstream elicitation | Must be clearly distinguished from wicket's own approvals |
| Windows support | Process trees, path rules and ACLs need their own design |
| SQL dialects other than PostgreSQL | Each needs a trustworthy parser |
| Session taint tracking | Useful, but needs data classification and good defaults |
| Hash-chained or signed receipts | Meaningful only with an external anchor or key |
| Config hot reload | Lets an agent with file access loosen its own policy mid-session |
| MCP tasks and apps extensions | Not needed for the core promise |

### 3.3 Non-goals

- Sandboxing upstream processes.
- Controlling a client's built-in shell, editor or web tools.
- Detecting prompt injection with a model.
- Hosted gateways, multi-tenant deployments, or a web dashboard.
- Telemetry of any kind.

---

## 4. CLI and config UX

### 4.1 Conventions

- Default config is `./wicket.yaml`. Every command accepts `--config <path>`.
- For `serve --transport stdio`, stdout carries MCP messages only. All diagnostics go to stderr.
- Other commands print results to stdout and diagnostics to stderr.
- `--json` output has a top-level `schemaVersion`. Fields may be added within a major version, not removed.
- Color is disabled when output is not a TTY or `NO_COLOR` is set.
- No command contacts any host except configured upstream servers.

### 4.2 Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success. For stdio serving, includes normal client disconnect. |
| 1 | A check failed: a policy test, `lock --check`, or a budget threshold |
| 2 | Invalid usage or configuration |
| 3 | A required upstream could not be reached, needs a login wicket does not support, or did not speak MCP |
| 4 | The lockfile is missing, invalid, or was made for different server settings |
| 70 | Internal error, or a command that is still an M0 stub |
| 130, 143 | Interrupted by SIGINT or SIGTERM |

A failing upstream does not stop `serve`, unless it has `required: true`. The other servers stay available.

### 4.3 `serve`

```text
mcp-wicket serve [--config wicket.yaml]
                 [--transport stdio|http]      default: stdio
                 [--surface search|direct]     overrides config
                 [--port 7717]                 HTTP only
                 [--headless]                  confirm always denies
                 [--log-level error|warn|info|debug]
```

- `--headless` can only make behavior stricter.
- HTTP binds to `127.0.0.1`. v0.1 has no option for another address.
- HTTP requires a bearer token of at least 32 characters in `WICKET_HTTP_TOKEN`. There is no unauthenticated mode and no command-line token flag, because arguments are visible in process lists.
- Config and lockfile are read once at startup.

A stdio client entry:

```json
{
  "mcpServers": {
    "wicket": {
      "command": "npx",
      "args": ["-y", "mcp-wicket@0.1.0", "serve", "--config", "/absolute/path/to/wicket.yaml"],
      "env": { "GITHUB_TOKEN": "..." }
    }
  }
}
```

Generated entries pin an exact version. Using an unpinned package to enforce pinning would undermine the point.

### 4.4 `init`

```text
mcp-wicket init --from claude|cursor|codex|json
                [--input <path>]        required for json; overrides discovery otherwise
                [--output <path> | --config <path>]  default wicket.yaml
                [--write]               write wicket.yaml
                [--install]             also update the client config; implies --write
                [--force]               replace an existing wicket.yaml, after backup
                [--surface search|direct]
mcp-wicket init --restore <backup-file>
```

Without `--write` or `--install`, `init` is a dry run. It prints the proposed file and changes nothing. It never starts or contacts a server.

**Sources**

| Source | Read from |
| --- | --- |
| `claude` | `.mcp.json`, then local and user entries in `~/.claude.json` |
| `cursor` | `.cursor/mcp.json`, then `~/.cursor/mcp.json` |
| `codex` | `~/.codex/config.toml`, `mcp_servers` tables |
| `json` | Any file with a top-level `mcpServers` or `servers` object |

Duplicate names follow the client's own precedence, and the output lists what was shadowed.

**Secret handling.** The generated YAML never contains a literal secret:

1. Existing `${VAR}` references are preserved.
2. Every literal `env` and header value becomes a `${NAME}` reference, because deciding which literals are harmless is unreliable.
3. When `--install` edits a client file, only values already in that file move into the `env` block of its wicket entry.
4. `init` lists the variable names to set and never prints values. Standalone `lock` and `budget` commands need all these variables in the shell, including those in the client entry.
5. Literals that look like credentials in `args` or URLs are replaced the same way and flagged.
6. If two servers use the same variable name with different values, the names are prefixed with the server ID.

**Installation**

- `--install` edits standalone JSON files from Claude, Cursor and `--from json`. An existing `wicket` entry in the target stops installation before either file is written, even with `--force`.
- Legacy SSE entries stay in the client. Wicket warns that calls to these servers remain outside its control.
- For `~/.claude.json` and Codex TOML, it prints exact manual steps. The first is a live application state file, and the second may contain comments that a rewrite would lose.
- Before editing, it creates a mode `0600` backup next to the original, checks that the file has not changed since it was read, writes a temporary file, and renames it into place. Backup and temporary files are opened with `O_CREAT | O_EXCL | O_NOFOLLOW`, and a target that is itself a symlink is refused, so an untrusted repository cannot redirect the write.
- It removes imported servers from the edited file. Leaving them would let the client bypass wicket. It also warns about the same servers in other scopes.
- `--restore` refuses to overwrite later edits unless `--force` is given.

**Generated defaults**

- `defaults.action: confirm` and `lock.required: true`.
- `surface: direct` for `claude`, `cursor` and `codex`, because those clients can defer tools natively and direct tools keep their real names, schemas and client-side permissions.
- `surface: search` for `json`.
- No active `allow` rules. Commented examples show how to add them.

**Notes printed by `init`.** These go to stderr, and the second also appears as a comment above `defaults` in the generated file:

```text
note: surface "direct" was chosen because this client can defer MCP tools itself.
      Run "mcp-wicket budget" to see whether "search" would save tokens for you.
note: calls that match no rule ask for approval. If your client does not support
      MCP form elicitation, those calls are DENIED until you add allow rules.
note: server "example" uses HTTP without a static credential. If it needs an
      interactive OAuth login, wicket v0.1 cannot connect to it (planned for v0.2).
```

The first note appears only when `direct` was generated. The third appears once per imported HTTP server that has no `Authorization` header or that carries OAuth settings in the client config. It is based on the config alone, since `init` never contacts a server.

### 4.5 `lock`

```text
mcp-wicket lock [--config wicket.yaml]
                [--check]                       exit 1 on drift, leave the lockfile unchanged
                [--accept <server|server.tool>]  approve specific changes; repeatable
                [--yes]                         approve everything shown; required without a TTY
                [--json]
```

This starts or contacts upstream servers, lists all pages of tools, and shows a readable diff. Starting a stdio server runs third-party code, so the command prints each command line first.

The first lock is trust on first use. The output says so and highlights hidden Unicode, very long descriptions, invalid names and every `x-mcp-header` annotation, because such an annotation copies an argument into an HTTP header.

An approved first lock with no configured servers creates an empty lockfile. For each stdio server, `lock` runs the protocol-era probe from section 5.2 in a separate short-lived child process. Successful probes can refresh the local protocol-era cache even with `--check`.

If an HTTP server answers `401` or an `insufficient_scope` challenge, `lock` prints the message in section 5.7 and exits 3. It does not write a partial entry for that server.

After a successful first lock, `lock` may print commented `allow` rules for tools that declare `readOnlyHint`. It never enables them, because the hint comes from the server.

### 4.6 `test`

```text
mcp-wicket test [--config wicket.yaml] --suite tests.yaml
                [--require-coverage] [--require-schemas] [--json]
mcp-wicket test [--config wicket.yaml] --tool github.create_pull_request
                --args '{"owner":"acme"}' | --args @call.json
```

- It uses no network, starts no servers and calls no model.
- It uses the same evaluator as `serve`.
- Both suite cases and `--tool` require canonical IDs such as `github.get_issue`. An invalid suite ID is reported at its YAML location before evaluation.
- Schemas come from the verified local catalog cache. If they are unavailable, the result says `schema: skipped`. `--require-schemas` turns that into a failure.
- A single call prints a trace. It exits 0 when evaluation succeeds, whatever the decision.
- `expect.rule` passes when that rule is one of the deciding rules (section 6.4). `expect.rules` compares the complete sorted list. Neither depends on the order of rules in the YAML file.
- `--require-coverage` fails when any rule was not matched by at least one case.
- Path checks that depend on symlinks use the real filesystem. A suite may declare virtual links with a top-level `symlinks` map (link path to target). When the map is present, the resolver uses only that map and treats every other path as a plain entry, so the suite is portable and tests the same config that `serve` uses.

```yaml
version: 1
symlinks:
  /work/site/readme.txt: /work/site/.env
cases:
  - name: draft PR in an approved repository is allowed
    tool: github.create_pull_request
    args: { owner: acme, repo: web, title: Fix typo, head: fix, base: main, draft: true }
    expect: { decision: allow, rule: github-draft-prs }

  - name: ready PR is blocked
    tool: github.create_pull_request
    args: { owner: acme, repo: web, title: Fix typo, head: fix, base: main, draft: false }
    expect: { decision: deny, rule: github-prs-must-be-draft }

  - name: a write hidden in a CTE is blocked
    tool: warehouse.query
    args: { sql: "WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d" }
    expect: { decision: deny, rule: warehouse-read-only }

  - name: a NUL byte cannot hide a second statement
    tool: warehouse.query
    args: { sql: "SELECT 1\0; DROP TABLE users" }
    expect: { decision: deny, rule: warehouse-read-only }

  - name: a symlink to an env file is blocked
    tool: files.read_file
    args: { path: /work/site/readme.txt }
    expect: { decision: deny, rules: [no-env-files] }
```

Example trace:

```text
DENY  warehouse.query
  schema                 valid
  warehouse-read-only    require   FAILED   sql: contains DeleteStmt
  warehouse-queries      allow     matched
  deciding rules         warehouse-read-only
  decision               deny (require beats allow)
```

### 4.7 `budget`

```text
mcp-wicket budget [--config wicket.yaml] [--calls 3]
                  [--by-tool] [--fail-over <tokens>] [--json]
```

It connects to configured servers, serializes what each surface would send, and counts tokens. The layout below is **illustrative, not a measurement**:

```text
Tool-definition cost, o200k_base tokens (other models tokenize differently)

SERVER        TOOLS   EAGER
github           41   9,800
warehouse         6   1,100
browser          22   4,300
TOTAL            69  15,200

HOW TOOLS LOAD                   AT START   AFTER 3 TOOL LOOKUPS
All schemas up front               15,200                 15,200
Client-native deferral (est.)         600                  1,350
mcp-wicket, search surface            700                  1,900

If your client already defers tools, prefer "surface: direct".
```

Rules:

- Eager cost is the compact JSON of `name`, `description` and `inputSchema`. Provider-specific wrappers are not visible to a proxy, and the output says so.
- The lookup column adds search responses and schema responses for N median-size tools. It never hides that discovery itself costs tokens.
- Native deferral is an estimate from names and server instructions, and is labeled as one.
- `--fail-over` applies to the start cost of the configured surface.
- If wicket would cost more than the alternative, the output says so plainly.

### 4.8 `audit`

```text
mcp-wicket audit [--config wicket.yaml] [--tail] [--denied]
                 [--tool <glob>] [--since <duration|ISO time>] [--limit 50] [--json]
```

It merges receipts from all wicket processes for this config, ordered by time. With `--tail`, `--limit` applies only to the initial history. The reader keeps partial lines until the next newline and reads new files from the beginning. `--denied` includes refusals due to rules, schema, lockfile or confirmation. An unavailable prompt counts only when the call was refused. Terminal control characters are escaped in human-readable output. A malformed line is counted and skipped.

### 4.9 `wicket.yaml`

```yaml
version: 1

surface:
  mode: search                # search | direct
  expose: [github.get_issue]  # extra tools listed directly in search mode
  search_limit: 8             # 1 to 20

servers:
  github:
    transport: http
    url: https://mcp.example.com/github
    headers:
      Authorization: "Bearer ${GITHUB_TOKEN}"
    summary: Issues and pull requests

  warehouse:
    transport: stdio
    command: npx
    args: ["-y", "example-postgres-mcp@1.4.2"]
    env:
      DATABASE_URL: "${WAREHOUSE_READONLY_URL}"
    start: lazy               # lazy | eager
    required: false
    connect_timeout: 30s
    call_timeout: 5m
    idle_timeout: off         # opt in only for servers without session state
    summary: Analytics database

  files:
    transport: stdio
    command: npx
    args: ["-y", "example-filesystem-mcp@2.1.0", "/work/site"]

defaults:
  action: confirm             # deny | confirm | allow
  remember: session           # none | session

lock:
  file: wicket.lock.json
  required: true
  on_change: block            # block | warn
  refresh: 10m

confirm:
  unavailable: deny           # deny | allow; allow requires unsafe: true
  timeout: 5m

secrets:
  input: confirm              # deny | confirm | allow
  results: redact             # redact | deny | allow
  entropy: audit              # off | audit | all
  ignore_env: []              # variable names that are not secrets, e.g. [REGION]

audit:
  arguments: redacted         # redacted | none
  on_failure: deny            # deny | continue
  max_file_size: 10MiB
  max_files: 10

limits:
  max_argument_bytes: 1MiB
  max_result_bytes: 10MiB
  max_array_items: 10000      # per array, in arguments
  max_object_keys: 1000       # per object, in arguments
  max_concurrent_calls: 16

rules:
  - id: github-reads
    effect: allow
    tools: ["github.get_*", "github.list_*", "github.search_*"]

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

  - id: github-no-delete
    effect: deny
    tools: ["github.delete_*"]
    reason: Deletions are done by people.

  - id: warehouse-queries
    effect: allow
    tools: ["warehouse.query"]

  - id: warehouse-read-only
    effect: require
    tools: ["warehouse.query"]
    when:
      - path: sql
        sql: { dialect: postgres, mode: read_only, max_bytes: 64KiB }
    reason: Only single read-only statements are allowed.

  - id: file-access
    effect: allow
    tools: ["files.read_file", "files.list_directory"]

  - id: files-stay-in-site
    effect: require
    tools: ["files.read_file", "files.list_directory"]
    when:
      - path: path
        fs_path: { within: ["/work/site"], resolve_symlinks: true }
    reason: File access is limited to the site directory.

  - id: no-env-files
    effect: require           # not deny: see the note on path rules below
    tools: ["files.*"]
    when:
      - path: path
        fs_path:
          within: ["/work/site"]
          exclude_globs: ["**/.env*"]
          resolve_symlinks: true
    reason: Environment files are never read or written.

  - id: hide-emails
    effect: redact
    tools: ["warehouse.query"]
    patterns:
      - { name: email, regex: '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' }
```

**Path rules.** `no-env-files` must not be written as a `deny` rule with a raw `glob`. A raw glob sees only the text of the argument, so a link named `readme.txt` that points to `.env` would pass. `fs_path` checks the resolved path. Because this rule is a `require` on `files.*`, every tool of that server must send a checkable `path`. A tool with other path arguments, such as `source` and `destination`, is denied until you narrow `no-env-files.tools` to the tools that accept `path` and add a separate `require` rule for that tool's arguments. That is intended.

Validation rules:

- Unknown keys, duplicate YAML keys, custom tags, YAML merge keys and duplicate rule IDs are errors with line and column.
- Alias expansion is capped. Files over 1 MiB are rejected.
- Server IDs match `^[a-z][a-z0-9-]{0,23}$`, so they never contain a dot or underscore.
- `${VAR}` and `${VAR:-default}` are expanded only in `args`, `env`, `url` and `headers`. An unset variable without a default is an error. Expansion happens once and does not involve a shell.
- `command` is a single executable. Shell strings are not supported.
- Upstream `url` must use HTTPS, except for loopback addresses.
- A tool selector that matches nothing in the lockfile is a warning in `serve` and an error in `test --require-coverage`. This catches typos such as `github.delete-*`.
- Rule IDs match `^[a-z][a-z0-9-]{0,63}$`. `default` is reserved.
- `tools: []` and `when: []` are errors. An unconditional rule omits `when`, so a half-edited file cannot turn into a blanket rule.
- `fs_path` and `sql` are errors in `deny` and `confirm` rules. The message shows the equivalent `require` rule.
- `fs_path` on a tool selector that matches an HTTP server requires an explicit `resolve_symlinks: false`, because wicket cannot inspect a remote filesystem.
- Configured header names that start with `Mcp-` are errors. The protocol owns that prefix.
- `defaults.action: allow`, `confirm.unavailable: allow`, `lock.required: false` and `lock.on_change: warn` each need a top-level `unsafe: true`. Startup prints a warning for each.
- A JSON Schema for the file is published in the package for editor completion.

---

## 5. Protocol and progressive discovery

### 5.1 Overview

```text
 MCP client
     |  stdio, or loopback Streamable HTTP
     v
+--------------------------- mcp-wicket ---------------------------+
| Client-facing server                                             |
|   tools/list -> surface builder <- catalog <- lockfile check     |
|   tools/call -> name resolver                                    |
|                     |                                            |
|                     v                                            |
|   CALL PIPELINE (the only path to an upstream tool)              |
|   limits > copy > resolve > pin > schema > secrets > policy      |
|     > live pin > confirm > receipt > forward > redact > receipt  |
|                     |                                            |
| Upstream manager: lazy start, health, timeouts, shutdown         |
+------------------------------------------------------------------+
     |                        |                        |
  stdio server           stdio server           HTTP server
```

**Core invariant:** only the call pipeline may invoke an upstream tool. Direct tools, exposed tools and `wicket_call` all enter at the same function with the same input type. A lint rule restricts imports of the upstream caller to the pipeline module.

### 5.2 Protocol eras

Revision `2026-07-28` removed the `initialize` handshake and protocol-level sessions. Each request carries its version and client capabilities in `_meta`. Server requests for user input became multi round-trip results with `resultType: "input_required"`. Earlier revisions use a handshake and server-initiated requests. The SDK names these eras `modern` and `legacy`.

| Connection | v0.1 behavior |
| --- | --- |
| Client over stdio | `serveStdio` with `legacy: 'serve'`; both eras |
| Client over HTTP | `createMcpHandler` with `legacy: 'stateless'`; both eras |
| Upstream stdio | Era found by wicket's own disposable-child probe, cached, then supplied through the SDK's `prior` option |
| Upstream HTTP | `versionNegotiation: { mode: 'auto' }`, with a cached result supplied through `prior` |

**Why stdio needs its own probe.** With `mode: 'auto'`, the SDK sends `server/discover` before anything else. Some stdio servers, including those built on the official Rust SDK, exit on any request that arrives before `initialize`. The SDK protects against this by probing a short-lived sibling process, but only when the transport is exactly `StdioClientTransport`. Subclasses, wrappers and custom transports are probed **in place**: if the server exits, `connect()` rejects with `EraNegotiationFailed`. Wicket needs a custom transport to stop whole process groups (section 5.7), so it MUST NOT use `mode: 'auto'` on a session connection.

Using the SDK class only for the probe was rejected too. Its sibling cleanup signals the direct child and not the process group, so a server started through `npx` could leave a process behind.

**The stdio era probe** (`upstream/era-probe.ts`):

1. Start a probe child with wicket's stdio transport, using the same command and environment as a session. A spawn failure is a connection error and says nothing about the era.
2. Connect a throwaway SDK `Client` to it with `versionNegotiation: { mode: 'auto', probe: { timeoutMs: 5000 } }`. The probe is in place here, which is safe because this child is disposable.
3. Classify the outcome:

| Outcome | Verdict |
| --- | --- |
| Connected, and `getDiscoverResult()` returns a value | `{ kind: 'modern', discover }` |
| Connected without a discover result: the server returned an error or stayed silent, and the SDK fell back | Provisional `{ kind: 'legacy' }` |
| The child started and then closed its pipes during the probe | Provisional `{ kind: 'legacy' }` |
| Anything else | Error, no verdict |

4. Stop the probe child's whole process group and wait for it. Do this on every path, including cancellation.
5. Start a **fresh** session child and connect with `{ prior: verdict }`.
6. Cache the verdict only after that session connects. A legacy verdict is therefore confirmed by a real `initialize` handshake, and a server that simply crashes is never recorded as legacy.

The custom transport MUST expose `pid` and `stderr` accessors. The SDK recognizes a stdio transport by those two properties. Without them it applies the HTTP rules, where a silent server is an error and not a legacy server.

**When it runs.** `lock` and `lock --check` always probe. `serve` probes only if it has no cached verdict, for example after a fresh clone, because the lockfile is committed but the era cache is local. A cached legacy verdict is stale after 24 hours, since an upgraded server can still answer the old handshake and hide the change. `serve` keeps using a stale legacy verdict and reports it. A stale modern verdict fails at the first request. If the server rejects the protocol version before any tool call was sent, wicket probes once more and reconnects.

HTTP verdicts are cached under the launch hash plus a keyed HMAC of the configured credentials, because the SDK documents that a discover result belongs to one authorization context.

**Server factories.** `serveStdio` can call its factory twice, once for a probe instance that it then discards and once for the real one. `createMcpHandler` calls its factory for every HTTP request. The factory MUST be cheap and free of side effects. It creates only a `Server` and binds handlers to singletons that are built once at startup: `UpstreamManager`, `Catalog`, `PolicyEngine`, `CallPipeline`, `AuditWriter`, `SessionApprovals` and the request-state codec. Closing a server instance MUST NOT close any singleton, because the SDK also closes the discarded probe instance.

The client-facing side uses the SDK's low-level `Server` class because wicket owns tool dispatch and passes through raw JSON Schemas.

### 5.3 Names

| Form | Example | Used in |
| --- | --- | --- |
| Canonical ID | `github.create_issue` | Config, lockfile, receipts, `wicket_*` arguments |
| Exposed name | `github__create_issue` | `tools/list` in direct mode, and for `expose` entries |

- The canonical ID is split at the first dot. Server IDs cannot contain dots, while tool names may.
- Upstream tool names must match `^[A-Za-z0-9_.-]{1,128}$`. Others are quarantined and reported, never repaired.
- Exposed names replace dots with `_` and are limited to 50 characters, which leaves room for client prefixes under common 64-character limits.
- Collisions are computed over the sorted canonical IDs in the lockfile. A new upstream tool is not in the lockfile, so it cannot change the exposed name of an approved tool and break a client's per-tool settings.
- If a name was changed, shortened or would collide, it becomes the first 41 characters, `_`, and 8 hex characters of the canonical ID's SHA-256.
- Exposed names are resolved with an exact lookup in a prebuilt map. The resolver never parses, trims, lowercases or normalizes model input.
- The prefix `wicket` is reserved and cannot be a server ID.

### 5.4 Surfaces

**`search`** lists the four meta-tools plus tools named in `expose`. The tool array stays constant for the life of the process, which also protects provider prompt caches. An exposed tool that is quarantined later stays listed with its pinned definition, and calls to it return `TOOL_QUARANTINED`. This surface always advertises `tools.listChanged: false`.

**`direct`** lists every permitted tool under its exposed name, with its real description and schemas. The client can defer them itself and apply its own per-tool settings. `wicket_status` is also listed; the other meta-tools are not. The visible list can change when a tool is quarantined. Section 5.9 defines how clients learn about it.

`tools/call` and `wicket_call` use different lookups. `tools/call` accepts only names that are on the current surface: meta-tools, and exposed names in `direct` mode or from `expose`. `wicket_call` accepts only canonical IDs. A tool that is not exposed in `search` mode therefore cannot be called by guessing its exposed name.

| Situation | Use |
| --- | --- |
| The client defers MCP tools natively | `direct` |
| The client loads every schema eagerly | `search` |
| Per-tool approval in the client matters | `direct` |
| Many models or providers with uneven deferral support | `search` |

Wicket does not switch modes based on the client's name. The current specification says the tool list must not vary per connection, and support depends on model and settings that the proxy cannot see.

The four meta-tools set `_meta["anthropic/alwaysLoad"]: true` in search mode. Otherwise, a client that defers tools would hide the search tool behind its own search.

Tools denied for every possible call (a `deny` rule with no conditions) are hidden from lists and search. Calls to them are still denied. Hiding is not the control.

### 5.5 Meta-tool contracts

Descriptions are part of the budget. CI fails if the serialized four-tool list exceeds **900 `o200k_base` tokens**.

#### `wicket_search`

```json
{
  "name": "wicket_search",
  "description": "Find tools on connected servers. Search by task, then call wicket_describe before using a tool.",
  "inputSchema": {
    "type": "object",
    "properties": {
      "query": { "type": "string", "minLength": 1, "maxLength": 200 },
      "server": { "type": "string" },
      "limit": { "type": "integer", "minimum": 1, "maximum": 20 }
    },
    "required": ["query"],
    "additionalProperties": false
  },
  "annotations": { "readOnlyHint": true, "openWorldHint": false }
}
```

Result:

```json
{
  "tools": [
    {
      "id": "github.create_pull_request",
      "summary": "Create a pull request in a repository.",
      "required": ["owner", "repo", "title", "head", "base"],
      "policy": "conditional"
    }
  ],
  "total": 4
}
```

`policy` is `allow`, `confirm` or `conditional`, computed without arguments. It is a hint. Summaries are the first sentence of the pinned description, limited to 160 characters. An empty result lists the available server IDs.

#### `wicket_describe`

```json
{
  "name": "wicket_describe",
  "description": "Get full descriptions and input schemas for up to 5 tools.",
  "inputSchema": {
    "type": "object",
    "properties": {
      "tools": { "type": "array", "items": { "type": "string" }, "minItems": 1, "maxItems": 5 }
    },
    "required": ["tools"],
    "additionalProperties": false
  },
  "annotations": { "readOnlyHint": true, "openWorldHint": false }
}
```

It returns the pinned description, input schema and annotations. Unknown or quarantined IDs get their own error entry and do not fail the rest. Output schemas are omitted to save context, with `hasOutputSchema: true` when one exists.

#### `wicket_call`

```json
{
  "name": "wicket_call",
  "description": "Call a tool by the exact id returned from wicket_search. Arguments must match its schema. Calls are checked against the user's policy.",
  "inputSchema": {
    "type": "object",
    "properties": {
      "tool": { "type": "string" },
      "arguments": { "type": "object" }
    },
    "required": ["tool", "arguments"],
    "additionalProperties": false
  },
  "annotations": { "readOnlyHint": false, "destructiveHint": true, "openWorldHint": true }
}
```

- It cannot call `wicket_*` tools, so nesting is impossible.
- It works for any available tool, whether or not `wicket_describe` was called first.
- The upstream result keeps its `content`, `structuredContent` and `isError`, after redaction.

#### `wicket_status`

It takes no arguments. It returns wicket's version, surface mode, each server's state, tool counts, quarantined tool IDs with reason codes, and whether approvals are available. It never returns command lines, URLs, environment names, file paths, rule contents or upstream error text.

#### Errors

A wicket refusal is a normal tool result with `isError: true`, so the model can react to it:

```json
{
  "isError": true,
  "content": [{
    "type": "text",
    "text": "Blocked by mcp-wicket (POLICY_DENIED, rule github-prs-must-be-draft): Agents may open draft pull requests only."
  }],
  "_meta": {
    "io.github.aryanrg/mcp-wicket": { "code": "POLICY_DENIED", "receipt": "01JG..." }
  }
}
```

| Code | Meaning | Reached upstream? |
| --- | --- | --- |
| `UNKNOWN_TOOL` | No exact match | No |
| `TOOL_QUARANTINED` | New, changed or invalid definition | No |
| `INVALID_ARGUMENTS` | Schema validation or limits failed | No |
| `POLICY_DENIED` | A rule or default denied the call | No |
| `CONFIRM_UNAVAILABLE` | Approval needed, client cannot ask | No |
| `CONFIRM_DECLINED` | Declined, cancelled, timed out, or an answer that was not offered | No |
| `AUDIT_UNAVAILABLE` | The receipt could not be written | No |
| `UPSTREAM_UNAVAILABLE` | Could not connect | No |
| `UPSTREAM_AUTH_REQUIRED` | The server answered `401` or asked for more scope | Rejected by the server |
| `UPSTREAM_ERROR` | The server returned a JSON-RPC error | Yes |
| `UPSTREAM_OUTCOME_UNKNOWN` | Timeout or disconnect after sending | Possibly |
| `RESULT_BLOCKED` | The result failed a size, secret or schema check | Yes |

The messages for the last three codes tell the model that the action may have happened, so it does not blindly retry a write.

### 5.6 Catalog and search

**Catalog.** For each tool wicket keeps only these fields: `name`, `title`, `description`, `inputSchema`, `outputSchema` and `annotations`. This projection is what gets hashed, cached, indexed and shown. Dropped fields never reach the model, so every visible definition field is pinned.

**Cache.** Verified definitions are stored by hash in the state directory. On startup, a cached definition is used only if its recomputed hash matches the lockfile. The index can therefore work before any upstream starts. If the cache is empty, wicket connects in the background and searches report which servers are still loading.

**Index.** MiniSearch runs in memory:

| Field | Boost |
| --- | --- |
| Tool name, split on `_`, `-`, `.` and camel case | 4 |
| Title | 2 |
| Server ID and user-written summary | 2 |
| Description | 1 |
| Top-level parameter names | 1 |

- Exact canonical ID or tool name matches come first.
- Prefix matching applies to terms of 3 or more characters. Fuzzy matching allows one edit for terms of 5 or more.
- Ties sort by canonical ID, so results are deterministic.
- Quarantined and fully denied tools are not indexed.
- Descriptions are limited to 4,096 characters in the index.

A committed fixture of realistic queries measures recall at 5. The v0.1 gate is **at least 90% on 60 queries over 100 or more tools**. Queries must be written before tuning, and a held-out third must not be used for tuning. Embeddings are considered only if keyword search misses this gate.

### 5.7 Upstream lifecycle

```text
idle -> connecting -> verifying -> ready -> closing -> closed
             |             |          |
             v             v          v
          backoff <--------+----------+
             |
             v
           failed (circuit open)
```

- **Lazy start is the default.** The first call connects, lists all tools and verifies pins before anything is forwarded. Concurrent first calls share one connection attempt.
- **Eager start** connects in the background and does not delay the client.
- **Idle shutdown is off by default.** Browsers, databases and other servers may keep session state in the process.
- **Restart:** exponential backoff from 1 to 30 seconds with jitter. Five failures in two minutes open the circuit for 60 seconds. Pins are verified again after every reconnect.
- **No automatic retry of tool calls** once bytes were sent. A lost response does not prove that a write did not happen.
- **Refresh:** wicket lists tools again when it learns of a tool-list change (section 5.9) and every `lock.refresh`. Polling is the guarantee; notifications only make it faster. New calls to that server wait until verification finishes.
- **Generations:** every connection has a generation number that increases on reconnect and on every refresh that changed a definition. A verified pin is valid for one generation only.
- **Limits:** at most 50 list pages, 2,000 tools per server, 64 KiB per input schema and 32 levels of JSON nesting. Repeated cursors stop the listing with an error.

**Stdio processes.** Wicket implements its own `Transport` of roughly 200 lines, because the SDK transport stops only the direct child. Servers launched through package runners often have grandchildren. Section 5.2 covers what this means for era detection.

- Spawn without a shell, in a new POSIX process group.
- Pass only `HOME`, `LOGNAME`, `PATH`, `SHELL`, `TERM`, `USER` and `TMPDIR`, plus configured variables. The rest of wicket's environment, including other servers' tokens, is not inherited.
- Shutdown: close stdin, wait 2 seconds, send SIGTERM to the group, wait 2 seconds, send SIGKILL. All upstreams stop in parallel.
- Triggers: client stdin ends, SIGINT, SIGTERM, or a fatal error.
- On every trigger, the process awaits `upstreamManager.closeAll()`, limited to 5 seconds, before it exits. Exiting right after the client disconnects would leave stubborn process groups running. The trigger is the end of stdin itself and never a server instance's `onclose`, which also fires for a discarded probe instance.
- If wicket itself is killed with SIGKILL, children receive end-of-file on stdin. A server that ignores it can remain. This limit is documented.

**HTTP upstreams.** Redirects are not followed: the transport gets `requestInit: { redirect: 'error' }`, because the SDK default still follows redirects within one origin. Certificate verification cannot be disabled. The SDK handles the headers required by the current revision.

**Mirrored parameters.** On `2026-07-28` HTTP connections, a tool schema can use `x-mcp-header` to copy an argument into a request header. The SDK always adds the prefix `Mcp-Param-`, so an annotation named `Authorization` becomes `Mcp-Param-Authorization` and cannot replace the real header. Wicket passes the pinned definition through the `toolDefinition` option of `callTool`, so only reviewed annotations take effect. `lock` highlights them, an invalid annotation quarantines the tool, and configured headers cannot use the `Mcp-` prefix. **Spike:** verify all of this against the HTTP fixture.

**Login required.** The SDK reports `401` as a typed `ClientHttpAuthentication` error and a scope challenge as `InsufficientScopeError`. Wicket maps both to `UPSTREAM_AUTH_REQUIRED` and never to `UPSTREAM_UNAVAILABLE`. The server's circuit opens at once, because retrying the same credential does not help. `serve` logs this message, `lock` prints it, and `wicket_status` reports the reason code `auth_required`:

```text
Server "example" requires authentication (HTTP 401, WWW-Authenticate: Bearer).
Interactive OAuth login is not supported in mcp-wicket v0.1. It is planned for v0.2.
If the server accepts a static token, add it under servers.example.headers, for
example  Authorization: "Bearer ${EXAMPLE_TOKEN}"
```

If a static `Authorization` header was already configured, the message says instead that the server rejected it. Only the authentication scheme name is copied from the challenge. The rest of that header is untrusted text.

### 5.8 Keeping stdout clean

One stray line on stdout can break a client connection.

1. The CLI entry file saves the real stdout write function before dynamically importing anything else.
2. In stdio mode, `process.stdout.write` and `console.*` are redirected to stderr.
3. The SDK's `StdioServerTransport` gets a dedicated writable stream that wraps the saved function, passed to `serveStdio` through its `transport` option.
4. Child processes use pipes for stdout and stderr. They never inherit wicket's.
5. A non-JSON line from an upstream is dropped, counted and reported in debug logs with redaction. It is never forwarded.
6. Upstream messages over the size limit close that upstream only.
7. Upstream stderr is hidden unless the log level is `debug`, and is redacted, escaped and labeled by server.
8. ESLint bans `console` and direct stdout use outside two named modules.

### 5.9 Other MCP features

| Feature | v0.1 |
| --- | --- |
| Progress | Forwarded for the matching call. Message text is redacted and escaped first (section 6.9). |
| Cancellation | Forwarded; a pending approval is also cancelled |
| Tool-list changes | See the table below |
| Resources, prompts, completion | Not advertised. `lock` and `wicket_status` report that a server offers them. |
| Resource links in tool results | Passed through as data after redaction; wicket never fetches them |
| Upstream server instructions | Not forwarded, because they are untrusted model input. Pinned and shown by `lock`. |
| Upstream logging | Debug stderr only |
| Upstream elicitation, sampling, roots | Capabilities are not declared. Servers that require them return an error. |

**Tool-list changes.** Unsolicited `notifications/tools/list_changed` messages exist only in the legacy era. In `2026-07-28`, a change arrives only on a `subscriptions/listen` stream that the receiver opened.

From upstream servers to wicket:

| Upstream connection | How wicket learns of a change |
| --- | --- |
| Legacy | Unsolicited `notifications/tools/list_changed`, plus polling |
| Modern, server advertises `tools.listChanged` | Wicket calls `client.listen({ toolsListChanged: true })` after connecting, plus polling. The SDK opens no stream by itself on a connection made with a modern `prior`. |
| Modern, not advertised | Polling every `lock.refresh` |

If a listen stream closes with the reason `remote`, wicket refreshes the catalog and reopens it with backoff. After `graceful`, it relies on polling. A missing or broken stream never makes a call fail.

From wicket to its client:

| Surface and connection | `tools.listChanged` | Delivery |
| --- | --- | --- |
| `search`, any | `false` | None; the list is constant |
| `direct`, legacy stdio | `true` | Unsolicited, through `server.sendToolListChanged()` |
| `direct`, modern stdio | `true` | The same call; `serveStdio` routes it to the client's open listen streams |
| `direct`, modern HTTP | `true` | `handler.notify.toolsChanged()` reaches open listen streams |
| `direct`, legacy HTTP (stateless) | `false` | Cannot be pushed; the client sees the change on its next `tools/list` |

The server factory receives the era and sets the capability from this table. A client that opens no stream sees the change on its next `tools/list`. Until then, calls to a quarantined tool are refused, so a missed notification is never a security problem.

Wicket's own instructions are fixed text plus server IDs and the user's `summary` values. They stay under 1,000 characters.

---

## 6. Policy engine, security and threat model

### 6.1 Trust boundaries

| Party | Trust |
| --- | --- |
| User, `wicket.yaml`, reviewed lockfile | Trusted |
| Wicket and its dependencies | Trusted |
| MCP client | Trusted to relay messages and user answers |
| Model and every argument it writes | Untrusted |
| Upstream definitions, results, errors and notifications | Untrusted |
| Other processes running as the same user | Outside the boundary |

### 6.2 What wicket does not protect against

This list appears in `SECURITY.md` and is linked from the README.

- An agent with a shell or file access can run a server directly, edit `wicket.yaml`, or read tokens from the client config. Keep the config outside writable workspace roots and use the client's own controls for built-in tools.
- An upstream server can lie about what it does. A stable definition does not prove stable behavior.
- Stdio servers run with the user's permissions. Wicket checks calls, not system calls.
- Redaction finds known formats and known values. It can miss encoded, split or unfamiliar secrets.
- Results can contain prompt injection. Policy limits what later calls can do. It does not make text safe.
- An accepted confirmation means that the client returned `accept`. Some clients support hooks or automatic review that can answer without a person.

### 6.3 Call pipeline

Steps run in this order. Any exception before forwarding denies the call.

1. **Limits.** Check byte size, nesting depth, string lengths, items per array and keys per object. The last two matter because `uniqueItems` in an upstream schema costs quadratic time.
2. **Copy.** Deep-copy arguments into a frozen plain JSON value. Reject `__proto__` keys and unpaired surrogates. From here on, the same frozen value is checked, hashed and forwarded, so there is no gap between what was checked and what was sent.
3. **Resolve.** Exact lookup to a canonical tool, with the lookup that belongs to the entry point (section 5.4).
4. **Pin.** Load the pinned definition. If the tool is already quarantined (`tool.state === 'quarantined'`), stop immediately with `TOOL_QUARANTINED` (matching section 5.4). Otherwise its recomputed hash must equal the lockfile hash. This normally uses the local cache and starts no server. If the cache has no definition for the tool, call `ensureVerified` now.
5. **Schema.** Validate against the pinned input schema.
6. **Secrets.** Scan arguments and record a `secrets.input` outcome.
7. **Policy.** Evaluate all rules and combine with step 6. The stricter result wins. For a denied call, go to step 10.
8. **Live pin.** Call `ensureVerified`, which connects a lazy server if needed, lists its tools and compares the live definition with the lockfile. It returns a pin bound to the connection generation.
9. **Confirm.** Ask if needed.
10. **Receipt.** Write the decision record. For a denied call, stop here.
11. **Forward.** Call `ensureVerified` again, since a person may have taken minutes to answer. Then send the frozen arguments with that pin. The upstream caller refuses to send if the connection generation no longer matches the pin.
12. **Redact.** Check size, then scan and redact the result, or the protocol error. Progress messages are redacted one by one while the call runs.
13. **Receipt.** Write the outcome record and return.

Because the live check comes after policy, a call that policy denies does not start a server, as long as the definition cache is filled. Because it comes before confirmation, nobody is asked to approve a call that cannot run.

**Schema strictness.** JSON Schema permits unknown properties unless a schema forbids them, so a server might honor an undocumented alias that no rule covers. When an input schema is a plain object with `properties`, no composition or pattern keywords, and no explicit `additionalProperties`, wicket rejects unknown top-level properties. A server can opt out with `allow_unknown_arguments: true`.

Upstream schemas are untrusted too. Ajv uses RE2JS for `pattern` and `patternProperties`, never fetches remote `$ref` values, and compiles only pinned schemas within the size limits. After local `$ref` expansion, a schema may have at most 10,000 nodes, so a small file with nested references cannot expand without limit. An unsupported schema quarantines its tool. **Spike:** confirm Ajv's custom regex option works with RE2JS for both keywords in draft 2020-12 schemas, and pass the same validator to the SDK client for output validation.

### 6.4 Rule semantics

Every rule has a unique `id`, an `effect`, a list of `tools` globs, optional `when` conditions, and an optional `reason`. Conditions are combined with AND. For OR, write another rule. There is no general expression language in v0.1, which keeps rules reviewable.

**Order in the file never matters.** Precedence is fixed:

| Step | Check | Result |
| --- | --- | --- |
| 1 | Any `deny` rule matches | deny |
| 2 | Any applicable `require` rule is not satisfied | deny |
| 3 | Any `confirm` rule matches | confirm |
| 4 | Any `allow` rule matches | allow |
| 5 | Otherwise | `defaults.action` |

- `require` is the constraint primitive. It applies whenever its tool selector matches. It never grants access by itself.
- `redact` affects results only and never influences the decision.
- An exception to a `deny` rule must be written into that rule's conditions. An `allow` rule elsewhere cannot override it.
- All matching rule IDs are recorded, not just the deciding ones.

**Deciding rules.** Several rules can decide the same call. `decidingRules` holds every rule of the winning step:

| Winning step | `decidingRules` |
| --- | --- |
| 1 | All matching `deny` rules |
| 2 | All `require` rules that are not satisfied |
| 3 | All matching `confirm` rules |
| 4 | All matching `allow` rules |
| 5 | `["default"]` |

If the secret scan makes the result stricter than the rules did, `decidingRules` is `["secrets.input"]`. If both ask for confirmation, `secrets.input` is added to the list.

`matched` and `decidingRules` are sorted by UTF-16 code units of the rule ID. `decidedBy` is the first entry of `decidingRules`, and `reason` comes from that rule. Reordering the YAML file therefore changes neither the decision nor its explanation. Sorting never decides whether a confirmation is needed; section 6.8 uses the complete list.

First-match ordering was rejected because inserting one broad rule near the top can silently disable a deny below it.

### 6.5 Conditions

Each condition has a `path` and exactly one operator:

| Operator | Meaning |
| --- | --- |
| `equals`, `not_equals` | JSON scalar comparison |
| `in`, `not_in` | Membership in a list of scalars |
| `glob`, `not_glob` | Full-string glob: `*` excludes `/`, `**` includes it, a leading `**/` may match nothing, `?` is one non-slash character |
| `regex`, `not_regex` | RE2 syntax, matched against the full string |
| `range` | Inclusive numeric `min` and `max` |
| `max_length` | String or array length |
| `exists` | `true` or `false` |
| `fs_path` | Resolved filesystem path check; `allow` and `require` rules only |
| `url` | Parsed URL check; defaults depend on the effect (section 6.6) |
| `sql` | Structural SQL check; `allow` and `require` rules only |

**Paths** use a small grammar: `owner`, `options.force`, `files[0].path`, `files[*].path` and `["odd.key"]`. Filters, recursive descent and script expressions are not supported. Lookups use own properties only. This avoids a general JSONPath engine and its injection history.

**Missing and unclear values.** The rule is that uncertainty never grants access:

| Situation | `allow` | `require` | `deny` and `confirm` |
| --- | --- | --- | --- |
| Path missing, positive operator | No match | Not satisfied | No match |
| Path missing, `not_*` operator | No match | Not satisfied | Match |
| Wrong type, parse failure or limit exceeded | No match | Not satisfied | Match |
| `optional: true` and path missing | Condition passes | Condition passes | Not permitted in config |

For example, `deny` when `branch` is `not_in: [dev]` also denies a call that omits `branch`, because the server might default to `main`.

`exists` is evaluated directly and does not use this table. An explicit JSON `null` is a present value of the wrong type, not a missing path.

**Wildcards.** For `allow` and `require`, every `[*]` element must pass and there must be at least one. For `deny` and `confirm`, any matching element is enough. The edge cases follow the same principle:

- **An empty array counts as a missing path.** A server may read `targets: []` as "all targets". So `deny` with `path: "targets[*]"` and `not_in: [dev]` matches both an omitted `targets` and `targets: []`.
- **A missing leaf counts for its own element.** If one element of `files[*].path` has no `path`, that element follows the "Path missing" rows. An `allow` or `require` rule then fails as a whole.
- **`optional: true` covers absence only.** Without a wildcard, it applies when the path is absent. With a wildcard, it applies only when the part before the first `[*]` is absent. It never excuses an empty array or an element without the leaf.
- **`allow_empty: true` is the explicit exception.** It is valid only on a path with `[*]` and states that an empty array is harmless. The condition then passes in `allow` and `require`, and does not match in `deny` and `confirm`.
- `exists` cannot be used on a path with `[*]`. Several wildcards in one path apply these rules at each level.

For a `require` rule with `path: "files[*].path"`:

| Arguments | Plain | `optional: true` | `allow_empty: true` |
| --- | --- | --- | --- |
| `{}` | fails | passes | fails |
| `{ "files": [] }` | fails | fails | passes |
| `{ "files": [{ "path": "/work/site/a" }, { "other": 1 }] }` | fails | fails | fails |
| `{ "files": "x" }` | fails | fails | fails |

**Case and Unicode.** Many services treat names case-insensitively, so an exact denylist entry for `main` could be bypassed with `MAIN`. For `equals`, `in`, `glob` and their negations, wicket also compares a case-folded NFKC form, but only where that makes the result stricter:

- `deny` and `confirm`: positive operators use the folded comparison, negated operators use the exact one.
- `allow` and `require`: positive operators use the exact comparison, negated operators use the folded one.

Regex is never folded; authors can use `(?i)`. Strings with zero-width, bidirectional control or Unicode tag characters count as unclear for all string operators. Lookalike letters from other scripts fail exact allowlists naturally. They can evade a denylist, so the documentation recommends allowlists.

**Bounds.** Regex uses RE2JS, which runs in linear time and rejects backreferences. Lookbehind is disabled. Patterns are limited to 1,024 characters and inputs to 64 KiB. Globs compile to RE2JS as well. All patterns compile at startup, and an invalid one is a config error.

The RE2JS wrapper has two separate functions, because the two uses need different matching. Policy `regex` and globs must match the full string (`matches()`). JSON Schema `pattern` and `patternProperties` search for a match anywhere (`find()`). Using `matches()` for schemas would reject valid calls, and using `find()` for policy would accept `evil-acme` for `acme`.

### 6.6 Validators

| Validator | `allow` | `require` | `deny` | `confirm` |
| --- | --- | --- | --- | --- |
| `fs_path` | Yes | Yes | Config error | Config error |
| `url` | Yes | Yes | Yes, with wider defaults | Yes, with wider defaults |
| `sql` | Yes | Yes | Config error | Config error |

`fs_path` and `sql` describe what is safe. Negating them invites mistakes such as a denylist for `/etc` that misses `/ETC` on a case-insensitive disk. A limit on paths or SQL is written as a `require` rule, which denies when it is not satisfied.

**`fs_path`**

```yaml
fs_path:
  within: ["/work/site"]
  base: "/work/site"
  exclude_globs: ["**/.env*", "private/**"]
  resolve_symlinks: true
```

| Key | Meaning |
| --- | --- |
| `within` | Required. Absolute root directories. The path must be a root or inside one. |
| `base` | Directory for relative paths. Without it, a relative path is unclear. Wicket never guesses the server's working directory. |
| `exclude_globs` | Forbidden locations, relative to each `within` root |
| `resolve_symlinks` | Default `true`. Must be `false` for remote servers. |

*Input checks.* These are unclear, so the condition fails: control characters (`0x00` to `0x1F`, `0x7F`, and `0x80` to `0x9F`), any `..` segment, a leading `~`, backslashes, percent-encoded separators or dots, and `file:` URLs. Then empty segments, `.` segments and trailing slashes are removed, so `/work/site//.env/` and `/work/site/./.env` both become `/work/site/.env`.

*Symlink resolution.* The resolver walks the path itself, one segment at a time. It does not call `realpath` and fall back to a parent, because that misses a link whose target does not exist yet.

1. Start at `/` with the remaining segments in a queue.
2. Take the next segment and call `lstat` on it. The final segment is treated like every other one.
3. If it is a symlink, record the link's own location and read its target. Put the target's segments at the front of the queue, skipping empty segments and `.` segments just like on the raw input path (so targets such as `./.env` or `sub//file` normalize cleanly). An absolute target restarts at `/`. A `..` in a target moves to the parent of the already resolved directory. Continue with step 2.
4. If it exists and is not a symlink, append it and continue.
5. If it does not exist, append it and the remaining segments as text. A `..` among them is unclear.
6. More than 40 links, or any error other than "does not exist", is unclear. This includes missing permission and a file used as a directory.

A dangling link `/work/site/out.txt` that points to `/tmp/outside/pwn` therefore resolves to `/tmp/outside/pwn` and fails, although the target does not exist. Appending `out.txt` to its resolved parent would have allowed a write outside the root.

*Roots.* With `resolve_symlinks: true`, `within` and `base` go through the same walk at evaluation time. On macOS, `/tmp`, `/var` and `/etc` are links into `/private`. With `within: ["/tmp/work"]`, both the root and `/tmp/work/a.txt` resolve below `/private/tmp/work`, and the check passes. A root that is unclear fails the condition.

*Containment* is checked by path segment, so `/work/site-old` is not inside `/work/site`. The comparison is exact. A path with different letter case fails even on a case-insensitive disk, which is the safe direction.

*Exclusions.* Each glob is matched against the path **relative to the root that contains it**. An absolute glob is a config error, because it would break as soon as the root is a link. The following are tested, and any match fails the condition:

- the normalized input path, the location of every link that was followed, and the final resolved path;
- every parent directory of those paths below the root.

Testing parents means that `**/.env*` also covers `.env/key` and `.env.d/prod`. Testing every link covers a chain such as `notes.txt` to `.env` to `vault/a`. Both sides are compared in case-folded NFKC form, so `.ENV` is excluded too. If a path is inside several roots, it is tested relative to each.

*Without symlink resolution*, the same containment and exclusion checks run on the normalized text only.

*Limits, stated in the documentation.* Files can change between the check and the call. A hard link to an excluded file cannot be recognized. The server's own restrictions still matter.

**`url`**

```yaml
url: { schemes: [https], hosts: ["api.example.com", "*.docs.example.com"], ports: [443] }
```

At least one key is required. The meaning of an omitted key depends on the effect, so that a short `deny` rule never misses a scheme or port:

| Omitted key | In `allow` and `require` | In `deny` and `confirm` |
| --- | --- | --- |
| `schemes` | `[https]` only | Any scheme |
| `hosts` | Any host | Any host |
| `ports` | Only the scheme's default port | Any port |

This rule therefore blocks the metadata address over `http`, `https` and every port:

```yaml
- id: block-metadata-address
  effect: deny
  tools: ["browser.fetch"]
  when:
    - { path: url, url: { hosts: ["169.254.169.254", "localhost"] } }
```

*Checks on the raw string, before parsing.* The WHATWG parser silently removes tabs, line breaks and surrounding spaces, and it hides an empty user name. So these are checked first, and each one makes the value unclear:

- any character from `0x00` to `0x20` or from `0x7F` to `0x9F`, or a backslash, anywhere;
- no `://` after the scheme, or an empty authority. The authority is the text between `://` and the first `/`, `?` or `#`;
- an `@` or `%` in the authority. This covers `https://@host/`, `https://:@host/` and encoded host names.

*Checks after parsing* with the WHATWG URL parser:

- `schemes` is compared first. If the scheme is not listed, the condition does not match, whatever the host is. `allow` and `require` rules may list only `http`, `https`, `ws` and `wss`. If the rule also has `hosts` or `ports`, any other scheme is unclear.
- A host that ends in a dot is unclear. This is tested on the parsed host, because the parser also turns some Unicode full stops into dots.
- An IPv4 address is unclear unless the raw host has exactly the same text as the parsed one. This covers decimal, octal, hexadecimal and shortened forms.
- An IPv6 address that embeds an IPv4 address is unclear: IPv4-mapped, IPv4-compatible, NAT64 (`64:ff9b::/96`) and 6to4 (`2002::/16`). Other IPv6 addresses are compared in normalized form.
- An IP address matches only an identical listed address, never a wildcard.
- `*.docs.example.com` matches one or more labels, so `a.docs.example.com` and `a.b.docs.example.com` match. The parent `docs.example.com` does not.
- An empty parsed port means the default port: 80 for `http` and `ws`, 443 for `https` and `wss`. It is filled in before comparison. `ports: ["*"]` accepts any port.

Configured `hosts` go through the same normalization when the config loads, including conversion of international names to ASCII. A configured host with a trailing dot, a port, or a noncanonical IP address is a config error.

Unclear values follow the table in section 6.5: they fail `allow` and `require`, and they match `deny` and `confirm`. `http://[::ffff:169.254.169.254]/`, `http://0xa9fea9fe/` and `http://localhost./` are therefore all denied by the rule above.

Wicket does not resolve DNS or see redirects made by the server. A denylist cannot stop a public name that resolves to a private address, so the documentation recommends an allowlist of hosts.

**`sql`**

```yaml
sql:
  dialect: postgres
  mode: read_only
  allow_functions: ["similarity"]
  allow_show: false
  max_bytes: 64KiB
```

*Before parsing.* The value must be a string without a NUL character (`U+0000`) and with at most `max_bytes` of UTF-8. The default is 64 KiB and the maximum is 256 KiB. Otherwise it is unclear, and `libpg-query` is not called. The parser takes a C string, so in `SELECT 1<NUL>; DROP TABLE users` it would see only `SELECT 1`.

*Parsing.* `libpg-query` runs in one dedicated worker thread behind an injected `SqlParser` interface. Deeply nested input can abort a WebAssembly module and leave it unusable, so the instance must be replaceable. The worker's stdout and stderr are captured and never reach wicket's stdout. A parse error, exception, trap or worker exit, or a parse longer than 1 second, is unclear. After anything except an ordinary parse error, the worker is terminated and a new one is started for the next call.

*Accepted roots.* Exactly one statement, which is one of:

- `SelectStmt`;
- `ExplainStmt` whose `query` is a `SelectStmt`. This rejects `EXPLAIN EXECUTE`. Only the options `costs`, `verbose` and `format` are accepted. `ANALYZE` is rejected in every form, including `ANALYZE false`;
- `VariableShowStmt`, only with `allow_show: true`. It is off by default because `SHOW` can reveal connection strings and file paths.

*Tree walk.* The walk uses an **allowlist** of AST node types. An unknown node type, or one that is not listed, is rejected. The walk is iterative and stops as unclear after 20,000 nodes or a depth of 256. It visits every child of every node, including CTEs, subqueries, `LATERAL`, `RangeFunction` and `ROWS FROM`. As a result these are rejected:

- `INSERT`, `UPDATE`, `DELETE` or `MERGE` anywhere, including inside CTEs.
- `SELECT INTO`, `COPY`, `CALL`, `DO`, `SET` and transaction control.
- Row locks such as `FOR UPDATE`.
- Schema-qualified operators.

*Functions.* Every `FuncCall`, wherever it appears, must pass both checks:

1. The name is unqualified, or its schema is exactly `pg_catalog`. Longer qualified names are rejected.
2. The function name itself is in the built-in list of pure functions or in `allow_functions`. The `pg_catalog` prefix never replaces this check.

Names are compared exactly and case-sensitively with the name in the AST. PostgreSQL has already lowercased unquoted names there, so `COUNT(*)` arrives as `count` and passes. The quoted name `"COUNT"` stays uppercase, can refer to a user's own function, and is rejected. The built-in list is lowercase. Entries in `allow_functions` are unqualified names.

`pg_catalog.pg_write_file`, `pg_catalog.set_config`, `pg_catalog.lo_import`, `pg_catalog.query_to_xml`, `pg_catalog.nextval`, `pg_catalog.pg_advisory_lock`, `pg_catalog.pg_sleep`, `pg_terminate_backend` and `dblink` are all rejected, because none of them is on the built-in list.

*Limits.* Some database code is not visible in the syntax:

- Views, casts and custom operators can run functions.
- `SELECT t.danger FROM my_table t` looks like a column, but it calls the function `danger(my_table)` if there is no such column.
- A user function with the same name as a listed one can be chosen when its argument types fit better.

The documentation says plainly: **use a read-only database role as well.** Dialects other than `postgres` are config errors, not best-effort matches.

### 6.7 Definition pinning

`wicket.lock.json` is meant to be committed and reviewed:

```json
{
  "lockfileVersion": 1,
  "servers": {
    "warehouse": {
      "launch": "sha256:7d5e...",
      "instructions": "sha256:0c1b...",
      "tools": {
        "query": {
          "definition": "sha256:91af...",
          "description": "sha256:44d0...",
          "inputSchema": "sha256:be22..."
        }
      }
    }
  }
}
```

- `definition` is the SHA-256 of the projected tool object, serialized with JSON Canonicalization Scheme (RFC 8785). It is authoritative. The other hashes only make diffs clearer.
- `inputSchema` includes any `x-mcp-header` annotation, so adding one later is drift.
- `launch` covers the transport, command, unexpanded arguments and environment variable names, or the URL and header names. Secret values are never hashed, because hashes of weak secrets can be guessed.
- Protocol era, timestamps and server version live in the local cache, so the committed file has no noisy changes.
- Keys are sorted, and the file ends with a newline.
- `canonical.ts` sorts keys by UTF-16 code units with `<` and `>`, never with `localeCompare`. It writes `-0` as `0`, omits optional fields that are `undefined`, and rejects non-finite numbers and unpaired surrogates.

| Event | Default behavior |
| --- | --- |
| Tool definition changed | Quarantine that tool; the others keep working |
| New tool | Quarantine until accepted |
| Tool removed | Report it; no failure |
| Instructions changed | Warn; they are never forwarded |
| Launch settings changed | Quarantine the server; `serve` exits 4 if it is `required` |
| Lockfile missing | `serve` exits 4 and prints the `lock` command |

A quarantined tool is absent from lists and search, and calls return `TOOL_QUARANTINED`. The only exception is a tool in `expose`, which stays listed with its pinned definition (section 5.4). The message does not repeat the changed description, since that text may be the attack. `mcp-wicket lock` shows the diff to a person, with control characters and invisible Unicode made visible.

`lock.on_change: warn` permits changed definitions but still records each use. It exists for server development.

Pinning `npx some-server` without a version pins its description and not its code. `lock` warns about unversioned `npx` and `uvx` commands.

### 6.8 Confirmation

A `confirm` result uses MCP form elicitation:

```text
mcp-wicket: approve this call?

Tool:   github.merge_pull_request
Rules:  merges-need-approval
Reason: Merges need a person.
Arguments (212 characters):
{ "owner": "acme", "repo": "web", "pull_number": 42 }
```

The form has one required field, `decision`, with `allow_once` and `deny`, plus `allow_session` when permitted. There is no preselected value. When several rules ask, all of them are listed with their reasons.

**Which rules must be satisfied.** Every reason to ask must be satisfied, not just one. The pipeline builds a sorted list, `confirmRules`:

- the IDs of **all** matching `confirm` rules;
- `default`, if no rule decided and `defaults.action` is `confirm`;
- `secrets.input`, if step 6 found a secret and `secrets.input` is `confirm`.

The last two cannot collide with rule IDs: `default` is reserved, and rule IDs cannot contain a dot.

**Session approvals.** `remember: session` is allowed on `confirm` rules and on the default. `secrets.input` can never be remembered. An approval is stored per entry of `confirmRules`, under the key (canonical tool, definition hash, policy hash, entry).

- The question is skipped only if **every** entry of `confirmRules` permits `remember: session` and has a stored approval.
- `allow_session` is offered only if all of these are true:
  1. every entry of `confirmRules` permits `remember: session`;
  2. there is no `secrets.input` entry;
  3. the client connection is stdio;
  4. every argument value was shown completely: nothing was shortened, redacted or left out.
- Choosing `allow_session` stores one approval for each entry of `confirmRules`.

Example with two rules:

```yaml
- id: confirm-writes
  effect: confirm
  tools: ["github.*"]
  remember: session
- id: confirm-main-push
  effect: confirm
  tools: ["github.push"]
  when:
    - { path: branch, equals: main }
  remember: none
```

| Call | `confirmRules` | Result |
| --- | --- | --- |
| `github.push`, `branch: feature` | `confirm-writes` | Asks and offers `allow_session`. The user chooses it. |
| `github.push`, `branch: feature` again | `confirm-writes` | Not asked |
| `github.push`, `branch: main` | `confirm-main-push`, `confirm-writes` | Asks **every time**, without `allow_session` |

Session approvals last for one stdio process and are never written to disk. They do not cover arguments, so the dialog says "all calls to this tool that match these rules". HTTP mode has none, because requests from different clients cannot be told apart safely.

**Flow**

1. If `--headless` is set, deny with `CONFIRM_UNAVAILABLE` regardless of `confirm.unavailable`. Otherwise, if a stored approval covers every entry of `confirmRules`, continue. Otherwise, if the client did not declare form elicitation, apply `confirm.unavailable` (deny by default).
2. Otherwise the pipeline returns `needs_confirmation` with the prompt and an unsigned state payload. The proxy signs the payload and returns `inputRequired` with it as `requestState`. On older stdio connections, the SDK's shim converts this to an `elicitation/create` request.
3. The client answers and sends the call again. The SDK runs `ServerOptions.requestState.verify` **before** the tool handler. If the state is forged, damaged or expired, the SDK returns JSON-RPC error `-32602` and the pipeline never runs. Wicket's verify function wraps the SDK codec and writes a `confirm_state_rejected` receipt before it throws.
4. The proxy passes the verified payload and the parsed answer to the pipeline. The entire pipeline runs again with the supplied arguments. An approval never skips resolution, pinning, schema or `deny` rules.
5. The approval counts only if the payload matches this call exactly, the nonce is unused, and the answer was one that had been offered.

**Signed state.** The SDK's HMAC-SHA256 codec protects the state with a random per-process key and binds it to the MCP method. Its lifetime equals `confirm.timeout`, and the shim's `roundTimeoutMs` gets the same value. The payload contains:

| Field | Checked on re-entry |
| --- | --- |
| `callDigest` | Equals the digest of the canonical tool ID and canonical arguments |
| `definitionHash`, `policyHash` | Equal the current hashes |
| `confirmRules` | Equals the newly computed sorted list |
| `allowSessionPermitted` | Must be `true` if the answer is `allow_session` |
| `nonce` | Not used before |

Any mismatch means the approval does not count. If `callDigest`, a hash or `confirmRules` differs, wicket asks again with a new state. If the nonce was used, or the answer is `allow_session` while `allowSessionPermitted` is `false`, the call is **denied** with `CONFIRM_DECLINED`. It is not downgraded to a single approval, because an answer that was never offered shows that the client is not relaying the form faithfully.

The state is signed but not encrypted, and the client can read it. It holds only values that the client already has or was shown. It never holds argument values or secrets.

**Nonces.** The pipeline consumes a nonce at step 9, in one synchronous check-and-insert. The verify function does not consume it, because the shim runs verify on every round. Used nonces are kept until their expiry and pruned on each insert and by a timer, up to 10,000 entries. If the store is full, new approvals are denied. Unanswered prompts use no memory, because only used nonces are stored.

**Display.** Arguments are redacted, and control and invisible characters are escaped. A single value longer than 1,000 characters is shortened with an exact count of hidden characters, and the whole JSON is limited to 4,000 characters. Whenever anything is shortened, redacted or left out, `allow_session` is not offered, however short the final text is. Server-written descriptions are not shown, so an upstream cannot argue for its own approval.

| Client connection | Confirmation |
| --- | --- |
| stdio, either era, with form elicitation | Supported |
| HTTP, `2026-07-28`, with form elicitation | Supported |
| HTTP, earlier revisions | Not available in stateless mode; denied by default |
| No elicitation capability, or non-interactive | Denied by default |

`wicket_status` and startup logs report which case applies. If the client cannot show approvals and any rule or the default needs one, `serve` logs one warning after the client connects: calls that match no `allow` rule will be denied.

### 6.9 Secret handling

| Location | Behavior |
| --- | --- |
| Tool arguments sent upstream | Detected; `secrets.input` decides. Never silently rewritten. |
| Approval dialog | Always redacted |
| Tool results, progress messages and upstream errors sent to the model | Redacted by default |
| Receipts, stderr and error messages | Always redacted, with no opt-out |

Arguments are not rewritten because replacing part of a file or query with a placeholder could silently corrupt data. The user can approve or stop the call instead.

**Detectors**

1. **Known values.** Secrets from `wicket.yaml` are matched exactly, as defined below. This is the most reliable detector.
2. **Known formats.** Private key blocks, JWTs with a decodable header, bearer tokens, credentials in URLs, and prefixed tokens from major cloud, source-hosting, chat, payment and model providers.
3. **Sensitive keys.** String values under names such as `password`, `secret`, `api_key` and `authorization`. Used for receipts and dialogs only, since legitimate results often contain these names.
4. **Entropy.** Strings of 32 or more characters over a threshold. Used for receipts by default. Applying it to results would damage commit hashes, IDs and lockfiles.

Matches become `[REDACTED:github-token]`.

**What counts as a known value.** Registering every configured value would be wrong: `NODE_ENV: production` would turn each use of the word "production" into an alert. A value from `env`, `headers`, `url` or `args` is registered if either is true:

- it sits under a **sensitive name**, whether it is literal or expanded. A name is sensitive if it contains `token`, `secret`, `pass`, `cred`, `authorization`, `cookie` or `apikey`, or if one of its parts is `key` or `auth`. Parts are split at `_`, `-` and changes of letter case;
- it came from a `${VAR}` expansion, and neither the variable nor the setting it fills has a **benign name**.

Benign environment names are `NODE_ENV`, `TZ`, `LANG`, `LC_*`, `PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`, `TERM`, `TMPDIR`, `PWD`, `HOST`, `HOSTNAME`, `PORT` and `LOG_LEVEL`. Benign headers are `Accept`, `Accept-Language`, `Content-Type` and `User-Agent`. A sensitive name always wins over a benign one. Literal values under other names are not registered.

From each registered value, wicket derives the parts that can leak alone:

| Value | Also registered |
| --- | --- |
| A URL such as `postgres://user:pw@host/db` | The password, raw and percent-decoded, and query values under sensitive names |
| `Bearer <token>` | The token |
| `Basic <data>` | The data, the decoded `user:password` pair, and the password |

Each part is matched in raw form, percent-encoded form with hexadecimal digits in either case, standard Base64, and unpadded Base64URL.

Parts under 8 characters, and a short built-in list of common words such as `production`, `development`, `localhost` and `application/json`, are not registered. If a value under a sensitive name is skipped for one of these reasons, startup prints a warning with its name. `secrets.ignore_env` excludes variables that cause false positives. At startup, wicket logs the **names** of the variables it treats as secrets, so a false positive is easy to trace.

**What is scanned.** Every string that travels from an upstream to the model, including object keys:

| Surface | Fields |
| --- | --- |
| Text content | `text` |
| Structured content | All strings and keys in `structuredContent` |
| Embedded resources | `resource.uri`, `resource.text` |
| Resource links | `uri`, `name`, `title`, `description` |
| Result metadata | All strings in `_meta` and `annotations` |
| Progress notifications | `message` |
| JSON-RPC errors | `message` and all strings in `data` |

A redacted link or resource `uri` no longer works, which is intended. An upstream JSON-RPC error becomes `UPSTREAM_ERROR`. Its redacted message is limited to 2,000 characters. Its redacted `data` is included only if it is at most 8 KiB. Raw error objects never reach the client or a log. With `secrets.results: deny`, a finding in a result or error returns `RESULT_BLOCKED`, and a progress message with a finding is dropped. A secret split across several messages is not found.

Images, audio and other binary data are not scanned, and the receipt records `unscanned: true`. If redaction makes `structuredContent` invalid against the declared output schema, the result is replaced with `RESULT_BLOCKED`.

A secret in the arguments is handled by `secrets.input`. Combined with any other reason to ask, including `defaults.action: confirm`, it still blocks `allow_session` (section 6.8).

`redact` rules add custom patterns for selected tools. All detectors run on RE2JS or simple string search.

### 6.10 Receipts

Location: `$XDG_STATE_HOME/mcp-wicket/<config-hash>/audit/` on Linux, or the equivalent under `~/Library/Application Support/mcp-wicket/` on macOS. Directories use mode `0700` and files `0600`.

Each process writes its own file, so several clients can run wicket without interleaved writes or rotation races. Each call produces a decision record before forwarding and an outcome record after:

```json
{"v":1,"event":"decision","receipt":"01JG...","ts":"2026-12-24T10:15:02.114Z","tool":"github.create_pull_request","decision":"deny","code":"POLICY_DENIED","rules":["github-draft-prs","github-prs-must-be-draft"],"decidedBy":"github-prs-must-be-draft","decidingRules":["github-prs-must-be-draft"],"args":{"owner":"acme","repo":"web","draft":false},"argsDigest":"hmac-sha256:5e0c...","redactions":[],"policy":"sha256:aa31...","definition":"sha256:91af...","client":{"name":"example-client","version":"1.0"},"evalMs":0.4}
{"v":1,"event":"outcome","receipt":"01JH...","ts":"2026-12-24T10:16:40.900Z","status":"ok","durationMs":412,"resultBytes":1830,"redactions":[{"type":"jwt","count":1}]}
```

- Argument strings are cut at 256 characters after redaction. `audit.arguments: none` removes them entirely.
- `argsDigest` uses an HMAC with a per-installation key, because plain hashes of short arguments can be reversed by guessing.
- Results are never stored, only sizes and redaction counts.
- Confirmation answers are recorded as `client_accepted`, `client_accepted_session`, `session_remembered`, `client_declined`, `client_invalid` or `unavailable`, never as "approved by a human".
- A rejected request state is recorded as an event `confirm_state_rejected` with a reason and no tool arguments.
- If the decision record cannot be written, the call is denied by default. A failed outcome record is reported on stderr and by `wicket_status`.
- Files are local records, not tamper-proof evidence. The same user can edit them.

### 6.11 HTTP mode

- Binds only to `127.0.0.1`. Before the MCP handler runs, `Host` must be exactly `127.0.0.1` or `localhost`, with an optional matching port. **Any** request with an `Origin` header is rejected, because browsers are not supported. This stops DNS rebinding.
- The SHA-256 digests of the expected and presented bearer tokens are compared with `crypto.timingSafeEqual`. Comparing digests avoids an exception and a timing signal when the lengths differ. Failures return 401 without detail.
- Request bodies are limited to 2 MiB. Slow headers and bodies time out.
- No CORS headers are sent.
- All callers share one policy and one set of upstream credentials. This is documented as a single-user mode.

### 6.12 Threats and controls

| Threat | Control | Test group |
| --- | --- | --- |
| `wicket_call` used to skip rules | One pipeline for every entry point | `bypass/entrypoints` |
| Alias, case or Unicode variation of a tool name | Exact map lookup, ASCII names only | `bypass/names` |
| Undocumented argument alias | Strict unknown-property check | `bypass/schema` |
| Empty array or missing leaf under `[*]` | An empty array counts as missing | `bypass/wildcards` |
| Path traversal, symlink or dangling link | `fs_path` normalization, segment walk, exclusions on the resolved path | `bypass/paths` |
| URL parser confusion | Raw checks before WHATWG parsing, no user info, strict IP rules, defaults by effect | `bypass/urls` |
| Write hidden in SQL | NUL and size checks, PostgreSQL AST allowlist, function allowlist | `bypass/sql` |
| Input that crashes the SQL parser | Replaceable worker, time and tree limits | `bypass/sql` |
| Value changed between check and call | One frozen copy | `bypass/toctou` |
| Regex or schema denial of service | RE2JS, size, item, key and schema-node limits | `bypass/redos` |
| Prototype pollution | Key rejection, own-property lookup | `bypass/proto` |
| Rug pull | Definition hash, quarantine | `rugpull` |
| Definition swapped after listing | Recheck before forwarding and after reconnect | `rugpull` |
| Approval replayed or reused for other arguments | Signed, single-use, call-bound state | `confirm` |
| One `confirm` rule hides another | All matching `confirm` rules must be satisfied | `confirm` |
| Client returns `allow_session` that was not offered | `allowSessionPermitted` in the signed state | `confirm` |
| Secrets in results, progress, errors or logs | Layered redaction on every surface | `redaction` |
| Upstream chooses an HTTP header through `x-mcp-header` | Fixed `Mcp-Param-` prefix, pinned definition, review in `lock` | `rugpull` |
| Upstream breaks the protocol stream | Separate pipes, strict parser, stdout guard | `stdout` |
| Web page calls the local HTTP port | Loopback, no `Origin` allowed, Host check, token | `http-security` |
| One server's token exposed to another | Minimal child environment | `lifecycle` |
| Description-based manipulation | Pinning, no instruction forwarding, visible control characters | `rugpull` |

---

## 7. Repository and module layout

A single package is enough for v0.1. A monorepo would add release and tooling work without a second consumer.

```text
mcp-wicket/
  AGENTS.md  CONTRIBUTING.md  SECURITY.md  CHANGELOG.md  LICENSE  README.md
  package.json  package-lock.json  tsconfig.json  tsdown.config.ts
  vitest.config.ts  eslint.config.js
  schema/
    wicket.schema.json          generated from src/config
  examples/
    github-drafts/  postgres-read-only/  filesystem/
  docs/
    policy.md  clients.md  threat-model.md
  src/
    contracts/                  SHARED, frozen after M0
      types.ts                  JSON, tools, policy and pipeline results
      config.ts                 config interfaces, no runtime code
      confirm.ts                prompt, signed state, answers
      ports.ts                  interfaces between lanes
      errors.ts                 WicketErrorCode, WicketError
      cli.ts                    CommandModule, exit codes
      index.ts
    bin.ts                      SHARED, M0: stdout guard, then dynamic import of cli/
    cli/
      index.ts                  SHARED, frozen after M0: registers all six commands
      serve.ts  init.ts  lock.ts  budget.ts       LANE A (M0 stubs)
      test.ts  audit.ts                           LANE B (M0 stubs)
      compose.ts                LANE A: builds the singletons for serve and lock
    proxy/                      LANE A
      server.ts                 tools/list and tools/call handlers
      surface.ts                search and direct tool lists
      meta-tools.ts
      confirm-state.ts          SDK request-state codec, form and answer parsing
      http.ts
      stdout-guard.ts           SHARED, M0
    upstream/                   LANE A
      manager.ts  connection.ts  stdio-transport.ts
      era-probe.ts  era-cache.ts  list-changes.ts
    catalog/                    LANE A
      names.ts  project.ts  index.ts  search.ts  cache.ts
    importers/                  LANE A
      claude.ts  cursor.ts  codex.ts  json.ts  secrets.ts
    budget/                     LANE A
      measure.ts  tokenizer.ts
    config/                     LANE B
      schema.ts  load.ts  env.ts
    policy/                     LANE B
      compile.ts  evaluate.ts  path.ts  operators.ts  fold.ts
      validators/fs-path.ts  validators/url.ts  validators/sql.ts
      safe-regex.ts             RE2JS wrapper: fullMatch and search
    pipeline/                   LANE B
      pipeline.ts  confirm.ts  session-approvals.ts  nonces.ts  json.ts
    adapters/                   LANE B: side effects behind ports
      sql-parser.ts  sql-worker.ts  path-inspector.ts
    integrity/                  LANE B
      canonical.ts  lockfile.ts  diff.ts  schema-validator.ts
    redaction/                  LANE B
      known-values.ts  detectors.ts  redact.ts
    audit/                      LANE B
      writer.ts  reader.ts
    testing/                    LANE B
      suite.ts  coverage.ts
  test/
    fakes/                      SHARED, M0: one fake for every port
    fixtures/servers/           mock stdio and HTTP upstreams (LANE A)
    unit/                       mirrors src/, owned by the same lane
    security/                   LANE B
    e2e/                        LANE A
    search-quality/             LANE A
```

### 7.1 Shared contracts

These files land in M0, together with one fake for every port in `test/fakes/`. After that, each lane builds against interfaces and fakes and never imports from the other lane. Only `cli/compose.ts` and the command files import concrete implementations.

**Which seam solves what**

| Need | Seam | Implemented by | Used by |
| --- | --- | --- | --- |
| Connect lazily and verify live pins | `Catalog.ensureVerified`, `VerifiedPin` | A | Pipeline steps 4, 8 and 11 (B) |
| Keep exposed names and canonical IDs apart | `Catalog.resolveExposed`, `Catalog.resolveCanonical` | A | Pipeline step 3 (B) |
| Read config without importing the loader | `config.ts` | Types only | Both |
| Hash definitions in the catalog cache | `DefinitionHasher` | B | A |
| Read pins while building the catalog | `PinStore` | B | A |
| Quarantine tools with bad schemas | `SchemaValidator` | B | A and B |
| Sign and verify confirmation state | `ConfirmStateSigner`, `ConfirmStatePayload` | A | Proxy (A), with the payload defined by B |
| Redact progress, errors and stderr | `Redactor`, `onProgress` on `execute` | B | A and B |
| Record events outside the pipeline | `AuditWriter` | B | A and B |
| Add commands without editing one shared file | `CommandModule` stubs | M0 | Both |

**`types.ts`**

```ts
export type Json = null | boolean | number | string | readonly Json[] | { readonly [k: string]: Json };
export type JsonObject = { readonly [k: string]: Json };

/** Built only by catalog/names.ts. */
export type CanonicalToolId = string & { readonly __brand: 'CanonicalToolId' };

export interface ToolDefinition {
  readonly name: string;
  readonly title?: string;
  readonly description?: string;
  readonly inputSchema: JsonObject;
  readonly outputSchema?: JsonObject;
  readonly annotations?: JsonObject;
}

export type QuarantineReason = 'new' | 'changed' | 'invalid_name' | 'invalid_schema' | 'launch_changed';

export interface CatalogTool {
  readonly id: CanonicalToolId;
  readonly server: string;
  /** The pinned definition. Undefined until it is loaded from the cache or the server. */
  readonly definition?: ToolDefinition;
  readonly definitionHash: string;
  readonly state: 'available' | 'quarantined';
  readonly quarantineReason?: QuarantineReason;
  /** Copied from the server's config, so the schema check needs no config lookup. */
  readonly allowUnknownArguments: boolean;
}

export type Decision = 'allow' | 'confirm' | 'deny';

export interface RuleTrace {
  readonly rule: string;
  readonly effect: 'allow' | 'confirm' | 'deny' | 'require';
  readonly outcome: 'matched' | 'not_matched' | 'satisfied' | 'failed' | 'unclear';
  /** Must not contain raw argument values. */
  readonly detail?: string;
}

/** A rule ID, or the reserved entries "default" and "secrets.input". */
export interface ConfirmRequirement {
  readonly id: string;
  readonly remember: 'none' | 'session';
  readonly reason?: string;
}

export interface PolicyResult {
  readonly decision: Decision;
  /** All rules of the winning step, sorted by UTF-16 code units. Never empty. */
  readonly decidingRules: readonly string[];
  /** Always decidingRules[0]. For display only. */
  readonly decidedBy: string;
  /** All matching rules of any effect, sorted the same way. */
  readonly matched: readonly string[];
  readonly reason?: string;
  /** Every requirement that must be satisfied, sorted by id. Empty unless decision is "confirm". */
  readonly confirmRules: readonly ConfirmRequirement[];
  readonly trace: readonly RuleTrace[];
}

export interface UpstreamResult {
  readonly content: readonly JsonObject[];
  readonly structuredContent?: Json;
  readonly isError?: boolean;
  readonly _meta?: JsonObject;
}

export interface ProgressUpdate {
  readonly progress: number;
  readonly total?: number;
  readonly message?: string;
}
```

**`config.ts`**

```ts
import type { Decision, Json } from './types.js';

export type ServerConfig = StdioServerConfig | HttpServerConfig;

interface ServerCommon {
  readonly id: string;
  readonly start: 'lazy' | 'eager';
  readonly required: boolean;
  readonly connectTimeoutMs: number;
  readonly callTimeoutMs: number;
  readonly idleTimeoutMs: number | null;
  readonly summary?: string;
  readonly allowUnknownArguments: boolean;
}

export interface StdioServerConfig extends ServerCommon {
  readonly transport: 'stdio';
  readonly command: string;
  readonly args: readonly string[];
  readonly env: Readonly<Record<string, string>>;
  /** Values before ${VAR} expansion. The launch hash uses only these. */
  readonly unexpanded: { readonly args: readonly string[]; readonly envNames: readonly string[] };
}

export interface HttpServerConfig extends ServerCommon {
  readonly transport: 'http';
  readonly url: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly unexpanded: { readonly url: string; readonly headerNames: readonly string[] };
}

export interface SurfaceConfig {
  readonly mode: 'search' | 'direct';
  readonly expose: readonly string[];
  readonly searchLimit: number;
}

export interface LockConfig {
  readonly file: string;
  readonly required: boolean;
  readonly onChange: 'block' | 'warn';
  readonly refreshMs: number;
}

export interface ConfirmConfig {
  readonly unavailable: 'deny' | 'allow';
  readonly timeoutMs: number;
}

export interface SecretsConfig {
  readonly input: 'deny' | 'confirm' | 'allow';
  readonly results: 'redact' | 'deny' | 'allow';
  readonly entropy: 'off' | 'audit' | 'all';
  readonly ignoreEnv: readonly string[];
}

export interface AuditConfig {
  readonly arguments: 'redacted' | 'none';
  readonly onFailure: 'deny' | 'continue';
  readonly maxFileBytes: number;
  readonly maxFiles: number;
}

export interface LimitsConfig {
  readonly maxArgumentBytes: number;
  readonly maxResultBytes: number;
  readonly maxConcurrentCalls: number;
  readonly maxArrayItems: number;
  readonly maxObjectKeys: number;
}

export interface FsPathCheck {
  readonly within: readonly string[];
  readonly base?: string;
  readonly excludeGlobs: readonly string[];
  readonly resolveSymlinks: boolean;
}

/** An omitted key stays undefined, because its meaning depends on the rule's effect. */
export interface UrlCheck {
  readonly schemes?: readonly string[];
  readonly hosts?: readonly string[];
  readonly ports?: readonly number[] | 'any';
}

export interface SqlCheck {
  readonly dialect: 'postgres';
  readonly mode: 'read_only';
  readonly allowFunctions: readonly string[];
  readonly allowShow: boolean;
  readonly maxBytes: number;
}

export type Scalar = string | number | boolean | null;

export type Operator =
  | { readonly op: 'equals' | 'not_equals'; readonly value: Scalar }
  | { readonly op: 'in' | 'not_in'; readonly values: readonly Scalar[] }
  | { readonly op: 'glob' | 'not_glob' | 'regex' | 'not_regex'; readonly pattern: string }
  | { readonly op: 'range'; readonly min?: number; readonly max?: number }
  | { readonly op: 'max_length'; readonly value: number }
  | { readonly op: 'exists'; readonly value: boolean }
  | { readonly op: 'fs_path'; readonly check: FsPathCheck }
  | { readonly op: 'url'; readonly check: UrlCheck }
  | { readonly op: 'sql'; readonly check: SqlCheck };

export interface ConditionConfig {
  readonly path: string;
  readonly optional: boolean;
  readonly allowEmpty: boolean;
  readonly operator: Operator;
}

interface RuleCommon {
  readonly id: string;
  /** Never empty. */
  readonly tools: readonly string[];
  readonly reason?: string;
}

export type RuleConfig =
  | (RuleCommon & { readonly effect: 'allow' | 'deny' | 'require'; readonly when?: readonly ConditionConfig[] })
  | (RuleCommon & {
      readonly effect: 'confirm';
      readonly when?: readonly ConditionConfig[];
      readonly remember: 'none' | 'session';
    })
  | (RuleCommon & {
      readonly effect: 'redact';
      readonly patterns: readonly { readonly name: string; readonly regex: string }[];
    });

export interface WicketConfig {
  readonly version: 1;
  readonly unsafe: boolean;
  readonly surface: SurfaceConfig;
  readonly servers: ReadonlyMap<string, ServerConfig>;
  readonly defaults: { readonly action: Decision; readonly remember: 'none' | 'session' };
  readonly lock: LockConfig;
  readonly confirm: ConfirmConfig;
  readonly secrets: SecretsConfig;
  readonly audit: AuditConfig;
  readonly limits: LimitsConfig;
  readonly rules: readonly RuleConfig[];
}

/** A configured value and where it came from. Never logged. */
export interface ConfiguredValue {
  readonly server: string;
  readonly setting: 'env' | 'header' | 'url' | 'arg';
  readonly name: string;
  readonly variables: readonly string[];
  readonly value: string;
}

export interface LoadedConfig {
  readonly config: WicketConfig;
  readonly path: string;
  /** Hash of the unexpanded file. Names the state directory. */
  readonly configHash: string;
  readonly configuredValues: readonly ConfiguredValue[];
  readonly warnings: readonly string[];
}

export interface ConfigLoader {
  load(path: string, env: Readonly<Record<string, string | undefined>>): Promise<LoadedConfig>;
  /** Validates and formats a new file for init. Input uses the YAML key names. */
  render(file: { readonly [k: string]: Json }, comments: Readonly<Record<string, string>>): string;
}
```

**`confirm.ts`**

```ts
/** Signed by the proxy, readable by the client. Never holds argument values. */
export interface ConfirmStatePayload {
  readonly v: 1;
  readonly callDigest: string;
  readonly definitionHash: string;
  readonly policyHash: string;
  /** Sorted by UTF-16 code units. */
  readonly confirmRules: readonly string[];
  readonly allowSessionPermitted: boolean;
  readonly nonce: string;
}

/** Built only by proxy/confirm-state.ts after the signature and expiry were checked. */
export type VerifiedConfirmState = ConfirmStatePayload & { readonly __brand: 'VerifiedConfirmState' };

export interface ConfirmPrompt {
  /** Complete dialog text, already redacted, escaped and shortened. */
  readonly message: string;
  /** Exactly the values to offer in the form. */
  readonly choices: readonly ('allow_once' | 'allow_session' | 'deny')[];
  readonly state: ConfirmStatePayload;
}

/** What the client sent back. "invalid" covers every answer outside the form's schema. */
export type ConfirmAnswer = 'allow_once' | 'allow_session' | 'deny' | 'declined' | 'cancelled' | 'invalid';

export interface ConfirmReply {
  readonly state: VerifiedConfirmState;
  readonly answer: ConfirmAnswer;
}

/**
 * Wraps the SDK's createRequestStateCodec. TContext is the SDK's ServerContext,
 * kept generic so that contracts/ does not import the SDK.
 * verify is passed as ServerOptions.requestState.verify. It runs before the tool
 * handler, resolves with the payload, and throws on any failure.
 */
export interface ConfirmStateSigner<TContext> {
  mint(payload: ConfirmStatePayload, ctx: TContext): Promise<string>;
  verify(state: string, ctx: TContext): Promise<VerifiedConfirmState>;
}

export interface SessionApprovals {
  /** True only if every rule has a stored approval for this key. */
  coversAll(key: SessionKey, rules: readonly string[]): boolean;
  remember(key: SessionKey, rules: readonly string[]): void;
}

export interface SessionKey {
  readonly tool: string;
  readonly definitionHash: string;
  readonly policyHash: string;
}
```

**`ports.ts`**

```ts
import type { ConfiguredValue, ServerConfig } from './config.js';
import type { ConfirmPrompt, ConfirmReply } from './confirm.js';
import type { WicketErrorCode } from './errors.js';
import type {
  CanonicalToolId, CatalogTool, Decision, Json, JsonObject, PolicyResult, ProgressUpdate,
  ToolDefinition, UpstreamResult,
} from './types.js';

/** Proof that a live definition matched the lockfile on one connection generation. */
export interface VerifiedPin {
  readonly tool: CanonicalToolId;
  readonly definitionHash: string;
  readonly generation: number;
}

export interface Catalog {
  /** Names on the current surface only: direct mode, or "expose" entries. Never normalizes. */
  resolveExposed(name: string): CatalogTool | undefined;
  /** Canonical IDs only. Used by wicket_call. Never normalizes. */
  resolveCanonical(id: string): CatalogTool | undefined;
  /**
   * Connects if needed, lists live tools and compares them with the lockfile.
   * Shares one attempt between concurrent callers. Throws WicketError with
   * TOOL_QUARANTINED, UPSTREAM_UNAVAILABLE or UPSTREAM_AUTH_REQUIRED.
   */
  ensureVerified(tool: CanonicalToolId, signal: AbortSignal): Promise<VerifiedPin>;
  list(): readonly CatalogTool[];
  onVisibleChange(listener: () => void): () => void;
}

export interface UpstreamCaller {
  /**
   * Refuses before sending if pin.generation is no longer current.
   * Throws WicketError; for UPSTREAM_ERROR it carries the raw message and data,
   * which only the pipeline may read, in order to redact them.
   */
  call(tool: CatalogTool, args: JsonObject, opts: {
    readonly pin: VerifiedPin;
    readonly signal: AbortSignal;
    readonly onProgress?: (p: ProgressUpdate) => void;
  }): Promise<UpstreamResult>;
}

export interface PolicyEngine {
  readonly hash: string;
  evaluate(tool: CanonicalToolId, args: JsonObject): Promise<PolicyResult>;
  /** Argument-free hint, used to hide tools and label search results. */
  outlook(tool: CanonicalToolId): Decision | 'conditional';
}

export interface DefinitionHasher {
  /** SHA-256 of the RFC 8785 form, as "sha256:<hex>". */
  definition(def: ToolDefinition): string;
  launch(server: ServerConfig): string;
  text(value: string): string;
}

export interface PinnedServer {
  readonly launch: string;
  readonly instructions?: string;
  readonly tools: ReadonlyMap<string, PinnedTool>;
}

export interface PinnedTool {
  readonly definition: string;
  readonly description?: string;
  readonly inputSchema: string;
}

export interface PinStore {
  server(id: string): PinnedServer | undefined;
}

export interface Lockfile extends PinStore {
  diff(live: ReadonlyMap<string, LiveServer>): readonly LockChange[];
  /** Writes only accepted changes, atomically. */
  write(accepted: readonly LockChange[]): Promise<void>;
}

export interface LiveServer {
  readonly config: ServerConfig;
  readonly instructions?: string;
  readonly tools: readonly ToolDefinition[];
}

export interface LockChange {
  readonly server: string;
  readonly tool?: string;
  readonly kind: 'added' | 'changed' | 'removed' | 'launch' | 'instructions';
  /** Escaped for terminals. */
  readonly display: string;
  readonly warnings: readonly string[];
}

export interface SchemaValidator {
  /** Used by the catalog to quarantine tools whose schema cannot be compiled. */
  check(schema: JsonObject): { readonly ok: true } | { readonly ok: false; readonly reason: string };
  validateInput(tool: CatalogTool, args: JsonObject):
    { readonly ok: true } | { readonly ok: false; readonly message: string };
  validateOutput(tool: CatalogTool, value: Json): boolean;
}

export interface RedactionCount {
  readonly type: string;
  readonly count: number;
}

export interface Redacted<T> {
  readonly value: T;
  readonly found: readonly RedactionCount[];
  readonly unscanned: boolean;
}

export interface Redactor {
  /** For logs, dialogs and receipts. Always active. */
  text(value: string): Redacted<string>;
  args(value: JsonObject): Redacted<JsonObject>;
  /** For data on its way to the model. Applies redact rules for the tool. */
  result(tool: CanonicalToolId, value: UpstreamResult): Redacted<UpstreamResult>;
  progress(tool: CanonicalToolId, value: ProgressUpdate): Redacted<ProgressUpdate>;
  error(tool: CanonicalToolId, value: { message: string; data?: Json }): Redacted<{ message: string; data?: Json }>;
  /** Step 6 of the pipeline. */
  findInArgs(value: JsonObject): readonly RedactionCount[];
}

export type RedactorFactory = (values: readonly ConfiguredValue[]) => Redactor;

export interface AuditWriter {
  /** Resolves after the record is written. Rejects if it could not be written. */
  write(record: AuditRecord): Promise<void>;
  newReceiptId(): string;
}

export type AuditRecord = {
  readonly v: 1;
  readonly event: 'decision' | 'outcome' | 'confirm_state_rejected';
  readonly receipt: string;
  readonly ts: string;
} & { readonly [k: string]: Json };

export type CallTarget =
  | { readonly kind: 'exposed'; readonly name: string }
  | { readonly kind: 'canonical'; readonly id: string };

export type PipelineResult =
  | { readonly kind: 'result'; readonly result: UpstreamResult; readonly receipt: string }
  | {
      readonly kind: 'refused';
      readonly code: WicketErrorCode;
      readonly message: string;
      readonly receipt: string;
    }
  | { readonly kind: 'needs_confirmation'; readonly prompt: ConfirmPrompt };

export interface CallPipeline {
  execute(req: {
    readonly target: CallTarget;
    readonly args: unknown;
    readonly connection: {
      readonly transport: 'stdio' | 'http';
      readonly canConfirm: boolean;
      readonly client?: { readonly name: string; readonly version?: string };
    };
    readonly confirmation?: ConfirmReply;
    readonly signal: AbortSignal;
    /** Receives only redacted updates. */
    readonly onProgress?: (p: ProgressUpdate) => void;
  }): Promise<PipelineResult>;
}

/** Runs outside policy/, so that policy/ stays free of processes and WebAssembly. */
export interface SqlParser {
  /** "unclear" covers exceptions, traps, timeouts and worker exits. */
  parse(sql: string): Promise<{ readonly ok: true; readonly ast: Json } | { readonly ok: false; readonly reason: 'syntax' | 'unclear' }>;
}

/** The only filesystem access that policy/ has. */
export interface PathInspector {
  inspect(path: string): Promise<
    | { readonly kind: 'missing' }
    | { readonly kind: 'entry' }
    | { readonly kind: 'symlink'; readonly target: string }
    | { readonly kind: 'error' }
  >;
}

export interface Logger {
  /** Fields are redacted before output. Writes to stderr only. */
  log(level: 'error' | 'warn' | 'info' | 'debug', message: string, fields?: JsonObject): void;
}
```

**`errors.ts` and `cli.ts`**

```ts
export type WicketErrorCode =
  | 'UNKNOWN_TOOL' | 'TOOL_QUARANTINED' | 'INVALID_ARGUMENTS' | 'POLICY_DENIED'
  | 'CONFIRM_UNAVAILABLE' | 'CONFIRM_DECLINED' | 'AUDIT_UNAVAILABLE'
  | 'UPSTREAM_UNAVAILABLE' | 'UPSTREAM_AUTH_REQUIRED' | 'UPSTREAM_ERROR'
  | 'UPSTREAM_OUTCOME_UNKNOWN' | 'RESULT_BLOCKED';

export class WicketError extends Error {
  readonly code: WicketErrorCode;
  /** Raw upstream data. Must pass through Redactor.error before any use. */
  readonly unsafeUpstream: { readonly message: string; readonly data?: unknown } | undefined;
  constructor(code: WicketErrorCode, message: string, unsafeUpstream?: { message: string; data?: unknown }) {
    super(message);
    this.code = code;
    this.unsafeUpstream = unsafeUpstream;
  }
}

export type ExitCode = 0 | 1 | 2 | 3 | 4 | 70 | 130 | 143;

export interface CommandIo {
  readonly stdout: (text: string) => void;
  readonly stderr: (text: string) => void;
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly isTty: boolean;
  readonly signal: AbortSignal;
}

export interface CommandModule {
  readonly name: 'serve' | 'init' | 'lock' | 'test' | 'budget' | 'audit';
  readonly summary: string;
  readonly options: readonly { readonly flags: string; readonly description: string; readonly repeatable?: boolean }[];
  run(options: Readonly<Record<string, unknown>>, io: CommandIo): Promise<ExitCode>;
}
```

**CLI stubs.** In M0, `src/cli/index.ts` registers all six commands through dynamic imports, with the options from section 4. Each command file exports a `CommandModule` whose `run` prints `mcp-wicket <command>: not implemented yet` to stderr and returns 70. Later milestones replace only the body of their own file, so nobody edits `index.ts`. A contract test checks that the six names and all documented flags are registered.

M0 is done only when `tsc` accepts these files together with all fakes.

### 7.2 Ownership rules

- Lane A owns protocol, processes, discovery and the commands `serve`, `init`, `lock` and `budget`. Lane B owns config, policy, integrity, data protection and the commands `test` and `audit`.
- A lane does not edit the other lane's files. It opens an issue or a contracts pull request.
- Changes to `src/contracts/`, `src/cli/index.ts`, `test/fakes/`, `package.json` or `package-lock.json` are separate small pull requests that both lanes rebase onto.
- `pipeline/` imports `UpstreamCaller` as an interface. It never imports from `upstream/`.
- `policy/` is free of network, process and MCP SDK imports. Filesystem access and SQL parsing come in through the injected `PathInspector` and `SqlParser` ports. Their implementations live in `adapters/`.
- ESLint import rules enforce these boundaries.

---

## 8. Verification, CI and cloud-agent workflow

### 8.1 Mock upstreams

| Fixture | Behavior |
| --- | --- |
| `basic-stdio` | Echo, add, slow and failing tools, in both protocol eras |
| `basic-http` | The same tools over Streamable HTTP; records received headers |
| `exits-on-probe` | A legacy stdio server that exits on any request before `initialize`, as Rust SDK servers do. Variants: stays silent; starts a grandchild; crashes on `initialize` too. |
| `modern-listen` | A `2026-07-28` server over stdio and HTTP that serves `subscriptions/listen` and can drop the stream |
| `auth-wall` | HTTP server that answers `401` with a `WWW-Authenticate` challenge, or `403` with `insufficient_scope` |
| `noisy-stdio` | Prints banners, partial lines and invalid JSON to stdout |
| `mutating` | Changes a description, schema or tool set after a trigger |
| `crashing` | Exits before connect, during a call, or after a side effect |
| `stubborn` | Ignores stdin close and SIGTERM, and starts a grandchild |
| `leaky` | Returns fake secrets in text, structured data, keys, resource links, embedded resource URIs, progress, and JSON-RPC error `message` and `data` |
| `large-catalog` | 150 tools over several pages, including name collisions |
| `hostile` | Repeated cursors, huge schemas, regex bombs, invisible Unicode |

Every fixture records the calls it receives. A denial test MUST assert that the upstream received **zero** calls. Checking the error text alone is not enough.

All fake secrets are built at runtime from parts, so secret scanners do not flag the repository.

### 8.2 Test suites

| Suite | Focus |
| --- | --- |
| Unit | Condition tables, config errors, name mapping, canonical JSON vectors from RFC 8785, importers |
| Property | Rule order never changes a decision, `decidedBy`, `decidingRules` or `matched`; an empty array and a missing path give the same result unless `allow_empty` is set; adding a `deny` or `require` never loosens one; every entry point gives the same decision; the evaluator never throws |
| Bypass regressions | One file per threat group in section 6.12. Every confirmed bypass adds a case before its fix. |
| Rug pull | Changed description, nested schema field, annotation, new tool, swap after reconnect, swap between listing and call, swap while a confirmation is open, added `x-mcp-header` |
| Era and list changes | `exits-on-probe` variants during `lock` and first `serve`; a crash is never cached as legacy; no probe process survives; every row of both tables in section 5.9 |
| Confirmation | Accept, decline, cancel, timeout, no capability, changed arguments, replay, expired or forged state, policy change, full nonce store; the two-rule example in section 6.8; `allow_session` returned when not offered; one shortened value in a short dialog; a secret finding combined with the default |
| Redaction | Every detector on every surface in section 6.9; URL passwords and `Basic` credentials; Base64, Base64URL and percent-encoded known values; benign values such as `NODE_ENV: production` cause no finding; clean text stays unchanged |
| Stdout | Parse every stdout byte of a real process as JSON-RPC while fixtures and dependencies try to print |
| End to end | Built CLI as a child process with the official SDK client, in both eras and both surfaces |
| HTTP security | Bad Host, any Origin, missing token, wrong token of equal and different length, oversized body |
| Lifecycle | Client disconnect with a stubborn upstream, crash, backoff, circuit, cancellation, no duplicate writes, no surviving process group |
| Search quality | Recall at 5 on tuned and held-out queries |
| Budget | Four-tool surface stays under 900 tokens; counts are stable |
| Package | Install the packed tarball in an empty directory and run `--version`, `init` and a stdio handshake |

**Required bypass cases.** Each of these is a named test, and each denial asserts zero upstream calls:

| Group | Cases |
| --- | --- |
| `bypass/paths` | Link to `.env`; link chain through `.env`; `.env/`, `./.env`, `//.env`, `.ENV`; file below `.env.d/`; dangling link to an outside target; relative, absolute and looping links; `/work/site-old`; `..`; a root below `/tmp` on macOS (must **pass** for normal files); a hop limit of 40; unreadable directory |
| `bypass/urls` | The metadata rule over `http`, other ports, trailing dot, decimal, octal, hexadecimal, shortened and IPv4-mapped forms; `https://@host/` and `https://:@host/`; tab, CR, LF, leading and trailing spaces; backslashes; `https:/host`; Unicode full stops; port 8443 with `ports` omitted, in `allow` and in `deny`; `a.b.docs.example.com` and `docs.example.com` against the wildcard |
| `bypass/sql` | NUL at the start, middle and end; input one byte over the limit; comments; multiple statements; dollar quoting; writes in nested CTEs; `EXPLAIN (ANALYZE)`, `EXPLAIN (ANALYZE false)`, `EXPLAIN EXECUTE`; `SELECT INTO`; locking clauses; volatile functions with and without `pg_catalog`; `"COUNT"()`; functions in `LATERAL` and `ROWS FROM`; `SHOW`; invalid syntax; 50,000 nested parentheses, followed by a normal query that must still work |
| `bypass/wildcards` | The table in section 6.5 for every effect; `deny` with `not_in` on `[]`, on an omitted array, and on an element without the leaf |
| `bypass/entrypoints` | An exposed name passed to `wicket_call`; a canonical ID passed to `tools/call`; an unexposed name in `search` mode |
| `bypass/redos` | `uniqueItems` with an array over the limit; nested local `$ref` expansion; `pattern` and `patternProperties` with catastrophic patterns |

Fuzzing uses `fast-check` with 200 runs per property on pull requests and 20,000 nightly. Failures print the seed.

Coverage gates: 95% branch coverage for `policy/`, `pipeline/`, `integrity/` and `redaction/`, and 80% elsewhere. Coverage does not replace the denial assertions above.

Performance budgets, measured on the CI Linux runner: median policy evaluation under 1 ms for 100 rules without SQL, and median added stdio round-trip time under 10 ms. These start as reported numbers and become gates once the variance is known.

### 8.3 GitHub Actions

`.github/workflows/ci.yml`:

```yaml
name: CI
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
concurrency:
  group: ci-${{ github.ref }}
  cancel-in-progress: true
jobs:
  check:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v7      # replace tags with full commit SHAs in M0
        with: { persist-credentials: false }
      - uses: actions/setup-node@v7
        with: { node-version: 24, cache: npm }
      - run: npm ci --ignore-scripts
      - run: npm run format:check
      - run: npm run lint
      - run: npm run typecheck
      - run: npm run build
      - run: npm run check:generated     # config schema matches the source
      - run: npm run check:deps          # lifecycle hooks only, exact versions
      - run: npm run check:style         # no em dashes in docs
  test:
    needs: check
    strategy:
      fail-fast: false
      matrix:
        os: [ubuntu-latest, macos-latest]
        node: [22, 24, 26]
        exclude:
          - { os: macos-latest, node: 22 }
          - { os: macos-latest, node: 26 }
    runs-on: ${{ matrix.os }}
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@v7
        with: { persist-credentials: false }
      - uses: actions/setup-node@v7
        with: { node-version: "${{ matrix.node }}", cache: npm }
      - run: npm ci --ignore-scripts
      - run: npm run build
      - run: npm test
      - run: npm run test:security
      - run: npm run test:e2e
      - run: npm run test:package
```

Other workflows:

- **`nightly.yml`**: long fuzz runs, `npm audit`, and tests against the latest SDK release without committing the upgrade.
- **`codeql.yml`**: JavaScript and TypeScript analysis.
- **`release.yml`**: runs on `v*` tags. A build job with read-only permissions tests and packs one tarball. A separate job in a protected `npm` environment, with `id-token: write`, publishes that exact tarball using npm trusted publishing and provenance. No long-lived npm token is stored. It verifies that the tag matches `package.json` and creates the GitHub release from `CHANGELOG.md`.

The first npm release may need a manual publish before trusted publishing can be configured. Check npm's current requirements during M6.

### 8.4 `AGENTS.md`

Copy this into the repository:

````markdown
# AGENTS.md

mcp-wicket is a local MCP proxy that enforces argument-level policy and reduces
tool-schema context. It is security software. A wrong "allow" is worse than a
wrong "deny".

## Before you start

1. Read the design sections named in your task. `docs/threat-model.md` is
   required for any change in `policy/`, `pipeline/`, `integrity/`,
   `redaction/`, `audit/` or `proxy/`.
2. Check which lane owns the files. Do not edit the other lane's files.
3. Keep one milestone item per pull request.

## Commands

    npm ci --ignore-scripts
    npm run lint
    npm run typecheck
    npm test -- path/to/file.test.ts
    npm run test:security
    npm run test:e2e        # needs npm run build first

Run focused tests while working. Let CI run the full matrix. Docker is not
needed.

## Invariants

- Only `pipeline/` calls an upstream tool. No shortcuts for meta-tools, pinned
  tools or tests.
- Uncertainty never grants access. Parse errors, wrong types and exceeded
  limits follow the table in `docs/policy.md`.
- Check, hash and forward the same frozen arguments.
- Every matching `confirm` rule must be satisfied. One approval never stands in
  for another rule.
- Everything from an upstream that reaches the model is redacted first,
  including progress, errors and resource links.
- Never open a session with the SDK's `mode: 'auto'` on our stdio transport. Use
  the disposable probe.
- Tool names are matched exactly. Never trim, lowercase or normalize them.
- In stdio mode, stdout carries MCP messages only. Use the logger.
- Never log raw arguments, results, headers or environment values.
- Never use `RegExp` on a pattern that came from config or an upstream server.
  Use the RE2JS wrapper: `fullMatch` for policy, `search` for JSON Schema.
- Never retry a tool call after it was sent.
- Server descriptions, annotations and results are untrusted input.

## Tests

- A bug fix starts with a test that fails without the fix.
- A denial test asserts that the mock upstream received zero calls.
- Do not weaken a security test to make a change pass. Explain the conflict in
  the pull request instead.
- Build fake secrets at runtime. Never commit realistic tokens.
- Report skipped or failing tests honestly.

## Code

- TypeScript strict mode, ESM, no `any` outside SDK adapters.
- New runtime dependencies need a reason, a license check and a maintainer's
  agreement.
- Change `src/contracts/`, `src/cli/index.ts`, `package.json` and
  `package-lock.json` in separate pull requests.
- Update `CHANGELOG.md` for user-visible changes.

## Writing

- Plain, short sentences. No hype. Never use em dashes.
- Never claim a token saving without the command and fixture that produced it.
- Never call wicket a sandbox.

## Pull requests

State what changed, why, how it was tested, and any remaining risk. Disclose
AI assistance. Do not publish packages, create tags or change repository
settings.
````

### 8.5 Milestones

Lanes A and B can run in parallel after M0.

| ID | Lane | Deliverable | Depends on | Done when |
| --- | --- | --- | --- | --- |
| M0 | Shared | Scaffold, all contract files from section 7.1, fakes for every port, stubs for all six commands, stdout guard, CI, `basic-stdio`, `basic-http` and `exits-on-probe` fixtures, spikes | Any override of section 9.2 | CI is green, contracts and fakes type-check, all six stubs run, and each spike has a short written result |
| A1 | A | Stdio transport, era probe and cache, upstream manager, list-change handling | M0 | Noisy, crashing, stubborn, `exits-on-probe`, `modern-listen` and `auth-wall` fixtures pass; no processes remain |
| B1 | B | Config loader, condition operators, rule evaluator | M0 | Decision tables and property tests pass |
| A2 | A | Catalog, names, cache, search index | M0 | Collision tests and search gate pass, using the fake `DefinitionHasher` and `PinStore` |
| B2 | B | Path, URL and SQL validators, SQL worker, path inspector | B1 | Bypass suites pass |
| B3 | B | Canonical JSON, lockfile, diff, schema validator | M0 | RFC vectors and offline drift tests pass |
| B4 | B | Redaction and receipts | M0 | Every detector passes on every surface; benign config values cause no findings |
| B5 | B | Call pipeline, confirmation, session approvals and nonces, with a fake catalog and upstream | B1, B3, B4 | Zero-call assertions, multi-rule confirmation and replay tests pass |
| A3 | A | Client-facing server, both surfaces, stdio and HTTP | A1, A2, B5 | Handshakes pass in both eras; entry points agree |
| A4 | A | `serve` and `lock` commands | A3, B3 | Live rug-pull tests pass end to end |
| B6 | B | `test` and `audit` commands | B1, B4 | Suite, coverage and JSON output tests pass |
| A5 | A | `init` importers, backup and restore | M0; B1 for the final `ConfigLoader.render` check | Dry run changes nothing; restore is byte-identical; all three notes appear when they should |
| A6 | A | `budget` command | A2, A4 | Fixture counts are stable; losses are reported honestly |
| M5 | Shared | Independent security review and fixes | All above | No open high-severity finding |
| M6 | Shared | README, examples, demo, release | M5 | Packed tarball works on clean Linux and macOS runners |

B6 fills in `cli/test.ts` and `cli/audit.ts`. Because M0 already registered every command, no milestone after M0 edits `cli/index.ts`.

Until B5 is done, Lane A runs A1, A2 and A5 in parallel with Lane B's B1 to B4. A3 can start against the fake `CallPipeline`, but it is only complete with the real one.

**M0 spikes**

1. `serveStdio` with a custom transport and the low-level `Server` handles both eras. A discarded probe instance does not trigger shutdown.
2. A confirmation completes through `inputRequired` on a modern connection and through the SDK shim on a legacy stdio connection. `requestState.verify` runs before the handler, and its payload reaches the handler, on both.
3. The disposable-child probe classifies `exits-on-probe`, a silent legacy server and a modern server correctly with wicket's transport. A fresh child then connects with `prior`, and no probe process survives.
4. `client.listen` works on a connection made with a modern `prior`. `sendToolListChanged()` on modern stdio and `handler.notify.toolsChanged()` on modern HTTP reach an open listen stream.
5. Ajv works with RE2JS for both `pattern` and `patternProperties` in draft 2020-12, with search semantics, and the limit on expanded `$ref` nodes holds.
6. `libpg-query` exposes enough AST detail to reject every case in the SQL suite, and its load time is acceptable.
7. `libpg-query` in a worker: confirm the truncation at NUL, trigger a trap with deeply nested SQL, recover with a new worker, and verify that no byte reaches file descriptor 1 on errors.
8. The `toolDefinition` option of `callTool` triggers `Mcp-Param-` mirroring from a cached definition.
9. The packaged CLI starts under `npx` on Node 22, 24 and 26.

If a spike fails, update this document before building on the assumption. If spike 6 or 7 fails, remove the `sql` operator from v0.1. Do not replace it with a regex.

**Order if scope must shrink:** cut HTTP serving first, then `init --install`, then session approvals, then `redact` rules. Never cut pinning, the single pipeline, `test`, redacted receipts or the bypass suite.

**Task brief template for a cloud agent**

```text
Milestone:       B2
Files you own:   src/policy/validators/**, src/adapters/**, test/unit/policy/validators/**,
                 test/security/bypass/{paths,urls,sql}.test.ts
Read first:      AGENTS.md, design sections 6.5 and 6.6
Do not change:   src/contracts/**, src/cli/index.ts, test/fakes/**,
                 package.json, other lanes' files
Acceptance:      the "Done when" column for this milestone, plus green CI
Return:          pull request link, test results, unresolved risks
```

Every change to `policy/`, `pipeline/`, `integrity/` or `redaction/` gets a review from an agent or person who did not write it. The reviewer gets the diff and the threat table and is asked to find a bypass.

### 8.6 Release checklist

- [ ] All milestones complete and CI green on the release commit.
- [ ] Independent security review recorded.
- [ ] Manual checks in at least three real clients, including one approval dialog and one headless denial. Record client versions and whether each supports form elicitation. Publish the result in `docs/clients.md`.
- [ ] README savings figures reproduced from a committed fixture.
- [ ] Limitations from section 6.2 visible in the README and `SECURITY.md`.
- [ ] Private vulnerability reporting enabled.
- [ ] Tarball inspected: no tests, source maps with local paths, or stray files.
- [ ] `npx mcp-wicket@0.1.0 init --from json` works in an empty directory.

---

## 9. Decisions

### 9.1 Settled decisions

| Topic | Decision | Reason |
| --- | --- | --- |
| Main message | Tested argument policy first, context savings second | Major clients now defer tools themselves |
| Stack | TypeScript, SDK v2, Node 22.12 or later | Install friction, protocol support, supported runtimes |
| Precedence | `deny`, failed `require`, `confirm`, `allow`, default | Independent of file order |
| Generated default | `confirm` for unmatched calls | Safe, and usable in interactive clients |
| No approval channel | Deny | Unattended sessions must not gain access |
| SQL | Real PostgreSQL parser or no support | Keyword filters give false confidence |
| Lockfile | Required, explicit `lock` command | Pinning is a review step |
| Secrets in arguments | Ask or deny, never rewrite | Rewriting can corrupt data |
| Upstream instructions | Not forwarded | Untrusted text aimed at the model |
| Tool retries | Never after sending | Avoid duplicate side effects |
| Path and SQL checks | Only in `allow` and `require` | A negated safety check is easy to get wrong |
| Several `confirm` rules | All must be satisfied | One broad approval must not hide a specific rule |
| Stdio era detection | Own disposable child, then `prior` | Group cleanup needs a custom transport, which the SDK probes in place |
| Upstream tool-list changes | Listen or notification, plus polling | Polling is the only path that always works |
| Known secret values | Expanded variables and sensitive names only | Registering everything corrupts normal text |

### 9.2 Open decisions

The maintainer can still override these three before M0 starts. The rest of this document assumes the default in the second column, which is also the independent auditor's recommendation. If nobody objects before M0, the default stands.

| # | Question | Default in this document | Why | If overridden, change |
| --- | --- | --- | --- | --- |
| 1 | Which surface does `init` generate for clients that can defer tools themselves? | `direct` for `claude`, `cursor` and `codex`; `search` for `json`. `init` explains the choice and points to `mcp-wicket budget`. | Search mode on top of native deferral adds turns, hides the client's per-tool permissions, and can cost more tokens after a few lookups. The cost is a less dramatic savings demo. | Sections 4.4 and 5.4 |
| 2 | Is interactive OAuth to upstream servers part of v0.1? | No. It is the first v0.2 milestone. v0.1 reports `401` and scope challenges with a specific message and the code `UPSTREAM_AUTH_REQUIRED`. | Token storage, browser callbacks, discovery, client registration and refresh are a security subsystem of their own. Stdio servers and static tokens are enough to prove the policy idea. | Sections 3.1, 3.2 and 5.7, plus a new milestone |
| 3 | What happens to calls that match no rule in a generated config? | `confirm`, with `confirm.unavailable: deny`. `init` and a comment in the file say that clients without form elicitation will deny these calls until `allow` rules exist. | `allow` breaks the promise on the first day. `deny` blocks every read-only tool before the user wrote a rule. Some users may see two prompts, one from the client and one from wicket. | Sections 4.4, 4.9 and 6.8, Appendix A |

### 9.3 Accepted tradeoffs

1. **Quarantining new tools.** Users must run `lock` after a server upgrade. This is the cost of the protection. The error message gives the command to run.
2. **PostgreSQL only.** Other database users get no structural SQL rule. Dialects are added by demand, each with its own parser and bypass suite.
3. **`require` on a whole server.** A rule such as `no-env-files` also blocks tools that have no `path` argument. Users must narrow that rule's `tools` list to `path`-taking tools and write a separate `require` rule for tools with other path arguments (such as `source` and `destination`). A silent gap would be worse.
4. **A second process during `lock`.** Every stdio server is started twice, once for the era probe. The same happens on the first `serve` after a fresh clone. Servers with side effects at startup will show them twice.

---

## Appendix A: Worked decisions

Using the config in section 4.9:

| Call | Decision | Why |
| --- | --- | --- |
| `github.get_issue` | allow | `github-reads` |
| `github.create_pull_request` in `acme/web`, `draft: true` | allow | Allow matches and the requirement is met |
| The same call without `draft` | deny | A missing value does not satisfy `require` |
| The same call in `other/web`, `draft: true` | confirm | No allow rule matches, so the default applies. Denied if the client cannot show approvals. |
| `github.delete_file` | deny | `github-no-delete` |
| `warehouse.query` with `SELECT 1; DROP TABLE users` | deny | More than one statement |
| `warehouse.query` with a NUL character after `SELECT 1` | deny | Unclear before parsing, so `warehouse-read-only` is not satisfied |
| `warehouse.query` with `SELECT count(*) FROM orders` | allow | `count` is in the built-in function list |
| `warehouse.query` with `SELECT pg_catalog.pg_sleep(60)` | deny | The function is not on the list, and the schema prefix does not help |
| `files.read_file` with `/work/site/../.ssh/id_rsa` | deny | A `..` segment is unclear to `fs_path`, so `files-stay-in-site` is not satisfied |
| `files.read_file` with `/work/site/index.html` | allow | Both `require` rules are satisfied and `file-access` matches |
| `files.read_file` with `/work/site/.env.local` | deny | `no-env-files` is not satisfied |
| `files.read_file` with `/work/site/readme.txt`, a link to `.env` | deny | The resolved path is excluded by `no-env-files` |
| `files.read_file` with `/work/site/out.txt`, a dangling link to `/tmp/outside/pwn` | deny | The resolved path is outside the root, so both `require` rules fail. `decidedBy` is `files-stay-in-site`. |
| `files.write_file` with `/work/site/index.html` | confirm | `no-env-files` is satisfied, but no `allow` rule matches |
| `files.move_file` with `source` and `destination` | deny | The tool has no `path`, so `no-env-files` is not satisfied |

**Authoring guideline:** put hard limits in `require`, not only in the conditions of an `allow` rule. If a condition on an `allow` rule fails, the call falls through to the default, which may be `confirm`. A failed `require` always denies. The third and fourth pull-request rows show the difference. `docs/policy.md` MUST lead with this, and `mcp-wicket test` prints a note when a call reaches the default because an `allow` condition failed.

## Appendix B: Sources

Checked on 2026-12-24.

- MCP specification `2026-07-28`: [changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog), [versioning](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning), [multi round-trip requests](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr), [tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools), [stdio](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio), [Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http), [elicitation](https://modelcontextprotocol.io/specification/2026-07-28/client/elicitation)
- [MCP client best practices](https://modelcontextprotocol.io/docs/2026-07-28/develop/clients/client-best-practices)
- [MCP TypeScript SDK](https://github.com/modelcontextprotocol/typescript-sdk), including its [protocol versions](https://github.com/modelcontextprotocol/typescript-sdk/blob/main/docs/protocol-versions.md), [input required](https://github.com/modelcontextprotocol/typescript-sdk/blob/main/docs/servers/input-required.md) and [gateway](https://github.com/modelcontextprotocol/typescript-sdk/blob/main/docs/advanced/gateway.md) guides
- [Claude Code MCP documentation](https://code.claude.com/docs/en/mcp)
- [Cursor: dynamic context discovery](https://cursor.com/blog/dynamic-context-discovery)
- [Codex tool search default, third-party summary](https://codex.danielvaughan.com/2026/06/25/codex-cli-mcp-tool-search-default-livemcpbench-retrieval-bottleneck-scalable-discovery/) (secondary source; confirm against official release notes before quoting it in the README)
- [Node.js release schedule](https://github.com/nodejs/Release)
- [mcp-policyproxy](https://github.com/Eszetael/mcp-policyproxy), [mcpwall](https://github.com/saathvik-codes/mcpwall), [mcp-tool-search](https://github.com/KGT24k/mcp-tool-search)
- [RFC 8785: JSON Canonicalization Scheme](https://www.rfc-editor.org/rfc/rfc8785)
- SDK source, for behavior that the guides do not state: [stdio client transport](https://github.com/modelcontextprotocol/typescript-sdk/blob/main/packages/client/src/client/stdio.ts), [version negotiation](https://github.com/modelcontextprotocol/typescript-sdk/blob/main/packages/client/src/client/versionNegotiation.ts), [`serveStdio`](https://github.com/modelcontextprotocol/typescript-sdk/blob/main/packages/server/src/server/serveStdio.ts), [request-state codec](https://github.com/modelcontextprotocol/typescript-sdk/blob/main/packages/server/src/server/requestStateCodec.ts) and [parameter headers](https://github.com/modelcontextprotocol/typescript-sdk/blob/main/packages/core-internal/src/shared/mcpParamHeaders.ts). These were read on the `main` branch. The M0 spikes confirm them for the pinned release.
- SDK guides on [notifications](https://github.com/modelcontextprotocol/typescript-sdk/blob/main/docs/servers/notifications.md), [subscriptions](https://github.com/modelcontextprotocol/typescript-sdk/blob/main/docs/clients/subscriptions.md) and [legacy clients](https://github.com/modelcontextprotocol/typescript-sdk/blob/main/docs/serving/legacy-clients.md)

## Appendix C: Audit resolution

An independent audit on 2026-12-24 found seven blocking flaws. This revision addresses all of them. It has not been audited again.

| # | Finding | Resolution | Sections |
| --- | --- | --- | --- |
| 1 | Symlinks bypass path rules | `exclude_globs` on resolved paths, a segment walk that follows dangling links, resolved roots, `fs_path` only in `allow` and `require` | 4.9, 6.6, Appendix A |
| 2 | SQL parser input and function gaps | NUL and size checks before parsing, exact function allowlist even with `pg_catalog`, node allowlist, tree limits, replaceable worker | 6.6, 8.2 |
| 3 | URL rules fail open | Defaults depend on the effect, raw checks before parsing, strict IP and trailing-dot handling, defined ports | 6.6 |
| 4 | One `confirm` rule hides another | All matching rules must be satisfied, sorted deciding rules, offer and rule list bound into the signed state | 6.4, 6.8, 7.1 |
| 5 | Wildcard edge cases and redaction scope | Empty arrays count as missing, narrow `optional`, `allow_empty`, scoped known values, all upstream surfaces redacted | 6.5, 6.9 |
| 6 | Era probing and list changes | Disposable-child probe with `prior`, delivery tables per era, transport and surface | 5.2, 5.9 |
| 7 | Missing contract seams | Complete contract files, fakes for every port, all six command stubs in M0 | 7.1, 7.2, 8.5 |
