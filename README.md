# <picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/AryanRG/mcp-wicket/cf55257228189be5de29e124b25e37b39ea96b5a/assets/mark-dark.svg"><img src="https://raw.githubusercontent.com/AryanRG/mcp-wicket/cf55257228189be5de29e124b25e37b39ea96b5a/assets/mark-light.svg" width="28" height="28" alt=""></picture> mcp-wicket

Check MCP tool arguments against a YAML policy before the call reaches the server. Test the policy offline without credentials or model calls.

![PostgreSQL policy test. Estimating a SELECT is allowed. Running it with analysis requires confirmation. An UPDATE is denied.](https://raw.githubusercontent.com/AryanRG/mcp-wicket/cf55257228189be5de29e124b25e37b39ea96b5a/assets/demo.gif)

The [PostgreSQL policy](examples/postgres-readonly) allows a query estimate. Set `analyze: true` and PostgreSQL would run the query, so the policy asks for confirmation. Writes are denied either way.

[Recording source](assets/demo.tape) · [How `plan` runs `mcp-wicket test`](assets/demo.sh)

[Quickstart](#quickstart) · [Call pipeline](#fail-closed-call-pipeline) · [Token budget](#token-budget-measurement) · [Commands](#commands) · [Offline example](#try-the-example-offline) · [Docs](#documentation)

[![CI](https://github.com/AryanRG/mcp-wicket/actions/workflows/ci.yml/badge.svg)](https://github.com/AryanRG/mcp-wicket/actions/workflows/ci.yml) [![Open in Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/AryanRG/mcp-wicket/blob/main/examples/colab-demo.ipynb)

`mcp-wicket` controls only calls that pass through the proxy. An agent with shell access can go around it. See [limitations](#limitations).

```yaml
- id: warehouse-read-only
  effect: require
  tools: ["warehouse.query"]
  when:
    - { path: sql, sql: { dialect: postgres, mode: read_only } }
```

| Capability               | What `mcp-wicket` enforces                                                                                                                                                       |
| ------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Typed Argument Rules** | Structural validators for PostgreSQL AST (`libpg-query` WASM worker), symlink-safe `fs_path`, strict `url`, globs, and linear-time `RE2JS` regex.                                |
| **Definition Pinning**   | RFC 8785 and SHA-256 pin tool definitions. New or changed tools are quarantined by default. With `unsafe: true`, setting `lock.on_change` to `warn` permits changed definitions. |
| **Offline Policy CI**    | Run `mcp-wicket test --suite <path> --require-coverage` with virtual symlinks and no live servers or exported secrets.                                                           |
| **Context Budget**       | Use `direct` for native schema deferral or `search` for four compact meta-tools. On the [150-tool fixture](#token-budget-measurement), search starts at 439 `o200k_base` tokens. |
| **Redacted Receipts**    | Built-in detectors scan results, dialogs, errors, and per-process `0600` JSONL audit logs. Entropy checks apply to audit logs and dialogs by default.                            |

## Quickstart

Try the PostgreSQL policy from the demo with Node.js 22.12+, npm and curl on Linux or macOS. The downloads need internet access. The tests run offline without a database, credentials or a model.

```sh
(
  set -eu
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT
  cd "$work"
  policy=https://raw.githubusercontent.com/AryanRG/mcp-wicket/42d7aab10dacff518496edbe902edd7f636cf4c0/examples/postgres-readonly
  curl -fsSL "$policy/wicket.yaml" -o wicket.yaml
  curl -fsSL "$policy/wicket.test.yaml" -o wicket.test.yaml
  npm_config_ignore_scripts=true npx --yes mcp-wicket@0.1.0 test \
    --config wicket.yaml --suite wicket.test.yaml --require-coverage
)
```

Expect 12 passing cases covering all four rules. The suite checks that a read is allowed, the planner's `analyze: true` option needs approval and a write is denied. Schema checks are skipped because the example does not connect to a live server.

To connect your own tools, see [client setup and verification](docs/clients.md).

### Build from source

To build from source on Linux or macOS, use Node.js `^22.18.0 || ^24.11.0 || >=26.0.0` for the build and test fixtures.

```bash
git clone https://github.com/AryanRG/mcp-wicket.git
cd mcp-wicket
npm ci --ignore-scripts
npm run build
node dist/bin.js --version
```

You can now [try the example offline](#try-the-example-offline). To use your own servers, import an existing client configuration, such as Cursor's.

```bash
node dist/bin.js init --from cursor --write
```

Review the generated `wicket.yaml`. Export the values for its `${VAR}` placeholders in your shell before running `lock` or `budget`. Both commands connect to the configured servers. Review the definitions before accepting the lockfile.

```bash
node dist/bin.js lock
node dist/bin.js budget
```

`mcp-wicket` needs no account, sends no telemetry, and makes no model calls.

## Fail-closed call pipeline

A refusal stops the tool call locally. The proxy may still contact a server to verify its tool definitions. See the [full sequence](docs/design.md#63-call-pipeline).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/AryanRG/mcp-wicket/cf55257228189be5de29e124b25e37b39ea96b5a/assets/pipeline-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/AryanRG/mcp-wicket/cf55257228189be5de29e124b25e37b39ea96b5a/assets/pipeline-light.svg">
  <img alt="A failed definition, schema, policy, approval or receipt check stops the call. The proxy rechecks the live definition before forwarding and redacts results." src="https://raw.githubusercontent.com/AryanRG/mcp-wicket/cf55257228189be5de29e124b25e37b39ea96b5a/assets/pipeline-light.svg" width="100%">
</picture>

## Token budget measurement

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/AryanRG/mcp-wicket/cf55257228189be5de29e124b25e37b39ea96b5a/assets/budget-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/AryanRG/mcp-wicket/cf55257228189be5de29e124b25e37b39ea96b5a/assets/budget-light.svg">
  <img alt="Search starts at 439 tokens versus an estimated 784 with native deferral. After three lookups, search uses 1,599 versus 947." src="https://raw.githubusercontent.com/AryanRG/mcp-wicket/cf55257228189be5de29e124b25e37b39ea96b5a/assets/budget-light.svg" width="100%">
</picture>

Measured on the committed 150-tool fixture ([`test/fixtures/servers/large-catalog.ts`](test/fixtures/servers/large-catalog.ts)) using the `o200k_base` tokenizer (other models tokenize differently):

| How tools load                 | At start (`o200k_base`) | After 3 tool lookups (`o200k_base`) | vs. Eager (start / 3 calls) |
| ------------------------------ | ----------------------- | ----------------------------------- | --------------------------- |
| All schemas up front (eager)   | 8,513                   | 8,513                               | baseline                    |
| Client-native deferral (est.)  | 784                     | **947**                             | `-90.8%` / `-88.9%`         |
| `mcp-wicket`, `search` surface | **439**                 | 1,599                               | **`-94.8%`** / **`-81.2%`** |
| `mcp-wicket`, `direct` surface | 8,934                   | 8,934                               | `+4.9%` / `+4.9%`           |

- Compared with eager loading, `surface: { mode: search }` saves 8,074 tokens (94.8%) at session start and 6,914 tokens (81.2%) after 3 lookups.
- Compared with estimated client-native deferral, search saves 345 tokens (44.0%) at session start but costs 652 more tokens (+68.8%) after 3 lookups because search and describe responses add discovery overhead.

Set `surface: { mode: direct }` in `wicket.yaml` if your client already defers tool schemas. Direct mode exposes namespaced tools (`server__tool`, shortened for length or collisions) and preserves per-tool approvals. Set `surface: { mode: search }` if your client loads every schema up front. Both modes enforce the same policy, pinning, and redaction.

To reproduce these figures, [build from source](#quickstart) and run the local fixture from the repository root.

```bash
node dist/bin.js budget --config test/fixtures/budget-large-catalog.yaml --calls 3
```

Eager cost counts compact JSON of `name`, `description`, and `inputSchema` only; provider-specific wrappers are not visible to a proxy.

## Commands

For a [source build](#build-from-source), use `node dist/bin.js` wherever the table shows `mcp-wicket`.

| Command             | Purpose                                                                                                                                                                               |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `mcp-wicket init`   | Import servers from Claude Code, Cursor, Codex, or MCP JSON into `wicket.yaml` with literal secrets extracted to `${VAR}`. Supports dry run, `--write`, `--install`, and `--restore`. |
| `mcp-wicket lock`   | Connect to upstreams, review diffs (highlighting `x-mcp-header` annotations and invisible Unicode), and write RFC 8785 hashes to `wicket.lock.json`. Use `--check` in CI.             |
| `mcp-wicket serve`  | Run the proxy over stdio (default) or hardened loopback HTTP (`127.0.0.1` + `WICKET_HTTP_TOKEN`). Supports `--surface search`, `--surface direct`, and `--headless`.                  |
| `mcp-wicket test`   | Run offline policy suites (`--suite`) with `--require-coverage`, or trace a single call (`--tool`, `--args`). Needs no servers, no network, and no exported upstream secrets.         |
| `mcp-wicket budget` | Measure `o200k_base` tool-definition token cost per surface and compare against eager loading and estimated client-native deferral. Supports `--fail-over` for CI gates.              |
| `mcp-wicket audit`  | Read, filter, or `--tail` local redacted JSONL decision and outcome receipts offline.                                                                                                 |

## Try the example offline

Run the committed example policy and test suite with no upstream servers and no secrets exported:

```bash
node dist/bin.js test \
  --config examples/basic/wicket.yaml \
  --suite examples/basic/wicket.test.yaml \
  --require-coverage
```

For a single server, try [read-only PostgreSQL analytics](examples/postgres-readonly/),
[GitHub access for one organization](examples/github-scoped/), or
[filesystem access for one workspace](examples/filesystem-sandbox/).
Each example includes a policy, an offline suite, and setup instructions.

## Limitations

`mcp-wicket` checks MCP calls that pass through it. See [SECURITY.md](SECURITY.md) and [docs/threat-model.md](docs/threat-model.md) for the full threat model.

- **Not a sandbox:** an agent with shell or file write access can run an upstream server directly, edit `wicket.yaml`, or read tokens from the client config. Keep `wicket.yaml` and `wicket.lock.json` outside writable workspace roots and use your client's controls for built-in tools.
- **Server honesty:** pinning detects changes to a tool's declared definition. A server can change its behavior without changing that definition.
- **Process privileges:** stdio servers run with your OS user permissions. `mcp-wicket` checks MCP calls, not system calls.
- **Redaction coverage:** detectors find known configured values (and common encodings) and known token formats. They can miss split, encoded, binary, or unfamiliar secrets.
- **Prompt injection:** tool results can contain prompt injection. Policy constrains later tool calls, not arbitrary prose.
- **Confirmation provenance:** an accepted approval means the MCP client returned `accept`. Clients with hooks or auto-approval rules can answer without a person.
- **v0.1 scope:** interactive OAuth login to HTTP upstreams, Windows support, resources/prompts, and SQL dialects beyond PostgreSQL are deferred past v0.1.

## Documentation

| Guide                                       | Covers                                                                                                                         |
| ------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| [Policy reference](docs/policy.md)          | Authoring guidelines, rule precedence, `fs_path`, `url`, `sql`, `redact`, and offline CI testing                               |
| [Client setup guide](docs/clients.md)       | Claude Code, Cursor, Codex, generic clients, `direct` vs `search`, loopback HTTP, `--headless`, and client verification status |
| [Threat model](docs/threat-model.md)        | Trust boundaries, pipeline invariants, hardening details, and Milestone M5 security audit summary                              |
| [Basic example](examples/basic/wicket.yaml) | Starter policy and [offline test suite](examples/basic/wicket.test.yaml) (100% rule coverage)                                  |
| [Architecture & design](docs/design.md)     | Complete v0.1 design specification                                                                                             |
| Project docs                                | [CHANGELOG.md](CHANGELOG.md) · [SECURITY.md](SECURITY.md) · [LICENSE](LICENSE)                                                 |

## License

[MIT](LICENSE)
