<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/AryanRG/mcp-wicket/main/assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/AryanRG/mcp-wicket/main/assets/hero-light.svg">
  <img alt="mcp-wicket: Unit-tested argument-level permissions and context-budget proxy for MCP tools" src="https://raw.githubusercontent.com/AryanRG/mcp-wicket/main/assets/hero-light.svg" width="100%">
</picture>

<br>

[![CI](https://github.com/AryanRG/mcp-wicket/actions/workflows/ci.yml/badge.svg)](https://github.com/AryanRG/mcp-wicket/actions/workflows/ci.yml)
[![Node >=22.12](https://img.shields.io/badge/Node-%3E%3D22.12-14B8A6?style=flat-square&logo=nodedotjs)](https://nodejs.org/)
[![MCP 2026-07-28 & Legacy](https://img.shields.io/badge/MCP-2026--07--28%20%26%20Legacy-0F172A?style=flat-square)](docs/clients.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-2563EB?style=flat-square)](LICENSE)
[![Zero Telemetry](https://img.shields.io/badge/model%20calls-none-64748B?style=flat-square)](#limitations)

**[Quickstart](#quickstart) · [Call Pipeline](#fail-closed-call-pipeline) · [Token Budget](#token-budget-measurement) · [CLI Reference](#commands) · [Offline Example](#try-the-example-offline) · [Limitations](#limitations) · [Docs](#documentation)**

</div>

---

Your agent can read the production database. Can it run `DELETE`? It can open pull requests. In which repositories?

**`mcp-wicket`** is a local MCP proxy that checks every tool-call argument against a YAML policy you can review, version, and unit-test offline in CI, with zero upstream servers, zero network, and zero model calls.

```yaml
- id: warehouse-read-only
  effect: require
  tools: ["warehouse.query"]
  when:
    - { path: sql, sql: { dialect: postgres, mode: read_only } }
```

| Capability                 | What `mcp-wicket` enforces                                                                                                                                        |
| -------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Typed Argument Rules**   | Structural validators for PostgreSQL AST (`libpg-query` WASM worker), symlink-safe `fs_path`, strict `url`, globs, and linear-time `RE2JS` regex.                 |
| **Rug-Pull Pinning**       | Pins tool schemas, launch specs, and server instructions with RFC 8785 SHA-256 hashes. Drifted or invalid tools are quarantined immediately (`TOOL_QUARANTINED`). |
| **Offline Policy CI**      | Run `mcp-wicket test --require-coverage` in CI with virtual symlinks, zero live servers, and zero exported secrets.                                               |
| **Context-Budget Surface** | Choose `direct` (for clients with native schema deferral) or `search` (4 compact meta-tools, 439 `o200k_base` tokens at start).                                   |
| **Redacted Receipts**      | Layered known-value, format, and entropy redaction across tool results, dialogs, errors, and per-process `0600` JSONL audit logs.                                 |

## Quickstart

```bash
npx mcp-wicket init --from cursor --write   # import existing client servers with secrets extracted to ${VAR}
npx mcp-wicket lock                         # inspect upstream diffs and write RFC 8785 hashes to wicket.lock.json
npx mcp-wicket budget                       # measure o200k_base tool-definition token cost per surface
```

No account, no telemetry, no model calls.

`mcp-wicket` controls MCP calls that pass through it. It is not a sandbox: an agent with a shell can bypass it.

## Fail-closed call pipeline

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/AryanRG/mcp-wicket/main/assets/pipeline-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/AryanRG/mcp-wicket/main/assets/pipeline-light.svg">
  <img alt="mcp-wicket fail-closed 13-step call pipeline" src="https://raw.githubusercontent.com/AryanRG/mcp-wicket/main/assets/pipeline-light.svg" width="100%">
</picture>

## Token budget measurement

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/AryanRG/mcp-wicket/main/assets/budget-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/AryanRG/mcp-wicket/main/assets/budget-light.svg">
  <img alt="mcp-wicket o200k_base context token budget comparison on 150-tool fixture" src="https://raw.githubusercontent.com/AryanRG/mcp-wicket/main/assets/budget-light.svg" width="100%">
</picture>

Measured on the committed 150-tool fixture ([`test/fixtures/servers/large-catalog.ts`](test/fixtures/servers/large-catalog.ts)) using the `o200k_base` tokenizer (other models tokenize differently):

| How tools load                 | At start (`o200k_base`) | After 3 tool lookups (`o200k_base`) | vs. Eager (start / 3 calls) |
| ------------------------------ | ----------------------- | ----------------------------------- | --------------------------- |
| All schemas up front (eager)   | 8,513                   | 8,513                               | baseline                    |
| Client-native deferral (est.)  | 784                     | 947                                 | `-90.8%` / `-88.9%`         |
| `mcp-wicket`, `search` surface | **439**                 | **1,599**                           | **`-94.8%`** / **`-81.2%`** |
| `mcp-wicket`, `direct` surface | 8,934                   | 8,934                               | `+4.9%` / `+4.9%`           |

- **Against eager loading:** `surface: search` saves 8,074 tokens (94.8%) at session start and 6,914 tokens (81.2%) after 3 lookups.
- **Against client-native deferral (est.):** `surface: search` saves 345 tokens (44.0%) at session start, but costs 652 more tokens (+68.8%) after 3 lookups because search and describe responses add discovery overhead.

**When to prefer `surface: direct`:** if your MCP client already defers tool schemas natively (such as Claude Code, Cursor, or Codex), use `surface: direct`. It exposes namespaced tool names (`server__tool`, deterministically shortened on length or collision limits), preserves client-native deferral and per-tool UI approvals, and still routes every call through wicket's policy, pinning, and redaction. Use `surface: search` when your client loads every tool schema eagerly up front, or when you use mixed models without reliable native deferral.

Reproduce these exact figures from a clean checkout:

```bash
npm ci --ignore-scripts
npm run build
node dist/bin.js budget --config test/fixtures/budget-large-catalog.yaml --calls 3
```

Eager cost counts compact JSON of `name`, `description`, and `inputSchema` only; provider-specific wrappers are not visible to a proxy.

## Commands

Requires Node.js `>=22.12` (Linux and macOS).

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
- **Server honesty:** pinning proves a tool's definition has not changed since approval. It does not prove the server's code behaves honestly.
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
