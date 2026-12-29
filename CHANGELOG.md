# Changelog

All notable changes to this project are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## Unreleased

### Added

- A quickstart that runs the PostgreSQL policy tests with the published CLI and no source checkout.

## [0.1.0] - 2026-12-26

### Added

- A recorded offline PostgreSQL policy demo and diagrams showing when a call stops and how schema lookup affects token cost.

- Example policies and offline test suites for read-only PostgreSQL analytics, GitHub access scoped to one organization, and filesystem access scoped to one workspace.

- **Policy engine and configuration (`wicket.yaml`):** strict YAML loader with line/column diagnostics, `${VAR}` and `${VAR:-default}` expansion, generated JSON Schema (`schema/wicket.schema.json`), order-independent rule precedence (`deny` > unsatisfied `require` > `confirm` > `allow` > `defaults.action`), scalar/glob/RE2 regex/range/max_length/exists operators, array wildcards (`[*]`) with `optional` and `allow_empty`, and NFKC case folding.
- **Structural validators:**
  - `fs_path`: segment-by-segment symlink and dangling-link walk, resolved roots, and case-folded `exclude_globs` checks across input, intermediate links, resolved path, and parents.
  - `url`: pre-parse raw string checks, WHATWG URL parsing, strict IPv4/IPv6/trailing-dot validation, and effect-dependent scheme/port defaults.
  - `sql`: PostgreSQL read-only AST validation via `libpg-query` in a dedicated replaceable worker thread with NUL/size checks, strict AST node allowlist, and exact function allowlist.
- **Definition pinning (`mcp-wicket lock`)** records launch, instruction, and tool hashes in `wicket.lock.json` using RFC 8785 for JSON. It highlights `x-mcp-header` and invisible Unicode changes and supports `--check` in CI. New and changed tools are quarantined by default (`TOOL_QUARANTINED`).
- **13-step call pipeline and confirmation** routes direct tools, exposed tools, and `wicket_call` through the same checks on frozen arguments. Ajv and RE2JS validate schemas with `$ref` node limits. Automatic rejection of unknown top-level arguments applies only to eligible [plain-object schemas](docs/threat-model.md#3-single-call-pipeline-and-argument-integrity). MCP form elicitation binds all confirmation rules to signed HMAC-SHA256 `requestState` and single-use nonces. Session approvals are stdio-only. `--headless` denies calls that need confirmation.
- **Secret redaction and audit receipts (`mcp-wicket audit`)** use built-in detectors for known values, common encodings, and token formats. Tool-specific `effect: redact` patterns apply to results (including structured content, resources, and `_meta`), progress, and upstream JSON-RPC errors. Approval dialogs and rotating per-process `0600` JSONL receipts use separate scanning with sensitive-key and entropy checks enabled by default.
- **Client proxy and upstream lifecycle (`mcp-wicket serve`):** dual protocol-era support (`2026-07-28` modern and `2025-11-25` / earlier legacy), `search` (4 meta-tools under 900 `o200k_base` tokens with MiniSearch BM25 index) and `direct` surfaces, stdio stdout guard, hardened loopback Streamable HTTP (`127.0.0.1`, `Host` check, zero `Origin`/CORS, SHA-256 timing-safe `WICKET_HTTP_TOKEN` auth), disposable-child stdio era probe, minimal child environment, POSIX process-group reaping, and `UPSTREAM_AUTH_REQUIRED` detection.
- **Offline policy testing (`mcp-wicket test`):** zero-network, zero-server, zero-model suite runner with virtual `symlinks`, `--require-coverage`, `--require-schemas`, single-call trace mode, and `--json` output.
- **Client config importer (`mcp-wicket init`):** dry-run-by-default importer for Claude Code, Cursor, Codex, and generic MCP JSON with automatic literal-secret extraction, safe `0600` backups, atomic `--install` for standalone JSON files, manual steps for `~/.claude.json` and Codex TOML, and `--restore`.
- **Token budget measurement (`mcp-wicket budget`):** bundled `o200k_base` tokenizer comparing eager loading, estimated client-native deferral, `search`, and `direct` surfaces with `--calls`, `--by-tool`, `--fail-over`, and `--json`.
- **Release readiness (Milestone M6)** includes the policy, client, and threat model guides, the `examples/basic/` suite with 100% rule coverage, `schema/wicket.schema.json` in the package tarball, and a draft-only release workflow. The [Colab notebook](https://colab.research.google.com/github/AryanRG/mcp-wicket/blob/main/examples/colab-demo.ipynb) runs the suite, checks four SQL decisions, and plots the 150-tool fixture measurements.

### Security

- Completed independent Milestone M5 full-codebase security audit (PR #14, commit `8865a3d`), resolving all 2 HIGH, 3 MEDIUM, 4 LOW, and 1 informational findings:
  - Enforced size, depth, and `SchemaValidator.check()` limits on upstream `outputSchema` and ensured `CallPipeline` Step 12 is the sole post-redaction `outputSchema` validator (`F-01`).
  - Ensured `--headless` always denies confirmation requirements with `CONFIRM_UNAVAILABLE` regardless of `confirm.unavailable` (`F-02`).
  - Aligned `NonceStore` retention TTL with second-rounded signed `requestState` TTL plus a 5-second safety margin (`F-03`).
  - Kept custom `effect: redact` policy rules and binary `unscanned` tracking active when `secrets.results: allow` (`F-04`).
  - Enforced `maxMessageBytes` streaming limits on HTTP upstream JSON and SSE responses (`F-05`).
  - Closed HTTP handlers on bind failure and sent `Connection: close` on 400/401/403/413 rejections (`F-06`).
  - Hardened `EraCache` file I/O with `O_NOFOLLOW`, `O_NONBLOCK`, regular-file checks, and strict size caps (`F-07`).
  - Enabled offline `mcp-wicket test` and `audit` without requiring upstream `${VAR}` secrets exported while preserving strict syntax checks and `configHash` (`F-08`).
  - Discarded overlong unterminated stdio stderr continuations past 4,096 bytes until the next newline (`F-09`).
  - Tightened client form-elicitation capability checks and clamped `allowSessionPermitted` to `false` on HTTP transport (`INFO #1`).
