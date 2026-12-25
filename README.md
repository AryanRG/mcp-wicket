# mcp-wicket

**Unit-tested permissions for your MCP tools.**

Your agent can read the production database. Can it run `DELETE`? It can open pull requests. In which repositories?

`mcp-wicket` is a local proxy that checks the arguments of every MCP tool call against a YAML policy you can review, version and test.

```yaml
- id: warehouse-read-only
  effect: require
  tools: ["warehouse.query"]
  when:
    - { path: sql, sql: { dialect: postgres, mode: read_only } }
```

- **Argument rules:** SQL, paths, URLs, globs and safe regex.
- **Rug-pull protection:** changed tool definitions are blocked until you approve the diff.
- **Policy tests:** run them in CI with no servers and no model.
- **Smaller tool surface:** put every server behind four meta-tools when your client loads schemas eagerly.
- **Receipts:** a local, secret-scrubbed log of every decision.

```bash
npx mcp-wicket init --from cursor --write
npx mcp-wicket lock
npx mcp-wicket budget
```

No account, no telemetry, no model calls.

`mcp-wicket` controls calls that pass through it. It is not a sandbox: an agent with a shell can go around it.

## Token budget measurement

Measured on the committed 150-tool fixture ([`test/fixtures/servers/large-catalog.ts`](test/fixtures/servers/large-catalog.ts)) using the `o200k_base` tokenizer (other models tokenize differently):

| How tools load                 | At start (`o200k_base`) | After 3 tool lookups (`o200k_base`) |
| ------------------------------ | ----------------------: | ----------------------------------: |
| All schemas up front (eager)   |                   8,513 |                               8,513 |
| Client-native deferral (est.)  |                     784 |                                 947 |
| `mcp-wicket`, `search` surface |                     439 |                               1,599 |
| `mcp-wicket`, `direct` surface |                   8,934 |                               8,934 |

- **Against eager loading:** `surface: search` saves 8,074 tokens (94.8%) at session start and 6,914 tokens (81.2%) after 3 lookups.
- **Against client-native deferral (est.):** `surface: search` saves 345 tokens (44.0%) at session start, but costs 652 more tokens (+68.8%) after 3 lookups because search and describe responses add discovery overhead.

**When to prefer `surface: direct`:** if your MCP client already defers tool schemas natively (such as Claude Code, Cursor, or Codex), use `surface: direct`. It keeps real tool names, preserves client-native deferral and per-tool UI approvals, and still puts every call through wicket's policy, pinning, and redaction. Use `surface: search` when your client loads every tool schema eagerly up front, or when you use mixed models without reliable native deferral.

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
| `mcp-wicket serve`  | Run the proxy over stdio (default) or hardened loopback HTTP (`127.0.0.1` + `WICKET_HTTP_TOKEN`). Supports `--surface search                                                          | direct`and`--headless`. |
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

- [Policy reference](docs/policy.md): authoring guidelines, rule precedence, `fs_path`, `url`, `sql`, `redact`, and offline CI testing.
- [Client setup guide](docs/clients.md): Claude Code, Cursor, Codex, generic clients, `direct` vs `search`, loopback HTTP, `--headless`, and client verification status.
- [Threat model](docs/threat-model.md): trust boundaries, pipeline invariants, hardening details, and Milestone M5 security audit summary.
- [Basic example](examples/basic/wicket.yaml) and [policy test suite](examples/basic/wicket.test.yaml).
- [Architecture and design specification](docs/design.md).

## License

[MIT](LICENSE)
