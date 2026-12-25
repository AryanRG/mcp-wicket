# Threat Model and Security Architecture

`mcp-wicket` is a local MCP proxy that enforces argument-level policy, tool-definition pinning, confirmation, and secret redaction on MCP tool calls that pass through it. It is security software: a wrong `allow` is worse than a wrong `deny`.

---

## 1. Trust boundaries

| Party                                                                                                     | Trust level                                | Notes                                                                                                      |
| --------------------------------------------------------------------------------------------------------- | ------------------------------------------ | ---------------------------------------------------------------------------------------------------------- |
| User, `wicket.yaml`, reviewed `wicket.lock.json`                                                          | Trusted                                    | Reviewed and version-controlled policy and pins.                                                           |
| `mcp-wicket` and its pinned dependencies                                                                  | Trusted                                    | Exact dependency versions; zero install scripts in the runtime closure.                                    |
| MCP client                                                                                                | Trusted to relay messages and user answers | Client-side hooks or auto-approval settings remain outside wicket's visibility.                            |
| Model and every tool argument it writes                                                                   | Untrusted                                  | All arguments are size-checked, deep-copied, frozen, schema-validated, secret-scanned, and policy-checked. |
| Upstream MCP servers (definitions, descriptions, schemas, annotations, results, progress, errors, stderr) | Untrusted                                  | Treated as potentially malicious or compromised after initial approval.                                    |
| Other processes running as the same OS user                                                               | Outside the boundary                       | Local same-user attackers can modify local files or run servers directly.                                  |

---

## 2. Explicit non-goals and security boundaries

`mcp-wicket` controls calls that pass through it. It is **not** a sandbox.

- **Shell and file bypass:** an agent with a shell or direct file write access can run an upstream server directly, edit `wicket.yaml`, or read credentials from the client config. Store `wicket.yaml` and `wicket.lock.json` outside writable workspace roots and restrict built-in client tools with the client's own controls.
- **Malicious servers** can change how a tool behaves while keeping the same pinned definition.
- **Process privileges:** stdio upstream servers execute with the user's OS privileges. `mcp-wicket` inspects MCP calls, not system calls.
- **Redaction limits:** secret detectors find known configured values (plus common encodings) and known token formats. They can miss split, obfuscated, binary, or unfamiliar secrets.
- **Prompt injection in results:** tool outputs can contain adversarial instructions aimed at the model. Policy constrains subsequent tool calls; it cannot sanitize arbitrary prose into safe instructions.
- **Confirmation provenance:** an accepted elicitation means the MCP client returned `accept`. Some clients support automation hooks that can answer prompts without a human. Audit receipts record `client_accepted` rather than "approved by a human".

---

## 3. Single call pipeline and argument integrity

Direct tools, exposed tools in `search` mode, and `wicket_call` all use the same 13-step `CallPipeline` to invoke an upstream tool. ESLint enforces module boundaries. The pipeline uses the `UpstreamCaller` interface and cannot import the upstream implementation or MCP SDK directly.

1. **Limits:** enforces argument byte size (`1 MiB`), nesting depth, string lengths, array item count (`10,000`), and object key count (`1,000`) before schema validation to prevent `uniqueItems` and parser DoS.
2. **Frozen copy:** deep-copies arguments into a frozen plain JSON tree, rejecting `__proto__` keys and unpaired UTF-16 surrogates. The exact same frozen object is checked, hashed, and forwarded (preventing argument TOCTOU).
3. **Exact resolution:** resolves names via prebuilt exact maps (exposed names on `tools/call`; canonical IDs on `wicket_call`). Input is never trimmed, lowercased, or normalized.
4. The **pinned definition check** rejects quarantined tools immediately with `TOOL_QUARANTINED` and verifies the definition hash. On a cache miss, `ensureVerified` can start a lazy server and list its tools before policy evaluation.
5. For **input schema validation**, Ajv uses RE2JS search for `pattern` and `patternProperties`. Remote `$ref` fetching is disabled and expanded schemas are limited to 10,000 nodes. By default, wicket also rejects unknown top-level arguments for plain-object schemas with `properties` and no composition, conditional, `dependencies`, `dependentSchemas`, reference, `patternProperties`, `additionalProperties`, or `unevaluatedProperties` keywords. Setting `allow_unknown_arguments: true` disables this extra check. The schema's own restrictions still apply.
6. **Input secret scan:** scans arguments and applies `secrets.input` (`deny`, `confirm`, or `allow`). Arguments are never silently rewritten.
7. **Policy evaluation** applies fixed precedence (`deny` > unsatisfied `require` > `confirm` > `allow` > `defaults.action`) and takes the stricter of the policy and input-secret decisions. A denial skips live pin verification and confirmation and goes to step 10.
8. **Live pin verification:** connects lazy upstreams if needed, lists tools, and compares live definitions against the lockfile to produce a `VerifiedPin` bound to the connection generation.
9. **Confirmation:** enforces `--headless`, session approvals, and multi round-trip MCP form elicitation.
10. Wicket writes a redacted JSONL **decision receipt**. With `audit.on_failure: deny`, a write failure blocks the call. A refusal before forwarding means zero upstream tool executions, even if discovery already contacted the server.
11. **Forward with re-verified pin:** calls `ensureVerified` again (in case confirmation took minutes) and forwards the frozen arguments. `UpstreamCaller` refuses to send if the connection generation changed. Calls are never retried after bytes are sent.
12. **Output size, redaction, and schema validation:** checks `max_result_bytes`, redacts results/errors/progress, and validates `structuredContent` against the pinned `outputSchema` **after** redaction (blocking with `RESULT_BLOCKED` if redaction breaks the schema).
13. **Outcome receipt:** records duration, result byte count, `unscanned` flag, and redaction counts (never raw results).

---

## 4. Rug-pull protection and RFC 8785 lockfile pinning

`wicket.lock.json` pins each server's `launch` hash, `instructions` hash, and every tool's projected definition (`name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations`) serialized with RFC 8785 JSON Canonicalization Scheme (UTF-16 code-unit key sorting, `-0` normalized to `0`, non-finite numbers and lone surrogates rejected).

- **Dropped fields never reach the model:** only projected fields are hashed, cached, indexed, and exposed.
- **`x-mcp-header` annotations:** included in `inputSchema` hashing so adding or altering one is detected as drift. `mcp-wicket lock` highlights every `x-mcp-header` annotation, invisible Unicode, long description, and invalid name. On `2026-07-28` HTTP upstreams, the pinned definition (with `outputSchema` stripped so Step 12 remains the sole output validator) is passed to `callTool`, and the SDK enforces the `Mcp-Param-` prefix while config validation rejects configured headers starting with `Mcp-`.
- Wicket blocks **tool definition drift** by default. With the required lockfile and `lock.on_change` set to `block`, it quarantines new or modified tools (`TOOL_QUARANTINED`). They disappear from search results and direct listings. The fixed `tools/list` in search mode retains the cached definitions of `surface.expose` entries (or a loading placeholder if no cached definition was present at startup), but calls to quarantined tools are refused. With `unsafe: true`, setting `lock.on_change` to `warn` permits changed definitions. A change to server instructions alone generates a warning.
- The **launch hash** includes the transport. For stdio it covers the command, unexpanded arguments, and environment variable names. For HTTP it covers the unexpanded URL and header names. Expanded secret values are excluded. A literal embedded in an argument or URL is part of the hash input.
- **Refresh and generations:** tool lists refresh on notifications/`subscriptions/listen` and on the `lock.refresh` polling timer. Every reconnect or definition change increments the connection generation.

---

## 5. Structural validators

- The **PostgreSQL validator (`sql`)** rejects NUL bytes and oversized queries before parsing with `libpg-query` in a replaceable worker thread with a 1-second timeout and captured stdout/stderr. It accepts one read-only root (`SelectStmt`, safe `ExplainStmt` without `ANALYZE`, or `VariableShowStmt` with `allow_show: true`). The iterative AST walk caps nodes at 20,000 and depth at 256. Function calls must be unqualified or use `pg_catalog`. The name in the AST must exactly match a built-in name or an entry in `allow_functions`, including case.
- **Filesystem paths (`fs_path`):** allowed only in `allow` and `require` rules. Rejects control characters, `..`, leading `~`, backslashes, percent-encoded dots/separators, and `file:` URLs. Walks segments one by one with `lstat` (40-link limit) so dangling symlinks targeting paths outside `within` fail closed. Resolves `within` and `base` roots at evaluation time and applies `exclude_globs` (case-folded NFKC) to the input path, every intermediate symlink, the final resolved path, and every parent directory below the root.
- **URLs (`url`):** runs raw checks before WHATWG parsing (control/space chars, backslashes, missing `://`, empty authority, `@` or `%` in authority). Applies effect-dependent defaults (`https` + default port in `allow`/`require`; any scheme/port in `deny`/`confirm`). Rejects trailing dots, non-canonical IPv4 encodings, and IPv4-embedded IPv6 addresses (`::ffff:0:0/96`, NAT64, 6to4) as unclear.
- **Regex and globs:** all config and upstream schema patterns run through RE2JS (`fullMatch` for policy rules and globs; `search` for JSON Schema and `redact` patterns). Native `RegExp` is never used on untrusted or config patterns.

---

## 6. Confirmation and signed request state

- **Every matching `confirm` rule must be satisfied:** the pipeline computes the complete sorted `confirmRules` list (all matching `confirm` rules, `default` when applicable, and `secrets.input` when triggered). One broad session approval can never bypass a stricter `confirm` rule.
- **HMAC-SHA256 `requestState`:** minted with a per-process random key bound to the MCP method and expiring at `confirm.timeout`. The signed payload binds `callDigest` (canonical tool ID + frozen arguments), `definitionHash`, `policyHash`, sorted `confirmRules`, `allowSessionPermitted`, and a random single-use `nonce`.
- **Verification before handler:** `ServerOptions.requestState.verify` verifies signatures and expiry before the tool handler executes, writing a `confirm_state_rejected` receipt on failure. On re-entry, the full pipeline re-runs from step 1.
- **Single-use nonces:** consumed synchronously at step 9 and retained for the aligned signed-state TTL plus a 5-second safety margin (up to 10,000 entries; full store fails closed). Replayed nonces or an unoffered `allow_session` reply fail closed with `CONFIRM_DECLINED` (never downgraded to `allow_once`).
- **Safe dialog display:** arguments shown in prompts are redacted, control-escaped, and truncated if large; any redaction or truncation forces `allowSessionPermitted: false`. Upstream tool descriptions are never shown in approval dialogs.
- **`--headless`:** always denies confirmation requirements with `CONFIRM_UNAVAILABLE`, overriding `confirm.unavailable`.

---

## 7. Secret redaction across all surfaces

Layered detectors scan strings and object keys across tool results (`text`, `structuredContent`, embedded resources, resource links, `_meta`, `annotations`), progress messages, upstream JSON-RPC errors (capped at 2,000-character message / 8 KiB redacted `data`), approval dialogs, audit receipts, and debug stderr:

1. Registration of **known configured values** considers sensitive variables and headers, non-benign `${VAR}` expansions, and derived URL passwords, Bearer tokens, and Basic auth credentials. It skips values shorter than eight characters and entries in the common-word list. Registered values are matched in raw, percent-encoded (upper/lower hex), Base64, and unpadded Base64URL forms.
2. **Known token formats:** private key blocks, JWTs with decodable headers, Bearer tokens, URL credentials, and major provider token prefixes.
3. **Sensitive key names:** used in receipts and dialogs.
4. **High-entropy strings:** used in audit receipts by default (`secrets.entropy: audit`).
5. **Custom `effect: redact` rules** apply to matching tools' results, progress messages, and upstream JSON-RPC errors. With `secrets.results: allow`, built-in detectors are disabled for results and progress. Upstream errors still use built-in and custom detectors. Dialogs and audit receipts use separate built-in scanning. Binary content (images, audio) is not scanned and is flagged with `unscanned: true` in the receipt.

---

## 8. Transport and process hardening

- **Loopback HTTP (`proxy/http.ts`):** binds only to `127.0.0.1`; validates exact `Host` (`127.0.0.1` or `localhost` with optional port); rejects any request with an `Origin` header (`403`); sends zero CORS headers; requires `WICKET_HTTP_TOKEN` (`>= 32` chars) checked via SHA-256 + `crypto.timingSafeEqual`; enforces 2 MiB body cap, timeouts, and `Connection: close` on rejections; closes handlers cleanly on bind failures.
- **Stdio stdout guard (`bin.ts`, `proxy/stdout-guard.ts`):** captures the raw stdout writer before importing other modules and redirects `process.stdout.write` and `console.*` to stderr in stdio mode so stdout carries pure JSON-RPC only. ESLint forbids `console` and direct `process.stdout` outside the designated modules.
- **Upstream stdio processes (`upstream/stdio-transport.ts`, `upstream/era-probe.ts`):** spawned without a shell in a new POSIX process group with a minimal allowlisted environment (`HOME`, `LOGNAME`, `PATH`, `SHELL`, `TERM`, `USER`, `TMPDIR` plus that server's own configured variables). Shutdown closes stdin, waits 2 s, sends `SIGTERM` to the whole process group, waits 2 s, and sends `SIGKILL`. Era detection runs in a disposable child process whose process group is always reaped before starting the real session. Overlong unterminated stderr lines past 4,096 bytes discard their remainder until the next newline rather than splitting across flush boundaries before redaction.
- **Upstream HTTP responses (`upstream/connection.ts`):** redirects disabled (`redirect: 'error'`), TLS verification enforced, and `maxMessageBytes` enforced via `Content-Length` pre-checks and streaming byte limits on both JSON and per-event SSE payloads.
- Wicket groups **local audit logs** by configuration hash in separate directories (`0700`). Each process writes its own log files (`0600`) in the corresponding directory. `EraCache` uses `O_NOFOLLOW`, `O_NONBLOCK`, regular-file verification, symlink-safe writes, and strict size bounds (64-byte keys, 1 MiB JSON cap).

---

## 9. Summary of threats and controls

| Threat                                             | Primary control                                                    | Verification suite                                                                             |
| -------------------------------------------------- | ------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------- |
| `wicket_call` bypassing policy                     | Single 13-step `CallPipeline`                                      | `test/security/pipeline/bypass-entrypoints.test.ts`                                            |
| Tool name alias, case, or Unicode confusion        | Exact map lookup, ASCII-only names                                 | `test/security/policy/names.test.ts`                                                           |
| Undocumented argument alias                        | Extra key checks on eligible plain-object schemas                  | `test/unit/integrity/schema-validator.test.ts`, `test/security/integrity/schema-dos.test.ts`   |
| Empty array or missing leaf under `[*]`            | Empty array treated as missing unless `allow_empty`                | `test/security/policy/wildcards.test.ts`                                                       |
| Path traversal, symlink, or dangling link          | Segment-by-segment `fs_path` walk and resolved exclusions          | `test/security/bypass/paths.test.ts`                                                           |
| URL parser differential or IP encoding             | Raw checks, WHATWG parser, strict IP/dot checks, effect defaults   | `test/security/bypass/urls.test.ts`                                                            |
| SQL write hidden in CTE, function, or NUL          | NUL/size checks, `libpg-query` worker, AST & function allowlists   | `test/security/bypass/sql.test.ts`                                                             |
| ReDoS or schema `$ref` / `uniqueItems` DoS         | RE2JS, limits, 10,000-node cap, outputSchema checks                | `test/security/policy/redos.test.ts`, `test/security/integrity/schema-dos.test.ts`             |
| Prototype pollution or argument mutation           | `__proto__` rejection, own-property lookup, frozen copy            | `test/security/policy/proto.test.ts`, `test/security/pipeline/bypass-toctou-and-proto.test.ts` |
| Rug pull or mid-session definition swap            | RFC 8785 lockfile, quarantine, pre-forward generation pin          | `test/security/integrity/rugpull-drift.test.ts`, `test/e2e/serve-and-lock.test.ts`             |
| Confirmation replay, spoofing, or rule masking     | Signed `requestState`, single-use nonces, all `confirmRules` bound | `test/security/pipeline/`, `test/unit/pipeline/pipeline.test.ts`                               |
| Secret leaks in results, progress, errors, logs    | Layered redaction across every output surface                      | `test/security/redaction/`                                                                     |
| Browser or cross-origin call to local HTTP port    | `127.0.0.1`, `Host` check, no `Origin`, SHA-256 timing-safe auth   | `test/security/http/http-security.test.ts`                                                     |
| Cross-server credential leakage or orphan children | Minimal child env, POSIX process-group reaping                     | `test/unit/upstream/`                                                                          |

---

## 10. Milestone M5 independent security audit summary

Before release readiness (Milestone M6), an independent full-codebase security audit reviewed `src/` and `test/` against the threat model in `docs/design.md` section 6. All **2 HIGH**, **3 MEDIUM**, **4 LOW**, and **1 informational** findings were resolved in PR #14 (commit `8865a3d`) with focused regression tests for each item:

| ID      | Severity | Finding                                                                                                                  | Resolution                                                                                                                                                                                                                                                                                             |
| ------- | -------- | ------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| F-01    | HIGH     | Untrusted upstream `outputSchema` could bypass schema DoS limits or invoke SDK-level schema validation before redaction. | Enforced size/depth limits and `SchemaValidator.check()` on `outputSchema` during listing, cache hydration, and verification; omitted `outputSchema` from SDK `toolDefinition` and configured a rejecting SDK validator so `CallPipeline` Step 12 is the sole post-redaction `outputSchema` validator. |
| F-02    | HIGH     | `confirm.unavailable: allow` (with `unsafe: true`) could override `--headless`.                                          | Checked `--headless` before `confirm.unavailable` in both confirmation branches of `CallPipeline` so `--headless` always denies with `CONFIRM_UNAVAILABLE`.                                                                                                                                            |
| F-03    | MEDIUM   | Nonce retention TTL could expire slightly before a second-rounded signed `requestState` token.                           | Aligned `NonceStore` TTL with the second-rounded `requestState` TTL plus a 5-second safety margin (`computeNonceTtlMs`).                                                                                                                                                                               |
| F-04    | MEDIUM   | Setting `secrets.results: allow` skipped explicit `effect: redact` policy rules and binary `unscanned` tracking.         | Kept custom `effect: redact` rules and binary `unscanned` tracking active under `secrets.results: allow`, disabling only built-in secret detectors (`RedactOptions.customRulesOnly`).                                                                                                                  |
| F-05    | MEDIUM   | HTTP upstream responses were not bounded by `maxMessageBytes` during streaming JSON or SSE reads.                        | Enforced `maxMessageBytes` with a `Content-Length` pre-check and streaming `TransformStream` caps for JSON and per-event SSE payloads.                                                                                                                                                                 |
| F-06    | LOW      | HTTP server bind failures could leave handlers open, and rejected requests could keep sockets alive.                     | Closed `mcpHandler` on `listen()` failure, wrapped `close()` in `try/finally`, and sent `Connection: close` on 400/401/403/413 rejections.                                                                                                                                                             |
| F-07    | LOW      | `EraCache` file reads and writes needed stricter symlink, FIFO, and size defenses.                                       | Hardened `EraCache` I/O with `O_NOFOLLOW`, `O_NONBLOCK`, regular-file checks, symlink-safe writes, and strict key (64 B) and JSON (1 MiB) limits.                                                                                                                                                      |
| F-08    | LOW      | Offline `mcp-wicket test` and `audit` failed when upstream `${VAR}` secrets were not exported in CI.                     | Added `ConfigLoadOptions.allowUnsetEnv` for `test` and `audit` while preserving strict placeholder syntax validation and raw-byte `configHash`.                                                                                                                                                        |
| F-09    | LOW      | Overlong unterminated stdio stderr chunks could split across 4,096-byte flush boundaries before redaction.               | Discarded continuation bytes past 4,096 bytes until the next newline so secrets cannot split across redaction boundaries.                                                                                                                                                                              |
| INFO #1 | INFO     | Defense-in-depth checks on client elicitation capability parsing and HTTP session approval flags.                        | Tightened `clientSupportsFormElicitation` and `extractClientInfo`, and clamped `allowSessionPermitted` to `false` on HTTP transport.                                                                                                                                                                   |
