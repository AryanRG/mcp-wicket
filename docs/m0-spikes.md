# M0 spike results

This file records what the M0 spikes from design section 8.5 found. Each spike has a
test or script in `test/spikes/`. The spike tests do not run in CI. Run them with:

    npm run test:spikes
    node test/spikes/support/npx-node-versions.mjs   # spike 9, downloads Node builds

Environment: Linux x64, 4 vCPU, Node 22.23.5, npm 11. Timings are single runs on this
machine and only show the order of magnitude.

Summary: all nine spikes pass. Six findings differ from the design or add detail that later
milestones must follow. They are marked **Difference** or **Note** below.

## Dependency versions

All runtime dependencies match section 2.3 exactly:

| Package                        | Version |
| ------------------------------ | ------- |
| `@modelcontextprotocol/server` | 2.6.0   |
| `@modelcontextprotocol/client` | 2.6.0   |
| `@modelcontextprotocol/node`   | 2.1.3   |
| `ajv`                          | 8.20.0  |
| `re2js`                        | 2.13.0  |
| `libpg-query`                  | 18.3.0  |
| `minisearch`                   | 7.3.0   |
| `commander`                    | 15.1.0  |
| `smol-toml`                    | 1.9.1   |
| `yaml`                         | 2.9.1   |
| `zod`                          | 4.6.7   |

Dev dependencies: `typescript` 6.0.3, `typescript-eslint` 8.77.0, `eslint` 10.17.0,
`@eslint/js` 10.0.1, `eslint-config-prettier` 10.2.0, `prettier` 3.10.3, `tsdown` 0.23.12,
`vitest` 5.1.2, `fast-check` 5.0.1, `gpt-tokenizer` 4.1.2, `@types/node` 22.20.8.

**Version adjustment.** The newest TypeScript on npm is 7.1.2, but `typescript-eslint` 8.77.0
declares the peer range `>=4.8.4 <6.1.0`. TypeScript is pinned to 6.0.3, the newest release
inside that range. Revisit when `typescript-eslint` supports TypeScript 7.

`npm install --ignore-scripts` reported 0 vulnerabilities. In the lockfile, only `fsevents`
(an optional dev dependency) has an install script. `npm run check:deps` verifies that the
runtime closure has none.

**Note on `prepare`.** Two runtime packages, `cross-spawn` 7.1.2 and `eventsource` 3.0.7,
publish a `prepare` script in their manifests. npm never runs `prepare` for a registry
tarball, only for git, directory and local sources. `check:deps` therefore reports `prepare`
in a registry package as a note and fails on `preinstall`, `install` and `postinstall`.
Packages from any other source fail the check outright.

## Spike 1: `serveStdio` with a custom transport

Test: `test/spikes/serve-stdio.spike.test.ts`, server `test/spikes/support/proxy-server.ts`.

Result: **passes.**

- The server uses the stdout guard, the low-level `Server`, and
  `serveStdio(factory, { legacy: 'serve', transport: new StdioServerTransport(process.stdin, protocolStdout()) })`.
  `StdioServerTransport` and `serveStdio` come from `@modelcontextprotocol/server/stdio`, not
  from the package root.
- A legacy client (`mode: 'legacy'`) and a modern client (`mode: { pin: '2026-07-28' }`) both
  list tools. Each server instance serves one era, as reported by the factory's `era`.
- Raw `server/discover` followed by `initialize` on one connection: the factory runs twice
  (`modern`, then `legacy`). The discarded modern instance gets `onclose`. The process stays
  up, answers `tools/list`, and shuts down only when stdin ends (exit code 0).
- A `console.log` banner printed at startup went to stderr. Every stdout line was JSON.

**Note.** A host that uses the SDK's own `StdioClientTransport` in a modern mode (`auto` or a
pinned version) starts the server **twice**: once as a disposable sibling for the probe, then
for the session. The sibling is stopped without its stdin ending. So the startup of
`mcp-wicket serve` must have no side effects that matter if the process is killed right after
`server/discover`. This matches the "factories must be cheap" rule in section 5.2 and extends
it to process startup.

## Spike 2: confirmation through `inputRequired`

Test: `test/spikes/serve-stdio.spike.test.ts`.

Result: **passes on both eras.**

- The `guarded` tool returns `inputRequired({ inputRequests: { confirm: inputRequired.elicit(...) }, requestState })`
  with a state minted by `createRequestStateCodec({ key, ttlSeconds, bind })`, bound to the
  method.
- Modern connection: the client's auto-fulfilment called its `elicitation/create` handler
  once and retried. Legacy connection: the SDK shim sent `elicitation/create` to the client
  and re-entered the handler in process.
- Event order on both eras: `handler` (no state), `verify:true`, `handler` (with state),
  `handler-confirmed`. So `requestState.verify` runs before the handler, also on the shim's
  in-process round.
- The handler reads the verified payload with `ctx.mcpReq.requestState<T>()`. It receives the
  decoded object (nonce and tool name), not the wire string, because `codec.verify` resolves
  with the payload.
- A tampered `requestState` on a modern connection is rejected with JSON-RPC `-32602`,
  message `Invalid or expired requestState`. The verify hook saw `ok: false`, and the handler
  did not run a second time.

## Spike 3: disposable-child era probe

Test: `test/spikes/era-probe.spike.test.ts`. Prototypes: `test/spikes/support/group-stdio-transport.ts`
and `test/spikes/support/era-probe.ts`. Fixture: `test/fixtures/servers/exits-on-probe.ts`.

Result: **passes.**

The prototype transport spawns the child detached in its own process group, with no shell
and a minimal environment, and exposes `pid` and `stderr`. Close ends stdin, then sends
SIGTERM and SIGKILL to the group.

| Server                                        | Probe result                     | How                                                                                                  |
| --------------------------------------------- | -------------------------------- | ---------------------------------------------------------------------------------------------------- |
| `basic-stdio` (modern)                        | `modern`, with a discover result | SDK probe succeeded                                                                                  |
| `exits-on-probe` (exits on `server/discover`) | provisional `legacy`             | wicket rule: started, then closed during the probe                                                   |
| `exits-on-probe` silent variant               | `legacy`                         | SDK fell back after the probe timeout (1 s in the test) and `initialize` succeeded on the same child |
| `exits-on-probe` grandchild variant           | provisional `legacy`             | as above; the grandchild was killed with the group                                                   |
| `exits-on-probe` crash-on-initialize variant  | provisional `legacy`             | the fresh session `initialize` then fails, so the verdict is never confirmed                         |
| Command that does not exist                   | error, no verdict                | spawn failure                                                                                        |

- After each probe, `process.kill(-pgid, 0)` reports that the group is gone. The grandchild
  pid is gone as well.
- A fresh child connected with `prior` in each confirmed case. A modern `prior` gives a
  discover result without a probe. A legacy `prior` performs a plain `initialize`.

**Difference.** When the child closes its pipes during the probe on a custom transport, the
SDK does not fall back to legacy. `connect` rejects with `SdkError` code
`ERA_NEGOTIATION_FAILED` and the message says the disposable sibling probe needs the SDK's
base `StdioClientTransport`. The design already lists "the child started and then closed its
pipes during the probe" as wicket's own rule, so the probe must check this itself (the
prototype checks `started && transport.isClosed`). This is the expected design, now confirmed.

**Note.** `connect(transport, { prior })` ignores `versionNegotiation` completely in SDK
2.6.0. Session clients should still use `mode: 'legacy'`, so a missing `prior` can never turn
into an in-place `auto` probe on wicket's transport.

## Spike 4: `listen` on a connection made with a modern `prior`

Test: `test/spikes/listen.spike.test.ts`.

Result: **passes.**

- Stdio: probe, then connect a fresh child with the modern `prior`. `client.listen({ toolsListChanged: true })`
  resolved with `honoredFilter.toolsListChanged: true`. A tool call that runs
  `server.sendToolListChanged()` delivered `notifications/tools/list_changed` to the client's
  notification handler. `subscription.close()` resolved `closed` with `'local'`.
- Without `listen`, the same notification did not reach the client within 1 s. This confirms
  that the SDK opens no stream by itself on a `prior` connection when `listChanged` options
  are not set.
- HTTP: `basic-http` (`createMcpHandler` with `legacy: 'stateless'`, served by `toNodeHandler`).
  A probing client with `mode: 'auto'` got the discover result. A second client connected with
  that `prior`, opened `listen`, and a tool call that runs `handler.notify.toolsChanged()`
  reached the open stream.

## Spike 5: Ajv 2020-12 with RE2JS

Test: `test/spikes/ajv-re2.spike.test.ts`.

Result: **passes**, with one strong caveat.

- `new Ajv2020({ strict: false, code: { regExp: engine } })` from `ajv/dist/2020.js`. The
  engine compiles with `RE2JS.compile(RE2JS.translateRegExp(pattern))` and tests with
  `matcher(s).find()`, which gives search semantics. The types `RegExpEngine` and
  `RegExpLike` are exported from `ajv/dist/types/index.js`, not from `ajv`.
- `pattern` and `patternProperties` both go through the engine. `pattern: 'b'` accepts `abc`.
  `^(a+)+$` on a 64 KiB input takes about 30 ms.
- Backreferences, lookahead, lookbehind and `\p{Letter}` throw `RE2JSSyntaxException` at
  compile time, so such a tool can be quarantined.
- Use `RE2JS.translateRegExp` first. Without it, `^\u0041$` and similar ECMA escapes fail to
  compile and would quarantine valid tools. The remaining differences make wicket slightly
  more permissive than an ECMA validator (for example `.` also matches `\r`). None allow a
  non-linear match.
- Remote `$ref` fails without any fetch. `$data` must stay off.
- The SDK accepts the same instance: `new Client(info, { jsonSchemaValidator: new AjvJsonSchemaValidator(ajv) })`
  from `@modelcontextprotocol/client/validators/ajv`. A full `callTool` round trip through that
  validator was not exercised.

**Important.** A 2 KB "billion laughs" schema compiles in 31 ms, but validation is
exponential even for valid data (9 levels with fanout 10: about 18 s for one invalid value at
level 7). The 10,000 expanded `$ref` node limit from section 6.3 must run **before**
`ajv.compile`. The prototype counter reaches the limit in 12 ms. Also confirmed: untyped
object items in `uniqueItems` are compared pairwise (2,000 items: 159 ms), which supports the
items-per-array limit.

## Spike 6: `libpg-query` AST

Test: `test/spikes/libpg-ast.spike.test.ts`.

Result: **passes.** The `sql` operator stays in v0.1.

- `await loadModule()` once, then `parseSync(sql)`. Cold import plus load takes about 50 ms.
  The first parse takes 16 to 50 ms. After that a 3-table query parses in 0.074 ms (median)
  and the prototype tree check takes 0.022 ms.
- Every case in the `bypass/sql` row of section 8.2 gets the expected verdict. The deciding
  AST fields: statement count, root statement type, `withClause` CTE statement types,
  `ExplainStmt.options` and `query`, `SelectStmt.intoClause` and `lockingClause`,
  `FuncCall.funcname` parts, `RangeFunction` functions, and `A_Expr.name` length.
- The walker must know fields that hold a struct without a type key: `intoClause`,
  `withClause`, `larg`, `rarg`, `alias`, `typeName`, `over`, `relation`, `returningClause`,
  and the `A_Const` value fields. Lists can contain `{}` as a NULL placeholder. The prototype
  rejects any other unwrapped struct, so an unknown shape fails closed.
- `now()` and `generate_series` were rejected only because they are not on the spike's list
  of pure functions. The production list needs a deliberate review in B2.

## Spike 7: `libpg-query` in a worker

Test: `test/spikes/libpg-worker.spike.test.ts`, helpers `test/spikes/support/sql-*.ts`.

Result: **passes** for NUL truncation, recovery, timeout and an empty fd 1. Two findings differ
from the design.

- **NUL.** The raw C parser parses `SELECT 1<NUL>; DROP TABLE users` as one `SelectStmt`, as
  the design says. The 18.3.0 JS wrapper now rejects NUL itself with a plain `Error`. Keep the
  pre-parse check, so that this case is a normal denial and not a worker failure.
- **Difference: deep nesting does not trap.** 10,000 to 100,000 nested parentheses give an
  ordinary `SqlError: memory exhausted` in a few milliseconds, and the module stays usable. The
  failure path is a long left-deep chain (`1+1+...`, 100,000 terms, 200 KB) that overflows the
  V8 stack inside WASM. The wrapper catches the `RangeError`, discards its WASM instance, and
  rethrows `SqlError('stack depth limit exceeded')` with `cause` set. So an "ordinary parse
  error" must be `error instanceof SqlError && error.cause === undefined`. Section 8.2 should
  add a 100,000-term `1+1+...` case next to the 50,000 parentheses case.
- **Recovery.** After overflow, timeout, an uncaught exception and `process.exit` in the
  worker, a new worker parsed the next query correctly.
- **Timeout.** A busy worker was reported after 1,001 ms and replaced with `terminate()`.
- **Difference: fd 1.** Worker `stdout: true` captures `console.log` and `process.stdout`, and
  the child's stdout stayed at 0 bytes across all cases. But a direct `fs.writeSync(1, ...)`
  inside a worker does reach the process's fd 1. The 18.3.0 glue code uses neither
  `writeSync` nor `process.stdout` (the test asserts this, so an upgrade that changes it fails).
  The design's guarantee therefore depends on the library code, not on the worker option.

## Spike 8: `toolDefinition` and `Mcp-Param-` headers

Test: `test/spikes/mcp-param.spike.test.ts`, fixture `test/fixtures/servers/basic-http.ts`.

Result: **passes.**

- On a modern HTTP connection made with `prior` and no `tools/list`,
  `callTool(params, { toolDefinition })` sent `Mcp-Param-Region: eu-west-1` for a property
  annotated `"x-mcp-header": "Region"`.
- A property annotated `"x-mcp-header": "Authorization"` produced `Mcp-Param-Authorization`
  with the argument value. The transport's real `Authorization` header was unchanged. The
  prefix keeps an upstream annotation from overwriting a credential header.
- **Note.** Without `toolDefinition` and with a cold cache, the call went out without the
  header, and `createMcpHandler` 2.6.0 **accepted** it. Only a header that disagrees with the
  body is rejected. An SDK source comment suggests a missing header is rejected; the observed
  behavior is more lenient. Wicket should always pass `toolDefinition` from the pinned
  definition, so that headers do not depend on the SDK's cache.

## Spike 9: packaged CLI under `npx`

Script: `test/spikes/support/npx-node-versions.mjs`. It builds, runs `npm pack`, and for each
official Node build runs `npx --yes --package=<tgz> mcp-wicket --version` and
`... mcp-wicket serve` in an empty directory with an empty npm cache.

Result: **passes.**

| Node    | npm     | `--version`     | `serve` stub | stdout bytes from `serve` | First run |
| ------- | ------- | --------------- | ------------ | ------------------------- | --------- |
| 22.12.0 | 10.9.0  | `0.0.0`, exit 0 | exit 70      | 0                         | 4.0 s     |
| 22.24.0 | 10.9.9  | `0.0.0`, exit 0 | exit 70      | 0                         | 5.1 s     |
| 24.24.0 | 11.21.3 | `0.0.0`, exit 0 | exit 70      | 0                         | 4.8 s     |
| 26.15.1 | 11.21.3 | `0.0.0`, exit 0 | exit 70      | 0                         | 4.5 s     |

The first run includes installing the runtime dependencies from the registry. Linux only; the
macOS check is the CI `test-macos` job and the M6 release check.

## Other M0 decisions to review

- **License.** The design table says Apache-2.0, but `LICENSE` and `README.md` say MIT.
  `package.json` says MIT to match the license file. The maintainer should decide.
- **`private: true`.** `package.json` is marked private so that nobody publishes M0 by mistake.
  M6 removes it. `npm pack` and `npx --package=<tgz>` still work.
- **CLI option table.** Section 7.2 lists only the command modules. M0 adds
  `src/cli/options.ts` (every flag, default, choice and conflict from section 4, read by both
  `cli/index.ts` and the command modules) and `src/cli/stub.ts`. Both are shared and frozen
  like `cli/index.ts`. Lane owners fill in the `run` function of their command modules only.
- **Build floor.** `tsdown` needs Node 22.18, 24.11 or 26 to build. The runtime floor stays
  `>=22.12`, verified by spike 9. Fixtures and spike helpers are `.ts` files run directly by
  Node with type stripping (on by default since 22.18; the CI matrix uses current 22.x).
- **CI and `test:package`.** `test:package` runs in the `check` job on Linux with Node 24.
  Linux and macOS test jobs are separate, and there is no aggregate gate job, so a cancelled
  macOS run stays visible.
- **bin.ts guard.** The stdout guard is installed when the first non-option argument is
  `serve`. There are no program-level options with values today, so this is exact. If one is
  added, the detection must change.
