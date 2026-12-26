# Client Setup Guide

`mcp-wicket` sits between one MCP client and any number of upstream MCP servers. It supports MCP protocol revision `2026-07-28` (modern) and `2025-11-25` and earlier handshake-based revisions (legacy) over stdio and hardened loopback Streamable HTTP.

---

## Quick setup with `mcp-wicket init`

`mcp-wicket init` imports servers from an existing client config, extracts every literal secret into `${VAR}` placeholders, and generates a safe starter `wicket.yaml` (`defaults.action: confirm`, `lock.required: true`, no active `allow` rules).

Without `--write` or `--install`, `init` prints the proposed YAML to stdout and changes nothing on disk. It never starts or contacts upstream servers. Use either `--output <path>` or its alias `--config <path>` to choose the YAML file.

```bash
# Dry run (inspect output first)
npx mcp-wicket init --from cursor

# Write wicket.yaml only
npx mcp-wicket init --from cursor --write

# Write wicket.yaml and rewrite standalone client JSON (creates a 0600 backup first)
npx mcp-wicket init --from cursor --install

# Roll back a modified client JSON file from its backup
npx mcp-wicket init --restore /path/to/mcp.json.wicket-backup-...
```

### Supported sources

| `--from` | Files read                                                   | Default surface | `--install` behavior                                                             |
| -------- | ------------------------------------------------------------ | --------------- | -------------------------------------------------------------------------------- |
| `claude` | `.mcp.json`, then local/user entries in `~/.claude.json`     | `direct`        | Rewrites standalone `.mcp.json`; prints exact manual steps for `~/.claude.json`. |
| `cursor` | `.cursor/mcp.json`, then `~/.cursor/mcp.json`                | `direct`        | Rewrites the standalone Cursor `mcp.json` file.                                  |
| `codex`  | `~/.codex/config.toml` (`mcp_servers` tables)                | `direct`        | Prints exact manual TOML steps (never rewrites comments in `config.toml`).       |
| `json`   | File passed via `--input <path>` (`mcpServers` or `servers`) | `search`        | Rewrites the standalone JSON file.                                               |

### Safety guarantees in `init`

- **Secret handling.** Literal `env` and HTTP header values, credential-like CLI arguments and URL credentials become `${VAR}` placeholders. When `--install` updates JSON, it moves only values from that file into the new `wicket` entry's `env` block. The CLI prints variable names only.
- **Existing installations.** If the target JSON already has a `wicket` entry, `--install` stops before writing either file. Update the managed YAML directly or restore the original client backup before reinstalling. `--force` only permits replacing the output YAML during installation.
- **Imported servers.** `--install` removes imported entries from standalone JSON and warns about other scopes. Legacy SSE servers (`"type": "sse"`) are unsupported. They stay in the client and remain callable outside wicket.
- **Safe file writes:** before modifying any file, `init` creates a mode `0600` backup next to the original, checks that the target has not changed since it was read, writes a temporary file with `O_CREAT | O_EXCL | O_NOFOLLOW`, and renames it into place. Symlink targets are refused.
- **Pinned package version:** generated client entries pin an exact `mcp-wicket@<version>` package version so an unpinned runner cannot undermine pinning.

---

## Per-client instructions

Before running `mcp-wicket lock` or `mcp-wicket budget`, set and export each variable listed by `init` in the shell that runs the command. Standalone commands read the shell environment even when `--install` stored values in the client's `wicket.env` block. For example, if the YAML references `${GITHUB_TOKEN}` and `${WAREHOUSE_READONLY_URL}`, both must be set in that shell.

Run `mcp-wicket lock` to review and pin upstream tool definitions before starting your client.

```bash
npx mcp-wicket lock --config /absolute/path/to/wicket.yaml
```

Keep `wicket.yaml` and `wicket.lock.json` outside writable workspace roots when the agent has filesystem or shell tools.

### Claude Code

1. Run `npx mcp-wicket init --from claude --write` (or `--install` for project `.mcp.json`).
2. If your servers live in `~/.claude.json`, `init --install` does not edit `~/.claude.json` directly because it is live application state. Follow the printed steps:
   - Remove the imported server entries from `mcpServers` in `~/.claude.json`.
   - Add a single `wicket` entry under `mcpServers` pointing to `mcp-wicket serve --config /absolute/path/to/wicket.yaml`, with the required secret variables in its `env` block.
3. Run `npx mcp-wicket lock --config /absolute/path/to/wicket.yaml`.
4. Add `allow` and `require` rules for tools you want to run without prompts, then verify them with `mcp-wicket test`.

### Cursor

1. Run `npx mcp-wicket init --from cursor --install` (updates `.cursor/mcp.json` or `~/.cursor/mcp.json` after creating a `0600` backup).
2. Run `npx mcp-wicket lock --config /absolute/path/to/wicket.yaml`.
3. Restart or reload MCP servers in Cursor. To roll back, run `npx mcp-wicket init --restore <backup-file>`.

### Codex

1. Run `npx mcp-wicket init --from codex --install` to write the YAML and print the TOML snippet. `--write` alone only writes the YAML.
2. In `~/.codex/config.toml`:
   - Remove the imported `[mcp_servers.<name>]` tables so Codex cannot call those servers directly.
   - Add the printed `[mcp_servers.wicket]` table:

```toml
[mcp_servers.wicket]
command = "npx"
args = ["-y", "mcp-wicket@0.1.0", "serve", "--config", "/absolute/path/to/wicket.yaml"]
env_vars = ["GITHUB_TOKEN", "WAREHOUSE_READONLY_URL"]
```

3. Export the listed variables in the shell that starts Codex, or supply them under `[mcp_servers.wicket.env]`. Also export them in the shell you use for `lock` and `budget`.
4. Run `npx mcp-wicket lock --config /absolute/path/to/wicket.yaml`.

### Generic MCP clients (stdio)

For any client that accepts standard `mcpServers` JSON:

```json
{
  "mcpServers": {
    "wicket": {
      "command": "npx",
      "args": ["-y", "mcp-wicket@0.1.0", "serve", "--config", "/absolute/path/to/wicket.yaml"],
      "env": {
        "GITHUB_TOKEN": "..."
      }
    }
  }
}
```

Use `--from json --input path/to/mcp.json --write` to convert an existing config automatically.

---

## Choosing a surface: `direct` vs `search`

`mcp-wicket` offers two tool surfaces (`surface.mode` in `wicket.yaml` or `--surface` on `serve`):

| Situation                                                                        | Recommended surface         | Why                                                                                                                                          |
| -------------------------------------------------------------------------------- | --------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| Client defers MCP tool schemas natively (for example Claude Code, Cursor, Codex) | `direct`                    | Keeps real exposed names (`github__get_issue`), preserves client-native deferral and per-tool UI permissions, and avoids discovery overhead. |
| Client loads every tool schema eagerly up front                                  | `search`                    | Puts all upstreams behind four compact meta-tools (`wicket_search`, `wicket_describe`, `wicket_call`, `wicket_status`).                      |
| You want specific high-frequency tools directly visible while deferring the rest | `search` + `surface.expose` | Lists the four meta-tools plus pinned tools named in `surface.expose`.                                                                       |
| Mixed models or providers without reliable native deferral                       | `search`                    | Gives a predictable, constant tool list that also keeps provider prompt caches stable.                                                       |

In `search` mode, the four meta-tools carry `_meta["anthropic/alwaysLoad"]: true` so clients with native deferral do not hide `wicket_search` behind another search step. Run `mcp-wicket budget --config wicket.yaml` to measure the exact `o200k_base` token trade-off for your own servers.

---

## Stdio vs hardened loopback HTTP

Stdio (`--transport stdio`, the default) is recommended for desktop and CLI MCP clients.

When a client connects over Streamable HTTP, run:

```bash
export WICKET_HTTP_TOKEN="$(openssl rand -hex 32)"
npx mcp-wicket serve --config /absolute/path/to/wicket.yaml --transport http --port 7717
```

Security controls in HTTP mode:

- **Loopback only:** binds strictly to `127.0.0.1` (no option to bind to another interface in v0.1).
- **Mandatory bearer token:** `WICKET_HTTP_TOKEN` must be set in the environment and at least 32 characters long. There is no unauthenticated mode and no CLI token flag (CLI arguments appear in process lists). Tokens are compared via SHA-256 + `crypto.timingSafeEqual`.
- **Browser / DNS-rebinding defense:** `Host` must be `127.0.0.1` or `localhost` (with optional matching port). Any request carrying an `Origin` header is rejected with `403`, and no CORS headers are ever sent.
- **Request bounds:** 2 MiB body cap, header and request timeouts, `Connection: close` on rejections.
- **Single-user mode:** all HTTP callers share one policy and one set of upstream credentials. Session approvals (`allow_session`) are always disabled over HTTP because callers cannot be isolated per session.

---

## Headless mode (`--headless`)

Pass `--headless` to `mcp-wicket serve` for unattended, CI, or background agent runs:

```bash
npx mcp-wicket serve --config /absolute/path/to/wicket.yaml --headless
```

In `--headless` mode, every call that requires confirmation (matching a `confirm` rule, reaching `defaults.action: confirm`, or triggering `secrets.input: confirm`) is **always denied** with `CONFIRM_UNAVAILABLE`. This takes precedence even if `wicket.yaml` sets `unsafe: true` and `confirm.unavailable: allow`.

---

## Protocol eras, confirmations, and list changes

`mcp-wicket` serves both MCP protocol eras (`2026-07-28` modern and `2025-11-25` / earlier legacy):

### Confirmation availability

| Client connection                     | Form elicitation declared | Confirmation behavior                                                                                                                                                              |
| ------------------------------------- | ------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Stdio (`2026-07-28` modern or legacy) | Yes                       | Supported (`inputRequired` on modern; SDK shim to `elicitation/create` on legacy). `allow_session` offered only when all rules allow it and no argument was shortened or redacted. |
| HTTP (`2026-07-28` modern)            | Yes                       | Supported via multi round-trip `inputRequired`. `allow_session` is never offered over HTTP.                                                                                        |
| HTTP (legacy, stateless)              | Any                       | Not available; denied with `CONFIRM_UNAVAILABLE` by default.                                                                                                                       |
| Any transport                         | No                        | Denied with `CONFIRM_UNAVAILABLE` by default (can only be overridden with `unsafe: true` and `confirm.unavailable: allow`).                                                        |
| Any transport (`--headless`)          | Any                       | Always denied with `CONFIRM_UNAVAILABLE`, regardless of `confirm.unavailable`.                                                                                                     |

### `tools/list` change notifications

| Surface and connection             | `tools.listChanged` | How clients learn of quarantined tools                                                                  |
| ---------------------------------- | ------------------- | ------------------------------------------------------------------------------------------------------- |
| `search` (any transport/era)       | `false`             | Tool list is constant; calls to quarantined tools return `TOOL_QUARANTINED`.                            |
| `direct`, stdio (legacy or modern) | `true`              | Unsolicited notification (legacy) or `subscriptions/listen` stream (modern).                            |
| `direct`, HTTP (modern)            | `true`              | `subscriptions/listen` stream.                                                                          |
| `direct`, HTTP (legacy stateless)  | `false`             | Reflected on the next `tools/list` call; calls to quarantined tools are refused immediately either way. |

---

## Manual client verification status

We tested the packed 0.1.0 CLI on Linux x86_64 with Node.js 24.24.0 on 26 December 2026. Each client connected over stdio in direct mode. The [test server](../test/fixtures/servers/basic-stdio.ts) recorded calls so we could check whether a request actually reached it.

| Client               | Approval for `demo.echo`                                                                         | With `mcp-wicket serve --headless` |
| -------------------- | ------------------------------------------------------------------------------------------------ | ---------------------------------- |
| Claude Code 2.1.355  | Selected `allow_once` in the terminal form. One call reached the server.                         | `CONFIRM_UNAVAILABLE`, zero calls  |
| Codex CLI 0.179.0    | Accepted the app-server form with `allow_once`. One call reached the server.                     | `CONFIRM_UNAVAILABLE`, zero calls  |
| MCP Inspector 2.21.0 | Selected `allow_once` in the terminal UI using the legacy protocol. One call reached the server. | `CONFIRM_UNAVAILABLE`, zero calls  |

Claude Code used a local model endpoint that requested the fixture tool. Codex used `mcpServer/tool/call` and an interactive response to `mcpServer/elicitation/request` with approvals set to `on-request`. These checks exercise the real clients without sending test data to a hosted model.

Cursor CLI `2026.12.23-045d656` listed `demo__add`, `demo__echo` and `wicket_status` with `mcp list-tools wicket`. This was a discovery check only. We did not verify Cursor desktop or Cursor approval prompts.

The separate [automated tests](../test/e2e/serve-and-lock.test.ts) use the official MCP SDK. They also cover HTTP and both protocol eras.
