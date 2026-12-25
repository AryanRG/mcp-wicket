# Security Policy

## Scope and threat model

`mcp-wicket` enforces argument-level policy, tool-definition pinning, confirmation, and secret redaction for MCP tool calls that pass through it. It is **not** a sandbox.

See [docs/threat-model.md](docs/threat-model.md) and section 6 of [docs/design.md](docs/design.md) for trust boundaries, security controls, and bypass defenses.

## What `mcp-wicket` does not protect against

- **Shell or file write bypass:** an agent with a shell or direct file access can run an upstream server directly, edit `wicket.yaml`, or read tokens from the client config. Keep `wicket.yaml` and `wicket.lock.json` outside writable workspace roots and use your client's own controls for built-in tools.
- **Dishonest upstream servers:** a pinned tool definition proves the declared description and schema have not changed since approval. It does not prove that the server's code behaves honestly.
- **OS process privileges:** stdio servers run with the invoking user's permissions. `mcp-wicket` checks MCP calls, not system calls.
- **Redaction blind spots:** secret redaction finds known configured values (and common encodings) and known token formats. It can miss split, obfuscated, binary, or unfamiliar secrets.
- **Prompt injection in results:** upstream tool outputs can contain prompt injection aimed at the model. Policy limits what later tool calls can do; it does not make untrusted prose safe.
- **Client-side auto-approval:** an accepted confirmation means the MCP client returned `accept`. Some clients support hooks or automated review that can answer without a person.

## Supported versions

During pre-1.0 development, security fixes target the latest minor release on `main`.

## Reporting a vulnerability

Please report suspected policy bypasses, redaction leaks, pinning defects, confirmation replay/spoofing flaws, or HTTP/stdio transport security issues privately using **GitHub Security Advisories** for `AryanRG/mcp-wicket` rather than opening a public issue.

When reporting, please include:

- A minimal `wicket.yaml` (and `wicket.lock.json` or mock tool schema if relevant).
- The tool name and JSON arguments (or upstream payload) that reproduce the issue.
- Your `mcp-wicket --version`, Node.js version, and OS.

Do not include real credentials or production secrets in reports; use synthetic tokens built for reproduction.
