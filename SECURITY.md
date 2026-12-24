# Security Policy

## Scope and threat model

`mcp-wicket` enforces argument-level policy, tool-definition pinning, confirmation, and secret redaction for MCP tool calls that pass through it. It is **not** a sandbox: an agent with shell access or direct credentials to upstream systems can bypass the proxy.

See section 6 of [docs/design.md](docs/design.md) for trust boundaries, explicit non-goals, and bypass defenses.

## Reporting a vulnerability

Please report suspected policy bypasses, redaction leaks, or pinning defects privately using GitHub Security Advisories for `AryanRG/mcp-wicket` rather than opening a public issue. Include a minimal `wicket.yaml` and tool-call payload that reproduces the issue.
