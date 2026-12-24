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

## Status

`mcp-wicket` v0.1 is currently under active implementation. The complete v0.1 architecture, security model, contracts, and milestone plan live in [docs/design.md](docs/design.md).

## License

[MIT](LICENSE)
