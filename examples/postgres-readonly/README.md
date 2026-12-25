# Read-only PostgreSQL analytics

Run a sales report or inspect its estimated plan. Measuring the actual plan runs the
query, so `postgres.explain_query` with `analyze: true` asks for approval every time.
Both tools must pass the same PostgreSQL syntax tree check. A write, a writable CTE,
DDL, `COPY` or a second statement is denied before anyone can approve it.

## Try it offline

Run these commands from this directory with `mcp-wicket` on your PATH. No database
or credentials are needed.

```sh
mcp-wicket test --config wicket.yaml --suite wicket.test.yaml --require-coverage
mcp-wicket test --config wicket.yaml --tool postgres.explain_query \
  --args '{"sql":"SELECT count(*) FROM orders","analyze":true}'
```

The second command should report `CONFIRM` from `approve-analysis`. Pass the plain
`SELECT` to the planner. The [SQL validator](../../docs/policy.md) rejects raw
`EXPLAIN ANALYZE` in the SQL text, including when sent to `postgres.execute_sql`.

## Connect a warehouse

1. Install a reviewed version of [Postgres MCP](https://github.com/crystaldba/postgres-mcp).
   The config starts `postgres-mcp` in restricted mode. Use the executable's absolute path if needed.
2. Set `WAREHOUSE_READONLY_URL` in the proxy's environment. Use a read-only role with
   access only to the reporting data. Views and functions can run code the SQL check cannot see.
3. Run `mcp-wicket lock --config wicket.yaml` and review the tool definitions.
   Check that [`explain_query`](https://github.com/crystaldba/postgres-mcp/blob/main/src/postgres_mcp/server.py)
   takes a boolean `analyze` flag that defaults to false. Omit `hypothetical_indexes`.

## Optional CSV export

If your server offers a separate `export_csv` tool that takes only `sql` and returns
the CSV inline, append this entry to `rules`. The existing `postgres.*` requirement
checks its SQL too. Leave tools that accept an output path or destination URL disabled.

```yaml
- id: approve-export
  effect: confirm
  tools: ["postgres.export_csv"]
  remember: none
  reason: Review the rows and columns before exporting data.
```

Append these entries to `cases` and rerun the suite with the rule enabled.

```yaml
- name: exporting a report needs approval
  tool: postgres.export_csv
  args: { sql: "SELECT region, sum(total) FROM orders GROUP BY region" }
  expect: { decision: confirm, rule: approve-export }
- name: an export still requires a read-only query
  tool: postgres.export_csv
  args: { sql: "DELETE FROM orders RETURNING id" }
  expect: { decision: deny, rule: read-only-sql }
```
