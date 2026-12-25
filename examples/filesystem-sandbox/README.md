# Filesystem access for one workspace

Read text files and list directories under `/work/project`. Each write or edit
requires approval. The `workspace-path` rule rejects access to `.env*` files,
`.git` and `.ssh` directories, including paths reached through links.
Listing a parent directory can still reveal excluded names.

## Try it offline

From this directory, run the suite without creating any files or links under `/work`.

```sh
mcp-wicket test --config wicket.yaml --suite wicket.test.yaml --require-coverage
```

The suite's virtual `symlinks` map lets `docs/intro.md` point to the workspace
README, blocks `settings` because it points to `.env.local`, and denies a write
through `reports` because it resolves outside the workspace. A single-call
`--tool` trace uses the host filesystem instead.

## Use your workspace

1. Install a reviewed version of the [filesystem MCP server](https://github.com/modelcontextprotocol/servers/tree/main/src/filesystem).
   Set `command` to the executable's absolute path if it is outside your PATH.
2. Replace `/work/project` in the server arguments, `within`, test cases and
   virtual link paths. Keep `/work/archive` outside the chosen root. Send absolute
   paths because the policy deliberately omits `base`.
3. Keep the policy and lockfile outside the writable workspace. Run
   `mcp-wicket lock --config wicket.yaml`, review the tool definitions and rerun
   the suite. Only tools with a single checked `path` are enabled. A move would
   need checks on both `source` and `destination`.

The server still needs its own directory restrictions. Path checks cannot detect
hard links or prevent files from changing between a check and a write.
