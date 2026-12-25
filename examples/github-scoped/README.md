# GitHub access for one organization

An assistant can inspect files, issues and pull requests in any `acme` repository
the token can read. It can open PRs only in `acme/web` and `acme/docs`, with approval
for each one. Even a draft needs approval. The policy denies pushes and deletions
explicitly. Everything else, including merging a PR, is denied by default.

## Try it offline

From this directory, run the suite and trace a PR request. No GitHub token is needed.

```sh
mcp-wicket test --config wicket.yaml --suite wicket.test.yaml --require-coverage
mcp-wicket test --config wicket.yaml --tool github.create_pull_request \
  --args '{"owner":"acme","repo":"docs","title":"Fix link","head":"fix-link","base":"main"}'
```

The trace should show `CONFIRM` from `approve-pr`. Change `docs` to `mobile` and
`pr-destinations` will deny the call before the client can ask for approval.

## Use your organization

1. Replace `acme`, `web` and `docs` in the policy and suite. The owner and PR
   destination checks use exact spelling. Keep a read-only repository in the cases.
2. Set `GITHUB_TOKEN` in the proxy's environment for the
   [remote GitHub MCP server](https://github.com/github/github-mcp-server).
   Limit the token to the repositories and operations you need.
3. Run `mcp-wicket lock --config wicket.yaml` and review the available tools.
   Compare the read tools and their argument names with the pinned definitions.
   The suite also uses hypothetical names such as `force_push` to check how
   the deny rules would handle additional tools.

The policy requires separate `owner` and `repo` fields. It leaves global search
disabled because a free-text search can refer to repositories outside the organization.
