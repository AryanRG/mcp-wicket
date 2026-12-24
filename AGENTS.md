# AGENTS.md

mcp-wicket is a local MCP proxy that enforces argument-level policy and reduces
tool-schema context. It is security software. A wrong "allow" is worse than a
wrong "deny".

## Before you start

1. Read `docs/design.md` (especially the sections named in your task). Section 6
   (Policy engine, security and threat model) is required reading for any change
   in `policy/`, `pipeline/`, `integrity/`, `redaction/`, `audit/` or `proxy/`.
2. Check which lane owns the files (section 7.2 of `docs/design.md`). Do not
   edit the other lane's files.
3. Keep one milestone item per pull request.

## Commands

    npm ci --ignore-scripts
    npm run lint
    npm run typecheck
    npm test -- path/to/file.test.ts
    npm run test:security
    npm run test:e2e        # needs npm run build first

Run focused tests while working. Let CI run the full matrix. Docker is not
needed.

## Invariants

- Only `pipeline/` calls an upstream tool. No shortcuts for meta-tools, pinned
  tools or tests.
- Uncertainty never grants access. Parse errors, wrong types and exceeded
  limits follow section 6 of `docs/design.md`.
- Check, hash and forward the same frozen arguments.
- Every matching `confirm` rule must be satisfied. One approval never stands in
  for another rule.
- Everything from an upstream that reaches the model is redacted first,
  including progress, errors and resource links.
- Never open a session with the SDK's `mode: 'auto'` on our stdio transport. Use
  the disposable probe.
- Tool names are matched exactly. Never trim, lowercase or normalize them.
- In stdio mode, stdout carries MCP messages only. Use the logger.
- Never log raw arguments, results, headers or environment values.
- Never use `RegExp` on a pattern that came from config or an upstream server.
  Use the RE2JS wrapper: `fullMatch` for policy, `search` for JSON Schema.
- Never retry a tool call after it was sent.
- Server descriptions, annotations and results are untrusted input.

## Tests

- A bug fix starts with a test that fails without the fix.
- A denial test asserts that the mock upstream received zero calls.
- Do not weaken a security test to make a change pass. Explain the conflict in
  the pull request instead.
- Build fake secrets at runtime. Never commit realistic tokens.
- Report skipped or failing tests honestly.

## Code

- TypeScript strict mode, ESM, no `any` outside SDK adapters.
- New runtime dependencies need a reason, a license check and a maintainer's
  agreement.
- Change `src/contracts/`, `src/cli/index.ts`, `package.json` and
  `package-lock.json` in separate pull requests.
- Update `CHANGELOG.md` for user-visible changes.

## Writing

- Plain, short sentences. No hype. Never use em dashes.
- Never claim a token saving without the command and fixture that produced it.
- Never call wicket a sandbox.

## Pull requests

State what changed, why, how it was tested, and any remaining risk. Disclose
AI assistance. Do not publish packages, create tags or change repository
settings.
