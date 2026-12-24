# Contributing

Read `AGENTS.md` and `docs/design.md` first. Section 7.2 of the design says which lane owns
which files. Keep one milestone item per pull request.

## Requirements

- Node 22.18 or newer on the 22 line, 24.11 or newer, or 26, to build and test. The build
  tool needs these versions, and the test fixtures are TypeScript files that Node runs
  directly with type stripping.
- The published CLI runs on Node 22.12 or newer.
- Docker is not needed.

## Commands

    npm ci --ignore-scripts
    npm run format:check
    npm run lint
    npm run typecheck
    npm run build
    npm test
    npm run test:security
    npm run test:e2e          # needs npm run build first
    npm run test:package
    npm run check:generated
    npm run check:deps
    npm run check:style

`npm run test:spikes` runs the M0 spike tests. They are not part of CI. Their results are in
`docs/m0-spikes.md`.

## Rules

- Never use em dashes. `npm run check:style` fails on them.
- A bug fix starts with a test that fails without the fix.
- Build fake secrets at runtime. Never commit realistic tokens.
- Update `CHANGELOG.md` for user-visible changes.
- Disclose AI assistance in the pull request.
