# Changelog

All notable changes to this project are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- M0 foundation: TypeScript strict ESM package, exact pinned dependencies, lint, format,
  type check, build and test scripts.
- Frozen contracts in `src/contracts/` and fakes for every port in `test/fakes/`.
- The `mcp-wicket` CLI with all six commands registered: `serve`, `init`, `lock`, `test`,
  `budget` and `audit`. Each command is a stub that exits with code 70 for now.
- A stdout guard for stdio mode, so that only MCP messages reach stdout.
- Mock upstream fixtures `basic-stdio`, `basic-http` and `exits-on-probe`.
- GitHub Actions CI with separate Linux and macOS test jobs.
- Spike results in `docs/m0-spikes.md`.
