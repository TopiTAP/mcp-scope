# Contributing to `mcp-scope`

Thank you for your interest in contributing to `mcp-scope`!

## Development Setup

Requirements:
- Node.js >= 20.0.0
- npm >= 10.0.0

```bash
git clone https://github.com/TopiTAP/mcp-scope.git
cd mcp-scope
npm install
npm run test:ts
```

## Architecture Overview

- `src/client/` — MCP transport clients (JSON-RPC 2.0 over stdio)
- `src/analyzer/` — Token profiler, JSON Schema linter, and security/tool-poisoning scanner
- `src/config/` — MCP client configuration file parser and auditor
- `src/reporters/` — Output formatters (`terminal`, `json`, `markdown`, `sarif`)
- `src/cli.ts` — CLI entry point and argument parsing
- `src/index.ts` — Programmatic TypeScript/JavaScript API

## Design Principles

1. **Zero runtime dependencies:** Keep `dependencies` empty in `package.json`. Use built-in Node.js APIs.
2. **Deterministic & testable:** Every new lint or security rule must include both positive (flagged) and negative (clean) unit tests.
3. **Clear rule IDs:** Follow the naming pattern:
   - `SEC-xxx` — Security & tool-poisoning rules
   - `SCHEMA-xxx` — MCP spec & JSON Schema rules
   - `TOK-xxx` — Context token budget & bloat rules
   - `CFG-xxx` — Client configuration audit rules

## Pull Request Checklist

- [ ] Run `npm run typecheck` and `npm run test:ts` locally
- [ ] Add unit tests for new rules, transports, or bug fixes
- [ ] Update `README.md` or `CHANGELOG.md` if behavior or CLI flags change
- [ ] Keep commits focused with clear messages
