# Changelog

All notable changes to `mcp-scope` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.7.0] - 2026-12-12

### Added
- **Auto-Remediation Engine (`mcp-scope fix` & `mcp-scope doctor --fix`):**
  - Safely fixes `CFG-001` (replaces hardcoded secrets in `env` and `headers` with `${VAR}` placeholders and outputs `export` hints without printing raw secrets), `CFG-002` (pins unpinned `npx` packages via `--pin-versions`), and `CFG-005` (upgrades non-localhost `http://` URLs to `https://`).
  - Supports `--dry-run`, `--no-backup` (creates `.bak` backups by default), and `terminal` / `json` / `markdown` output.
- **`run_mcp_doctor` Built-in MCP Tool (`mcp-scope mcp`):**
  - Added `run_mcp_doctor` as the 5th read-only tool in `mcp-scope mcp`, allowing AI assistants to run full local environment & multi-config health checks directly.
- **Automated Release Workflow (`.github/workflows/release.yml`):**
  - Runs typecheck, build, test suite, and self-audit on `v*.*.*` tags, creates a GitHub Release with generated notes, and publishes to npm when `NPM_TOKEN` is configured.

## [0.6.0] - 2026-12-09

### Added
- **Environment & Multi-Config Health Check (`mcp-scope doctor`):**
  - Checks Node.js (`>= 20`), `npm`, `npx`, and project ruleset (`mcp-scope.config.json`) availability.
  - Auto-discovers and audits all local Claude Desktop, Claude Code (`.mcp.json`, `~/.claude.json`), Cursor, and VS Code MCP configuration files in one command.
  - Supports `--live` server probing, combined `--max-tokens` budget gating, `--fail-on` severity gates, and `terminal` / `json` / `markdown` / `html` outputs with a prioritized fix checklist.
- **Official MCP Registry Manifest (`server.json`):**
  - Added `server.json` (`https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json`) for `io.github.TopiTAP/mcp-scope` (`@ha282504/mcp-scope` `mcp` stdio transport) so `mcp-scope` can be published to `registry.modelcontextprotocol.io` and indexed by Glama, PulseMCP, and Smithery.

## [0.5.0] - 2026-12-06

### Added
- **Built-in MCP Server Mode (`mcp-scope mcp`):** Run `mcp-scope` itself as a zero-dependency stdio MCP server exposing 4 read-only tools (`audit_mcp_config`, `inspect_mcp_server`, `scan_mcp_manifest`, `list_mcp_scope_rules`) for Claude Code, Claude Desktop, and Cursor. Passes its own `mcp-scope` self-inspection with Grade A and zero findings.
- **CI Self-Audit & Examples:** Added `.github/workflows/self-audit.yml` (dogfooding `mcp-scope` in CI with HTML report artifacts) plus copy-paste templates in `examples/mcp-scope.config.json` and `examples/github-action.yml`.
- **Official MCP Registry Metadata:** Added `"mcpName": "io.github.TopiTAP/mcp-scope"` to `package.json`.

## [0.4.0] - 2026-12-03

### Added
- **Custom Rulesets (`mcp-scope.config.json` / `.mcp-scoperc.json`):**
  - Auto-discovers `mcp-scope.config.json` or `.mcp-scoperc.json` in the working directory (bypass with `--no-config` or specify explicitly with `--rules-config <file>`).
  - Supports project-level `maxTokens`, `maxToolTokens`, `maxToolsCount`, and `failOn` defaults, per-rule enable/disable and severity overrides (`rules`), wildcard `ignore` patterns (`tools`, `rules`, `targets`), and custom regex rules (`customRules` with `forbid` / `require` modes and field targeting).
  - Added `mcp-scope init` command to scaffold a starter `mcp-scope.config.json`.
  - Custom rule definitions are automatically included in SARIF 2.1.0 output.
- **Interactive Standalone HTML Reports (`--format html`):**
  - Zero-dependency, XSS-safe, offline-ready HTML report across `inspect`, `scan`, `audit-config`, `diff`, and `rules`.
  - Features dark/light theme toggle, JSON export button, sortable/searchable tool token breakdown, and interactive severity/category/text finding filters.
- **GitHub Action Inputs/Outputs:**
  - Added `rules-config` input and `html-file` input/output to `action.yml` and `scripts/run-action.mjs`.

## [0.3.0] - 2026-12-02

### Added
- **Remote Streamable HTTP & Legacy SSE Transport (`src/client/http-client.ts`):** Inspect live remote MCP servers over Streamable HTTP (`POST` JSON / `text/event-stream`, `Mcp-Session-Id` lifecycle, `DELETE` cleanup) and legacy HTTP+SSE (`GET` SSE `endpoint` discovery + `POST` messages) with automatic protocol negotiation (`--transport auto|streamable-http|sse`).
- **Remote CLI & Auth Support:** Run `mcp-scope inspect https://...` or `--url <url>` with repeatable `-H, --header "Authorization: Bearer ..."` headers.
- **Live Remote Config Auditing & Header Secret Detection:** `audit-config --live` now probes configured remote `url` MCP servers over HTTP/SSE, and `CFG-001` flags hardcoded secrets inside server `headers` blocks.
- **GitHub Action Remote Inputs:** Added `url`, `headers`, and `transport` inputs to `action.yml` and `scripts/run-action.mjs` for `mode: inspect`.

## [0.2.0] - 2026-11-30

### Added
- **Official GitHub Action (`action.yml` + `scripts/run-action.mjs`):** Run `mcp-scope` in GitHub Actions (`inspect`, `scan`, or `audit-config`), export outputs (`score`, `grade`, `total-tokens`, `findings-count`, `passed`, `sarif-file`), write Job Summaries, and automatically post/update PR summary comments.
- **Snapshot & Manifest Diffing (`mcp-scope diff <before.json> <after.json>`):** Track token footprint deltas, added/removed tools, breaking schema changes (removed parameters, type changes, new required fields), and newly introduced security findings with `--fail-on-breaking`, `--fail-on-new-high`, and `--max-token-increase` CI gates.

## [0.1.0] - 2026-11-27

### Added
- **MCP Stdio Client (`inspect`):** Spec-compliant JSON-RPC 2.0 handshake (`initialize`, `notifications/initialized`, `tools/list`, `resources/list`, `prompts/list`) supporting both NDJSON and `Content-Length` framing.
- **Context Token Profiler:** Per-tool, per-resource, per-prompt, and total context token estimation with bloat warnings and configurable `--max-tokens` CI budget gating.
- **Schema & Spec Linter:** Validates tool naming conventions, descriptions, JSON Schema types/properties/required fields, nesting depth, and MCP safety annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`).
- **Tool-Poisoning & Security Scanner:** Detects hidden/zero-width/bidi/tag Unicode characters, prompt-injection override phrases, sensitive credential path references, cross-tool shadowing cues, and exfiltration directives.
- **MCP Client Config Auditor (`audit-config`):** Audits `claude_desktop_config.json`, `.mcp.json`, Cursor, and VS Code MCP config files for hardcoded secrets, unpinned `npx` commands, risky shell wrappers, and optional live token profiling across all configured servers.
- **Offline Manifest Scanner (`scan`):** Audits exported MCP `tools/list` JSON manifests in CI without spawning live servers.
- **Multi-format Reporters:** Colorized terminal tables, JSON, GitHub-flavored Markdown (PR-ready), and SARIF 2.1.0 (GitHub Code Scanning compatible).
- **Zero Runtime Dependencies:** Built purely on Node.js standard library APIs.
