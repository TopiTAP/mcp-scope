# Changelog

All notable changes to `mcp-scope` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- Added a dependency-free `npm run test:coverage` command using Node's built-in coverage reporting. The current baseline is recorded in the remediation plan; no coverage gate is set yet.
- Schema linting now inspects input and output schemas with bounded traversal and reports JSON Schema 2020-12 constructs it does not validate. Token counts are labeled heuristic estimates over canonical serialized definitions, with optional user calibration. Advertised-list page and item caps are configurable and incomplete inventories are marked in reports.

- Bundled MCP tool inputs now have explicit shape and size limits with runtime validation. Stdio probes close stdin and allow graceful exit before bounded termination escalation; doctor checks npm/npx without constructing shell commands, and numeric CLI flags enforce safe ranges.
- Config auditing now reports malformed server maps, entries, arguments, environment/header values, and URLs explicitly. The fixer validates input and output, proposes remote HTTP-to-HTTPS changes unless `--upgrade-http` is supplied, and uses same-directory atomic replacement while preserving file mode.
- `baseline` now writes v2 files with deterministic hashes for full tool definitions and supplied server identity, instructions, and capabilities. `diff --baseline` still reads v1 with its original coverage and reports migration guidance. Older readers need upgrading to read v2 files, and CI may flag changes in newly covered fields.

### Added
- Discover Cline's default MCP settings and label the config in `doctor`.
- `--upgrade-http` explicitly applies proposed TLS URL changes; the report states HTTPS availability is unverified. Package version selection is documented as version pinning without provenance or integrity verification.
- Security scanning now traverses complete tool, resource, and prompt metadata and reports JSON paths with rule labels rather than embedding matched text. Reports describe metadata-only heuristic coverage and its limits; common credentials are redacted from reports, live-probe errors, CLI errors, and MCP error responses.
- `diff --baseline --baseline-sha256` optionally verifies the exact baseline file against a separately trusted SHA-256 digest.
- `doctor` and `audit-config` discover Continue's JSON MCP configs in the workspace's `.continue/mcpServers/` folder and label them `Continue (.continue/mcpServers/<file>)`. Continue's YAML block files there are not read.
- `CFG-001` reports hardcoded secrets in server arguments by index without printing their values.
- `CFG-002` checks `uvx` and `bunx` package versions and reports manual pinning instructions in `fix`.

## [0.10.0] - 2026-12-26

### Added
- `SCHEMA-011` flags empty enums, duplicate choices, and defaults outside the enum on top-level tool parameters.
- GitHub Releases now get rich notes generated from the CHANGELOG section for the tag (`scripts/release-notes.mjs`); v0.7.1–v0.9.0 notes backfilled.

### Changed
- Trimmed built-in MCP tool descriptions (with a usage example each) from ~1,125 to ~818 context tokens per turn.
- MCP server now negotiates protocol version: echoes supported client versions (2024-11-05, 2025-03-26, 2025-06-18), otherwise offers 2025-03-26.

### Fixed
- Reject malformed manifest collections and entries instead of scanning them as an empty server.
- Reject unsupported CLI output formats with exit code 2 before reading input or probing servers. The help text lists the formats available to each command.

### Thanks
- @AAD0098 — `SCHEMA-011` enum rule and CLI output-format validation.
- @oijiqsoji — malformed manifest collections/entries are now rejected instead of scanned as empty.
- @chenxiaokeng666-prog — worked-example documentation.
- @wilsonccccc — TensorBlock MCP Index badge.

## [0.9.0] - 2026-12-20

### Added
- Added manifest baselines and drift checks with token budgets and CI-friendly reports.
- Listing-prep files for Glama and Smithery: `glama.json`, a multi-stage `Dockerfile` with `.dockerignore`, and `scripts/build-smithery-bundle.mjs` to scaffold a Smithery MCPB bundle directory.
- Issue template configuration (`.github/ISSUE_TEMPLATE/config.yml`) disabling blank issues and linking to GitHub Discussions.

### Changed
- Enriched all built-in MCP server tool descriptions and parameter docs for clarity (purpose, sibling-tool guidance, return format, side-effect notes, examples) and added human-readable tool titles; no behavior changes.
- Expanded docs: README "How it compares" table and "Which command when?" quick picker, plus CONTRIBUTING good-first-issue guidance, rule-authoring steps, and local gates.

## [0.8.0] - 2026-12-17

### Added
- **MCP Registry Auto-Publish:** The release workflow now installs a pinned `mcp-publisher` (`v1.8.34`) after verifying its SHA-256 checksum and Sigstore bundle (via `cosign`), validates `server.json`, logs in with GitHub OIDC, waits for npm propagation, and publishes to the official MCP Registry with retries.
- **Windsurf & Gemini CLI Config Discovery:** `doctor` and `audit-config` now discover Windsurf (`~/.codeium/windsurf/mcp_config.json`) and Gemini CLI (project `.gemini/settings.json` and `~/.gemini/settings.json`) configs, including remote `serverUrl` and `httpUrl` entries for transport detection, `CFG-005` checks, and live probing.
- **macOS CI:** Added `macos-latest` to the CI test matrix.

## [0.7.2] - 2026-12-16

### Changed
- npm publishing now uses [Trusted Publishing (OIDC)](https://docs.npmjs.com/trusted-publishers) instead of the `NPM_TOKEN` secret.
- Refreshed GitHub Actions to current majors (checkout/setup-node/upload-artifact v7, action-gh-release v3), clearing Node 20 deprecation warnings.

## [0.7.1] - 2026-12-16

### Changed
- Added `scripts/check-version-sync.mjs` and wired it into CI and the release workflow so the release tag must match `package.json`.
- Refreshed the README example output and version pins to `0.7.1`.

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
