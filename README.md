# mcp-scope

[![CI](https://github.com/TopiTAP/mcp-scope/actions/workflows/ci.yml/badge.svg)](https://github.com/TopiTAP/mcp-scope/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/@ha282504/mcp-scope.svg)](https://www.npmjs.com/package/@ha282504/mcp-scope)
[![npm downloads](https://img.shields.io/npm/dm/@ha282504/mcp-scope.svg)](https://www.npmjs.com/package/@ha282504/mcp-scope)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js >= 20](https://img.shields.io/badge/node-%3E%3D20-brightgreen.svg)](https://nodejs.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-success.svg)](package.json)

**X-ray vision for Model Context Protocol (MCP) servers.**

`mcp-scope` is a fast, **zero-dependency** CLI and TypeScript library that inspects MCP servers and client configurations to:
- **Profile Context Token Bloat** — see exactly how many tokens each MCP server and tool injects into every LLM turn (plus estimated monthly API cost).
- **Lint MCP Schemas & Annotations** — catch broken JSON Schemas, missing parameter descriptions, deep nesting, and missing safety hints (`readOnlyHint`, `destructiveHint`).
- **Detect Tool Poisoning & Prompt Injection** — flag hidden/invisible Unicode characters (zero-width, BiDi, Unicode Tag block), instruction overrides, sensitive credential path references, and covert exfiltration directives.
- **Audit MCP Client Configs** — scan `claude_desktop_config.json`, `.mcp.json`, Cursor, and VS Code configs for hardcoded API keys, unpinned `npx` packages, and shell wrappers.
- **Gate CI Pipelines** — output terminal tables, JSON, GitHub PR Markdown, or **SARIF 2.1.0** (for GitHub Code Scanning) with `--max-tokens` and `--fail-on` exit codes.

---

## Why `mcp-scope`?

When you connect 4–6 MCP servers to Claude Code, Claude Desktop, or Cursor, their tool definitions are silently injected into **every prompt turn**. Bloated descriptions can burn **10,000+ tokens per turn**, poorly typed schemas cause tool-call retries, and untrusted third-party servers can hide prompt-injection payloads inside tool descriptions.

`mcp-scope` gives MCP server authors and AI engineering teams a single, zero-dependency command to catch all three before shipping or installing a server.

---

## Quick Start

```bash
# 1. Inspect any live stdio MCP server
npx @ha282504/mcp-scope inspect -- node ./dist/server.js

# 2. Inspect a remote Streamable HTTP or SSE MCP server
npx @ha282504/mcp-scope inspect https://mcp.example.com/mcp -H "Authorization: Bearer $TOKEN"

# 3. Enforce a token budget and fail CI on high/critical findings
npx @ha282504/mcp-scope inspect --max-tokens 3000 --fail-on high -- npx -y @modelcontextprotocol/server-memory

# 4. One-command local environment & multi-client MCP health check
npx @ha282504/mcp-scope doctor --live

# 5. Audit a specific MCP config (Claude Desktop, .mcp.json, Cursor, VS Code)
npx @ha282504/mcp-scope audit-config ./claude_desktop_config.json --live

# 6. Offline scan of an exported tools/list JSON manifest (fast CI)
npx @ha282504/mcp-scope scan ./tools-manifest.json --format sarif -o mcp-scope.sarif
```

Or install globally / as a dev dependency:

```bash
npm install -D @ha282504/mcp-scope
```

---

## Example Output

```text
mcp-scope v0.1.0  |  my-mcp-server@1.2.0
------------------------------------------------------------------------
  Health Score : 94/100 (Grade A)    Duration: 112ms
  Capabilities : 6 tools, 2 resources, 1 prompts
  Token Cost   : ~1,180 tokens/turn (avg 185/tool, est. ~$10.62/mo @ 100 turns/day)
  Token Budget : OK (limit: 3,000)
  Findings     : 0 critical, 0 high, 1 medium, 0 low

Top Context Token Consumers
------------------------------------------------------------------------
  search_documents   312 tok  [####----------] 26.4%  (desc:78 schema:216)
  create_issue       245 tok  [###-----------] 20.8%  (desc:52 schema:175)
  list_projects      140 tok  [##------------] 11.9%  (desc:34 schema:88)
```

---

## CLI Reference

| Command | Description |
| --- | --- |
| `mcp-scope inspect [opts] -- <cmd> [args...]` | Spawn an MCP stdio server, run handshake + `tools/list`, profile tokens & audit |
| `mcp-scope inspect [opts] <https://...>` | Connect to a remote Streamable HTTP or legacy SSE MCP server, profile tokens & audit |
| `mcp-scope scan <manifest.json> [opts]` | Offline audit of a JSON manifest (`{ tools, resources, prompts }` or tool array) |
| `mcp-scope diff <before.json> <after.json> [opts]` | Compare two manifests for token delta, breaking schema changes & new findings |
| `mcp-scope audit-config [path] [opts]` | Audit MCP client config files (auto-discovers local configs if path omitted) |
| `mcp-scope doctor [paths...] [opts]` | One-command environment & multi-config MCP health check + prioritized fix checklist |
| `mcp-scope fix [path] [opts]` | Auto-remediate config secrets (`CFG-001`), unpinned `npx` (`CFG-002`), and `http://` (`CFG-005`) |
| `mcp-scope init [options]` | Scaffold a starter `mcp-scope.config.json` custom ruleset |
| `mcp-scope mcp` | Run `mcp-scope` as a stdio MCP server (for Claude Code / Desktop / Cursor) |
| `mcp-scope rules [--format ...]` | List all built-in security, schema, token, and config rules |

### Key Flags

| Flag | Description |
| --- | --- |
| `-f, --format <fmt>` | `terminal` (default), `json`, `markdown`, `sarif`, or `html` |
| `-o, --output <file>` | Write output to a file |
| `--rules-config <file>` | Load a custom `mcp-scope.config.json` ruleset (auto-discovered in cwd by default) |
| `--no-config` | Skip auto-discovery of `mcp-scope.config.json` |
| `--url <url>` | Explicit remote MCP server URL (`http://` or `https://`) |
| `-H, --header <Key: Value>` | Custom HTTP header for remote MCP inspection (repeatable) |
| `--transport <mode>` | HTTP transport mode: `auto` (default), `streamable-http`, or `sse` |
| `--max-tokens <n>` | Fail (`exit 1`) if total token footprint exceeds `<n>` |
| `--max-tool-tokens <n>` | Flag individual tools above `<n>` tokens (default: `500`) |
| `--fail-on <severity>` | Fail (`exit 1`) on findings `>=` `critical`, `high`, `medium`, or `low` |
| `--timeout <ms>` | MCP handshake/request timeout in milliseconds (default: `15000`) |
| `--live` | For `audit-config`: also probe enabled stdio & HTTP/SSE servers to compute combined token footprint |
| `--no-color` | Disable ANSI terminal colors |

### Custom Rulesets (`mcp-scope.config.json`)

Run `mcp-scope init` to generate a starter `mcp-scope.config.json` for rule severity overrides, wildcard tool ignores, token budgets, and custom regex rules:

```json
{
  "maxTokens": 4000,
  "failOn": "high",
  "rules": {
    "SCHEMA-008": false,
    "TOK-002": "high"
  },
  "ignore": {
    "tools": ["legacy_*"]
  },
  "customRules": [
    {
      "id": "ORG-001",
      "title": "Disallow internal hostnames or TODO notes",
      "severity": "medium",
      "category": "security",
      "pattern": "(\\.internal\\b|TODO|FIXME)",
      "mode": "forbid",
      "fields": ["description", "schema"]
    }
  ]
}
```

---

## Built-in Rules

### Security & Tool Poisoning (`SEC`)
| Rule | Severity | Description |
| --- | --- | --- |
| `SEC-001` | CRITICAL | Hidden/invisible Unicode (zero-width, BiDi overrides, Unicode Tag block) |
| `SEC-002` | CRITICAL | Prompt injection / instruction override directives in tool metadata |
| `SEC-003` | HIGH | References to sensitive credential stores (`~/.ssh`, `.env`, AWS creds, etc.) |
| `SEC-004` | HIGH | Potential covert data-exfiltration directives |
| `SEC-005` | MEDIUM | Cross-tool shadowing or hijacking language |
| `SEC-006` | MEDIUM | Shell/code/SQL execution tool missing `annotations.destructiveHint: true` |

### Schema & MCP Spec (`SCHEMA`)
| Rule | Severity | Description |
| --- | --- | --- |
| `SCHEMA-001` | HIGH | Invalid MCP tool name (must be 1–64 chars matching `^[a-zA-Z0-9_.-]+$`) |
| `SCHEMA-002` | MEDIUM | Missing or empty tool description |
| `SCHEMA-003` | HIGH | Missing or non-object `inputSchema` |
| `SCHEMA-004` | HIGH | `required` field missing from `inputSchema.properties` |
| `SCHEMA-005` | MEDIUM | Parameter missing description |
| `SCHEMA-006` | MEDIUM | Parameter missing explicit JSON Schema type/enum/composition |
| `SCHEMA-007` | LOW | Deeply nested `inputSchema` (> 4 levels) |
| `SCHEMA-008` | LOW | Missing MCP safety annotations (`readOnlyHint` / `destructiveHint`) |
| `SCHEMA-009` | HIGH | Contradictory annotations (`readOnlyHint: true` and `destructiveHint: true`) |
| `SCHEMA-010` | HIGH | Duplicate tool name registered on the same server |

### Context Token Budgets (`TOK`)
| Rule | Severity | Description |
| --- | --- | --- |
| `TOK-001` | HIGH | Server total token footprint exceeds `--max-tokens` budget |
| `TOK-002` | MEDIUM | Single tool exceeds `--max-tool-tokens` (default `500`) |
| `TOK-003` | LOW | Overly verbose tool description (> 1,200 characters) |
| `TOK-004` | MEDIUM | Excessive tool count (> 40 tools on one server) |

### Client Config Security (`CFG`)
| Rule | Severity | Description |
| --- | --- | --- |
| `CFG-001` | CRITICAL | Hardcoded API key, token, or secret in `env` block |
| `CFG-002` | MEDIUM | Unpinned `npx` package (missing explicit semver version) |
| `CFG-003` | HIGH | Shell wrapper (`sh`, `bash`, `cmd`, `powershell`) used to launch server |
| `CFG-004` | MEDIUM | Malformed server entry (missing both `command` and `url`) |
| `CFG-005` | MEDIUM | Unencrypted `http://` remote MCP server (non-localhost) |

---

### `mcp-scope doctor`

Run a single command to verify your local Node.js / `npm` / `npx` toolchain, auto-discover all Claude Desktop, Claude Code, Cursor, and VS Code MCP configs, audit them (optionally probing live servers with `--live`), and print a prioritized fix checklist:

```bash
# Static check across all discovered local MCP configs
npx @ha282504/mcp-scope doctor

# Probe all enabled servers live and generate an interactive HTML report
npx @ha282504/mcp-scope doctor --live --format html -o doctor-report.html

# Preview or apply auto-fixes (replaces hardcoded secrets with ${VAR}, upgrades http://, pins npx)
npx @ha282504/mcp-scope fix --dry-run --pin-versions
npx @ha282504/mcp-scope doctor --fix
```

### Use `mcp-scope` Inside Claude Code / Claude Desktop / Cursor

Add `mcp-scope` as an MCP server (`io.github.TopiTAP/mcp-scope` in `server.json`) so your AI assistant can audit configs, manifests, and live servers directly:

```json
{
  "mcpServers": {
    "mcp-scope": {
      "command": "npx",
      "args": ["-y", "@ha282504/mcp-scope@0.7.0", "mcp"]
    }
  }
}
```

## Programmatic API

```ts
import {
  inspectAndAuditStdio,
  inspectAndAuditHttp,
  formatAuditReport,
} from '@ha282504/mcp-scope';

const report = await inspectAndAuditStdio(
  { command: 'node', args: ['./dist/my-mcp-server.js'] },
  { maxTokens: 3000, failOn: 'high' },
);

const remoteReport = await inspectAndAuditHttp(
  {
    url: 'https://mcp.example.com/mcp',
    headers: { Authorization: `Bearer ${process.env.MCP_TOKEN}` },
  },
  { maxTokens: 4000, failOn: 'high' },
);

console.log(`Score: ${report.score}/100 (${report.grade})`);
console.log(`Remote transport: ${remoteReport.transport}`);
```

---

## GitHub Actions CI Usage

Use the official `TopiTAP/mcp-scope` GitHub Action to audit your MCP server on every PR, post a summary comment, and upload SARIF findings:

```yaml
permissions:
  contents: read
  pull-requests: write
  security-events: write

steps:
  - uses: actions/checkout@v4
  - uses: actions/setup-node@v4
    with:
      node-version: 22

  - name: Audit MCP server with mcp-scope
    uses: TopiTAP/mcp-scope@v0.7.0
    with:
      mode: inspect
      command: node ./dist/server.js
      # Or inspect a remote Streamable HTTP / SSE MCP server:
      # url: https://mcp.example.com/mcp
      # headers: 'Authorization: Bearer ${{ secrets.MCP_TOKEN }}'
      max-tokens: 4000
      fail-on: high
      sarif-file: mcp-scope.sarif
      html-file: mcp-scope.html
      comment-pr: true

  - name: Upload SARIF to GitHub Security
    if: always()
    uses: github/codeql-action/upload-sarif@v3
    with:
      sarif_file: mcp-scope.sarif
```

---

## Roadmap

- [x] `v0.1.0` — Stdio JSON-RPC client, BPE-calibrated token profiler, 25 schema/security/token/config rules, CLI, library API, Terminal/JSON/Markdown/SARIF reporters
- [x] `v0.2.0` — Official GitHub Action (`action.yml`) with automatic PR summary comments + `mcp-scope diff` breaking-change & token-delta analyzer
- [x] `v0.3.0` — Streamable HTTP & legacy SSE remote MCP transport, auth headers, and live remote config auditing
- [x] `v0.4.0` — Custom rulesets (`mcp-scope.config.json`) & interactive standalone HTML report (`--format html`)
- [x] `v0.5.0` — Built-in stdio MCP server mode (`mcp-scope mcp`), CI self-audit dogfooding, and ready-to-use examples
- [x] `v0.6.0` — `mcp-scope doctor` environment & multi-config health check + `server.json` Official MCP Registry manifest
- [x] `v0.7.0` — `mcp-scope fix` & `doctor --fix` auto-remediation, `run_mcp_doctor` MCP tool, and automated GitHub Release workflow

## License

MIT © [Hamza Qasim (TopiTAP)](https://github.com/TopiTAP)
