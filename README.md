# mcp-scope

[![CI](https://github.com/TopiTAP/mcp-scope/actions/workflows/ci.yml/badge.svg)](https://github.com/TopiTAP/mcp-scope/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/@ha282504/mcp-scope.svg)](https://www.npmjs.com/package/@ha282504/mcp-scope)
[![npm downloads](https://img.shields.io/npm/dm/@ha282504/mcp-scope.svg)](https://www.npmjs.com/package/@ha282504/mcp-scope)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js >= 20](https://img.shields.io/badge/node-%3E%3D20-brightgreen.svg)](https://nodejs.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-success.svg)](package.json)
[![TopiTAP/mcp-scope MCP server](https://glama.ai/mcp/servers/TopiTAP/mcp-scope/badges/score.svg)](https://glama.ai/mcp/servers/TopiTAP/mcp-scope)
[![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/topitap/mcp-scope)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-topitap-mcp-scope-bce4c58b/badge.svg)](https://www.tensorblock.co/mcp/servers/github-topitap-mcp-scope-bce4c58b)

**X-ray vision for Model Context Protocol (MCP) servers.**

Audit any MCP server in one command: how many context tokens it burns every turn, whether its tool schemas are sound, and whether its tool descriptions hide prompt-injection payloads — before you install it or ship it.

`mcp-scope` is a fast, **zero-dependency** CLI, TypeScript library, and MCP server (5 tools) that inspects MCP servers and client configurations to:
- **Profile Context Token Bloat** — see exactly how many tokens each MCP server and tool injects into every LLM turn (plus estimated monthly API cost).
- **Lint MCP Schemas & Annotations** — catch broken JSON Schemas, missing parameter descriptions, deep nesting, and missing safety hints (`readOnlyHint`, `destructiveHint`).
- **Detect Tool Poisoning & Prompt Injection** — flag hidden/invisible Unicode characters (zero-width, BiDi, Unicode Tag block), instruction overrides, sensitive credential path references, and covert exfiltration directives.
- **Audit MCP Client Configs** — scan `claude_desktop_config.json`, `.mcp.json`, Cursor, VS Code, Windsurf, Gemini CLI, Cline, and Continue configs for hardcoded API keys, unpinned `npx`, `uvx` or `bunx` packages, and shell wrappers.
- **Detect Baseline Drift** — compare complete tool definitions, supplied server metadata, and estimated token growth with `baseline` and `diff --baseline`.
- **Gate CI Pipelines** — output terminal tables, JSON, GitHub PR Markdown, or **SARIF 2.1.0** (for GitHub Code Scanning) with `--max-tokens` and `--fail-on` exit codes.

## 30-second quickstart

No install needed (Node >= 20):

```bash
# Health-check your local MCP setup (Claude, Cursor, VS Code, Windsurf, Gemini CLI, Cline, Continue configs)
npx -y @ha282504/mcp-scope doctor

# Audit any live stdio MCP server — token cost, schema lint, tool-poisoning scan
npx -y @ha282504/mcp-scope inspect -- node ./dist/server.js
```

That's it: you get a health score (0–100, Grade A–F), a per-tool token breakdown, and findings you can gate CI on with `--max-tokens` and `--fail-on`.

### Running tests and coverage

```sh
npm test
npm run test:coverage
```

The coverage command uses Node's built-in test coverage and adds no runtime dependencies; it requires Node 22 or newer. Coverage is currently reported for visibility without a threshold gate. Run the test suite with `npm test` on Node 20 and current Node on Windows and a Unix-like platform.

> Rated **A on [Glama](https://glama.ai/mcp/servers/TopiTAP/mcp-scope)** · MIT licensed · zero runtime dependencies.

---

## Baselines and drift

Create a v2 baseline from a reviewed manifest, then compare future manifests:

```sh
mcp-scope baseline tools.json -o baseline.json
mcp-scope diff --baseline baseline.json current-tools.json --fail-on medium
```

V2 covers every field in each tool definition, including title, input and output schemas, annotations, icons, `_meta`, and extension fields. It also compares server identity (`serverInfo` or `_meta["io.modelcontextprotocol/serverInfo"]`), `instructions`, and `capabilities` when those fields are supplied alongside `tools` in the manifest. A tools-only manifest cannot establish server metadata coverage. Prompts, resources, and runtime behavior are outside this comparison.

V2 hashes canonical JSON using SHA-256. Object keys and the tool inventory are ordered lexicographically by UTF-16 code units. Array order within definitions is preserved, so array edits can produce drift even where order has no semantic effect. Missing fields differ from explicit `null` values. For JavaScript callers, `undefined` object fields are omitted and undefined array slots are encoded as `null`. Library callers can pass `{ definition, tokens }` to keep the token estimate separate from any tool-defined `tokens` field.

`diff --baseline` supports terminal, JSON, and Markdown, plus `--max-token-increase` for estimated token growth. V1 files remain readable and are labeled as legacy coverage: tool inventory, descriptions, input schemas, and estimated tokens. To migrate, run `mcp-scope baseline reviewed-tools.json -o baseline-v2.json` from a reviewed copy of the original manifest, then update CI to use the new file. V1 hashes cannot recover the omitted fields. Older versions cannot read v2 files, and CI may now flag changes in additional fields. The ordinary `mcp-scope diff before.json after.json` command remains available.

### Trusting a baseline in CI

Keep baselines under protected review. For pull requests, compare against the baseline from the protected branch or another trusted store. You can also pin the baseline file's SHA-256 digest in a separately protected CI setting. Compute the digest of the reviewed file (for example, `sha256sum baseline-v2.json` or PowerShell's `Get-FileHash baseline-v2.json -Algorithm SHA256`) and supply its hex value:

```sh
mcp-scope diff --baseline baseline-v2.json current-tools.json --baseline-sha256 "$TRUSTED_BASELINE_SHA256"
```

Verification covers the exact file bytes, including whitespace. Its assurance depends on who can change the expected digest. Server identity is self-reported, and unchanged definitions cannot prove unchanged runtime behavior.

---

## Why `mcp-scope`?

When you connect 4–6 MCP servers to Claude Code, Claude Desktop, or Cursor, their tool definitions are silently injected into **every prompt turn**. Bloated descriptions can burn **10,000+ tokens per turn**, poorly typed schemas cause tool-call retries, and untrusted third-party servers can hide prompt-injection payloads inside tool descriptions.

`mcp-scope` gives MCP server authors and AI engineering teams a single, zero-dependency command to identify potential issues before shipping or installing a server. Its security rules are heuristic signals; they do not prove malicious behavior, and an empty findings list does not establish safety.

---

## How it compares

`mcp-scope` complements existing workflows rather than replacing them. No single tool covers token budgets, MCP-specific schema checks, and tool-poisoning detection in one offline-friendly pass.

| Approach | Strengths | Gaps `mcp-scope` fills |
| --- | --- | --- |
| Manual review | Deep context on your own server | Misses hidden Unicode, prompt-injection patterns, and per-turn token math; slow and inconsistent |
| Generic linters | Broad code/Schema style checks | Unaware of MCP annotations, `tools/list` payloads, client configs, or context token budgets |
| `mcp-scope` | Zero-dependency metadata and configuration analysis of live servers, manifests, and configs, with token profiling and CI-ready reports | Heuristic checks; does not establish safety, inspect source code, or enforce runtime behavior |

---

## Which command when?

| I want to… | Command |
| --- | --- |
| Profile a live local (stdio) or remote server | `mcp-scope inspect` |
| Audit an exported `tools/list` manifest offline | `mcp-scope scan` |
| Check one MCP client config file | `mcp-scope audit-config` |
| Run an environment + all local configs health check | `mcp-scope doctor` |
| Compare two manifests for token/schema/finding changes | `mcp-scope diff` |
| Snapshot tools now, detect rug-pull drift later | `mcp-scope baseline` + `mcp-scope diff --baseline` |
| Auto-fix config secrets, unpinned `npx`, or `http://` | `mcp-scope fix` |
| See every built-in rule ID | `mcp-scope rules` |

---

## Worked Example

See [docs/worked-example.md](docs/worked-example.md) for a reproducible walkthrough auditing the public `@modelcontextprotocol/server-filesystem` server with real output, how to interpret each section, and how to remediate the top finding (`TOK-002`).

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

# 5. Audit a specific MCP config (Claude Desktop, .mcp.json, Cursor, VS Code, Windsurf, Gemini CLI, Cline, Continue)
npx @ha282504/mcp-scope audit-config ./claude_desktop_config.json --live

# Explicitly allow launching stdio commands found in those configs
npx @ha282504/mcp-scope doctor --live --allow-execution

# 6. Offline scan of an exported tools/list JSON manifest (fast CI)
npx @ha282504/mcp-scope scan ./tools-manifest.json --format sarif -o mcp-scope.sarif
```

Or install globally / as a dev dependency:

```bash
npm install -D @ha282504/mcp-scope
```

---

## Example Output

Real output — `mcp-scope` auditing itself (`mcp-scope inspect --max-tokens 1500 --fail-on low -- node dist/cli.js mcp`), trimmed:

```text
mcp-scope v0.10.0  |  mcp-scope@0.10.0
------------------------------------------------------------------------
  Health Score : 100/100 (Grade A)    Transport: stdio    Duration: 103ms
  Capabilities : 5 tools, 0 resources, 0 prompts
  Token Cost   : ~818 tokens/turn (avg 164/tool, est. ~$7.36/mo @ 100 turns/day)
  Token Budget : OK (limit: 1,500)
  Findings     : 0 critical, 0 high, 0 medium, 0 low

Top Context Token Consumers
------------------------------------------------------------------------
  inspect_mcp_server      367 tok  [#####---------] 32.6%  (desc:143 schema:205)
  audit_mcp_config        236 tok  [###-----------] 21.0%  (desc:117 schema:101)
  scan_mcp_manifest       228 tok  [###-----------] 20.3%  (desc:101 schema:109)
  run_mcp_doctor          171 tok  [##------------] 15.2%  (desc:104 schema:49)
  list_mcp_scope_rules    123 tok  [##------------] 10.9%  (desc:92 schema:13)

Audit Findings
------------------------------------------------------------------------
  No issues found. Clean bill of health!
------------------------------------------------------------------------
  STATUS: PASSED
```

Yes — it dogfoods itself in CI: the self-audit must stay Grade A, 0 findings, and under 1,500 tokens, or the build fails.

---

## CLI Reference

| Command | Description |
| --- | --- |
| `mcp-scope inspect [opts] -- <cmd> [args...]` | Spawn an MCP stdio server, run handshake + `tools/list`, profile tokens & audit |
| `mcp-scope inspect [opts] <https://...>` | Connect to a remote Streamable HTTP or legacy SSE MCP server, profile tokens & audit |
| `mcp-scope scan <manifest.json> [opts]` | Offline audit of a JSON manifest (`{ tools, resources, prompts }` or tool array) |
| `mcp-scope diff <before.json> <after.json> [opts]` | Compare two manifests for token delta, breaking schema changes & new findings |
| `mcp-scope baseline <manifest.json> [-o baseline.json]` | Create a versioned tool baseline for drift (rug-pull) detection |
| `mcp-scope diff --baseline <baseline.json> <current.json> [opts]` | Compare a manifest against a baseline: added/removed tools, description/schema changes, token growth |
| `mcp-scope audit-config [path] [opts]` | Audit MCP client config files (auto-discovers local configs if path omitted) |
| `mcp-scope doctor [paths...] [opts]` | One-command environment & multi-config MCP health check + prioritized fix checklist |
| `mcp-scope fix [path] [opts]` | Replace detected config secrets; propose remote HTTP-to-HTTPS changes for review; optionally select an npm version |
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
| `--timeout <ms>` | MCP handshake/request timeout in milliseconds (default: `15000`; valid: `1`–`600000`) |
| `--max-message-bytes <n>` | Maximum MCP frame, HTTP response, or SSE event size (default: `8388608`; valid: `1024`–`1073741824`) |
| `--max-pages <n>` | Maximum pages per advertised list (default: `50`; valid: `1`–`10000`) |
| `--max-items <n>` | Maximum items per advertised list (default: `10000`; valid: `1`–`1000000`) |
| `--token-calibration <n>` | Optional user-measured multiplier for token estimates (default: `1`; valid: greater than `0` through `100`) |
| `--allow-unsafe-destinations` | Allow loopback, link-local, and cloud-metadata HTTP probe destinations. Disabled by default. |
| `--allow-redirects` | Follow redirects after validating each destination. Redirects are rejected by default. |
| `--block-private-destinations` | Also block private-network targets, including IPv6 unique-local addresses. |
| `--live` | For `audit-config` and `doctor`: contact enabled HTTP/SSE servers and compute live token footprint. Configured stdio commands are skipped unless `--allow-execution` is also set. |
| `--allow-execution` | Allow `audit-config --live` and `doctor --live` to launch configured stdio commands with the caller's permissions. Only use with trusted configs. |
| `--no-color` | Disable ANSI terminal colors |

Other numeric flag bounds: `--max-tokens` and `--max-tool-tokens` require positive safe integers; `--max-token-increase` accepts a nonnegative safe integer. The bundled MCP tools also validate inputs at runtime, cap string fields at 4096 characters, cap stdio argument lists at 256 entries, and cap token budgets at 10,000,000. `inspect_mcp_server` requires exactly one of `url` or `command`.

Live config audits contact configured HTTP/SSE endpoints when `--live` is set. They do not launch configured stdio commands unless `--allow-execution` is also set. Direct `inspect -- <command>` explicitly launches the supplied command. Processes and network requests run with the permissions and network access available to the caller; mcp-scope does not sandbox them. The CLI prints a preflight list of server names and transports without printing command arguments, headers, or URLs.

HTTP probes block loopback, link-local, and known cloud-metadata destinations by default. Other private-network destinations remain available unless `--block-private-destinations` is set. Use `--allow-unsafe-destinations` only when intentionally auditing a trusted destination covered by the default block, such as a local test server. Redirects require `--allow-redirects`; each hop is checked, and cross-origin requests drop all caller headers. Legacy SSE and session cleanup only follow same-origin redirects. Hostname checks perform DNS lookups before connecting. Node's built-in `fetch` resolves addresses separately, so these checks cannot guarantee protection against DNS rebinding. Use network-level egress restrictions when auditing untrusted servers or configs.

### MCP protocol compatibility

Live inspection tries [MCP `2026-07-28`](https://modelcontextprotocol.io/specification/2026-07-28) discovery first on stdio and Streamable HTTP. The current revision uses metadata on each request and no protocol-level session. A legacy response can trigger the older `initialize` handshake; HTTP `auto` can also fall back to deprecated HTTP+SSE (`2024-11-05`). The stdio discovery probe waits up to two seconds in automatic mode, bounded by the configured request timeout. Library callers can set `protocolVersion` to require `2026-07-28` or to start directly with a supported legacy revision (`2025-11-25`, `2025-06-18`, `2025-03-26`, or `2024-11-05`). Explicit legacy HTTP+SSE mode uses `2024-11-05`. The built-in `mcp-scope mcp` server supports both protocol eras over stdio and advertises tools only.

Live inspection lists tools, resources, and prompts without calling the tools or reading resource contents. It does not negotiate interactive client input, extensions, subscriptions, or OAuth flows. When an advertised list fails, requests interactive input, or has invalid pagination, `inspect` fails instead of grading a partial inventory. Config audits continue to report those failures per server alongside the static config analysis. Lists follow empty-string cursors and fail on repeated cursors. The default 50-page and 10000-item caps are configurable; reaching a cap marks report coverage incomplete.

Schema checks are a dependency-free structural linter for MCP schemas, not complete JSON Schema validation. MCP’s current schema dialect defaults to JSON Schema 2020-12. The linter examines input and output schema structure with a 20000-node / 256-level resource bound and reports references, conditionals, or exhausted bounds as not validated. Use a full 2020-12 validator when validation semantics are required.

Token counts are heuristic estimates over canonical serialized tool definitions plus an approximate 14-token framing allowance. Tokenizer family and host/model framing vary; no general accuracy percentage is guaranteed. `--token-calibration` applies a multiplier measured by the user against a target host/model. Monthly cost is illustrative and depends on the selected price and actual usage.

Security scanning traverses complete advertised tool, resource, and prompt metadata, including schemas, annotations, extension fields, and prompt arguments. It does not fetch resource or prompt contents or inspect server source code, remote-service state, or runtime behavior. Reports identify assessed and unassessed surfaces. Regex-based security findings are heuristic indicators and may include false positives or miss relevant behavior. Findings do not prove a server is malicious; no findings do not prove a server is safe.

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
| `SEC-002` | CRITICAL | Heuristic prompt-injection / instruction-override patterns anywhere in advertised metadata |
| `SEC-003` | HIGH | Heuristic references to sensitive credential stores (`~/.ssh`, `.env`, AWS creds, etc.) |
| `SEC-004` | HIGH | Heuristic indicators of covert data-exfiltration directives |
| `SEC-005` | MEDIUM | Heuristic cross-tool shadowing or hijacking language |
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
| `SCHEMA-011` | MEDIUM | Empty or duplicate top-level parameter `enum` values, or a default outside the enum |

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
| `CFG-001` | CRITICAL | Hardcoded API key, token, or secret in `env`, `headers`, or command `args` (arguments are audit-only) |
| `CFG-002` | MEDIUM | Unpinned `npx`, `uvx` or `bunx` package. Pin with `uvx --from pkg==1.2.3 cmd` or `bunx pkg@1.2.3`. Automatic pinning is limited to `npx`. |
| `CFG-003` | HIGH | Shell wrapper (`sh`, `bash`, `cmd`, `powershell`) used to launch server |
| `CFG-004` | MEDIUM | Malformed server entry (missing both `command` and `url`) |
| `CFG-005` | MEDIUM | Unencrypted `http://` remote MCP server (non-localhost) |

### Baseline Drift (`DRIFT`, via `diff --baseline`)
| Rule | Severity | Description |
| --- | --- | --- |
| `DRIFT-001` | HIGH | Tool description changed since baseline |
| `DRIFT-002` | MEDIUM | Tool added or removed since baseline |
| `DRIFT-003` | HIGH | Tool input schema changed since baseline |
| `DRIFT-004` | HIGH | Token increase exceeds `--max-token-increase` |
| `DRIFT-005` | HIGH | Other tool definition fields changed (v2) |
| `DRIFT-006` | HIGH | Server identity, instructions, or capabilities changed, were added, or were removed (v2) |

---

### `mcp-scope doctor`

Cline's [default MCP settings](https://docs.cline.bot/getting-started/config) are discovered at `~/.cline/data/settings/cline_mcp_settings.json`. For a custom location, pass the file directly to `mcp-scope audit-config <path>`.

Run a single command to verify your local Node.js / `npm` / `npx` toolchain, auto-discover all Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, Gemini CLI, Cline, and Continue (JSON files in `.continue/mcpServers/`) MCP configs, audit them (optionally probing live servers with `--live`), and print a prioritized fix checklist:

```bash
# Static check across all discovered local MCP configs
npx @ha282504/mcp-scope doctor

# Probe all enabled servers live and generate an interactive HTML report
npx @ha282504/mcp-scope doctor --live --format html -o doctor-report.html

# Preview secret replacements and proposed TLS changes; apply URL changes only with --upgrade-http
npx @ha282504/mcp-scope fix --dry-run --pin-versions
npx @ha282504/mcp-scope fix --upgrade-http
npx @ha282504/mcp-scope doctor --fix
```

`fix` validates configuration structure before mutation. Remote `http://` URLs are proposals by default because HTTPS availability is unverified; pass `--upgrade-http` to apply them. The fixer validates the serialized result, writes a same-directory temporary file, preserves the original mode, and atomically renames it over the config where the platform supports that operation. Existing `.bak` behavior remains enabled by default. `--pin-versions` selects the registry's current `latest` version for an unpinned npm package; selection does not verify publisher identity, package provenance, or integrity.

### Use `mcp-scope` Inside Claude Code / Claude Desktop / Cursor

Add `mcp-scope` as an MCP server (`io.github.TopiTAP/mcp-scope` in `server.json`) so your AI assistant can audit configs, manifests, and live servers directly:

```json
{
  "mcpServers": {
    "mcp-scope": {
      "command": "npx",
      "args": ["-y", "@ha282504/mcp-scope@0.10.0", "mcp"]
    }
  }
}
```

It exposes 5 tools to your assistant:

| MCP tool | What it does |
| --- | --- |
| `inspect_mcp_server` | Audit a live stdio or Streamable HTTP/SSE server: token cost, schema quality, tool-poisoning risks |
| `scan_mcp_manifest` | Audit an offline `tools/list` JSON manifest (no server spawned) |
| `audit_mcp_config` | Audit one MCP client config for hardcoded secrets, unpinned `npx`, shell wrappers, `http://` endpoints |
| `run_mcp_doctor` | Environment + all discovered local configs health check with a prioritized fix checklist |
| `list_mcp_scope_rules` | List every built-in security, schema, token, and config rule |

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
    uses: TopiTAP/mcp-scope@v0.10.0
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

See the [audit remediation plan](docs/remediation-plan.md) for the phased follow-up to the v0.10.0 audit. Website: https://topitap.github.io/mcp-scope/

Remediation phases 0–8 are complete and validated on Windows and Linux with Node 20 and Node 26 (90/90 tests, self-audit 100/100 Grade A, zero findings, zero runtime dependencies).

- [x] `v0.1.0` — Stdio JSON-RPC client, BPE-calibrated token profiler, 25 schema/security/token/config rules, CLI, library API, Terminal/JSON/Markdown/SARIF reporters
- [x] `v0.2.0` — Official GitHub Action (`action.yml`) with automatic PR summary comments + `mcp-scope diff` breaking-change & token-delta analyzer
- [x] `v0.3.0` — Streamable HTTP & legacy SSE remote MCP transport, auth headers, and live remote config auditing
- [x] `v0.4.0` — Custom rulesets (`mcp-scope.config.json`) & interactive standalone HTML report (`--format html`)
- [x] `v0.5.0` — Built-in stdio MCP server mode (`mcp-scope mcp`), CI self-audit dogfooding, and ready-to-use examples
- [x] `v0.6.0` — `mcp-scope doctor` environment & multi-config health check + `server.json` Official MCP Registry manifest
- [x] `v0.7.0` — `mcp-scope fix` & `doctor --fix` auto-remediation, `run_mcp_doctor` MCP tool, and automated GitHub Release workflow
- [x] `v0.8.0` — MCP Registry auto-publish in the release workflow, Windsurf + Gemini CLI config discovery, and macOS CI
- [x] `v0.9.0` — Baseline/drift (rug-pull) detection: `baseline` snapshots + `diff --baseline` DRIFT rules, richer MCP tool descriptions
- [x] `v0.10.0` — Community release: SCHEMA-011 enum rule, manifest/CLI validation fixes, trimmed tool descriptions (~818 tokens/turn), MCP protocol-version negotiation

## Try it on Glama

mcp-scope is listed on [Glama](https://glama.ai/mcp/servers/TopiTAP/mcp-scope) — browse its tools, check its quality score, and test the server online using [MCP Inspector](https://glama.ai/mcp/inspector) before installing it.

## Contributing

New contributors are very welcome — this project grows through community PRs.
Start with an issue labeled
[`good first issue`](https://github.com/TopiTAP/mcp-scope/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22)
or [`help wanted`](https://github.com/TopiTAP/mcp-scope/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22),
read [CONTRIBUTING.md](CONTRIBUTING.md), and open a PR. Small, self-contained
changes (a new client config discovery, a lint rule, a test case, docs) are
perfect first contributions. Questions go in
[Discussions](https://github.com/TopiTAP/mcp-scope/discussions).

## License

MIT © [Hamza Qasim (TopiTAP)](https://github.com/TopiTAP)

[![Scope MCP server](https://mcprush.com/badge/topitap-scope-mcp/card.svg)](https://mcprush.com/to/topitap-scope-mcp?ref=badge)
