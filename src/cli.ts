#!/usr/bin/env node
import { writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  ALL_RULES,
  TOOL_VERSION,
  auditConfigFile,
  diffSnapshots,
  discoverMcpConfigPaths,
  formatAuditReport,
  formatConfigReport,
  formatDiffReport,
  formatRulesList,
  inspectAndAuditStdio,
  loadManifestSnapshot,
  scanManifestFile,
  type AuditOptions,
  type OutputFormat,
  type Severity,
} from './index.js';

const VALID_FORMATS = new Set<OutputFormat>(['terminal', 'json', 'markdown', 'sarif']);
const VALID_SEVERITIES = new Set<Severity>(['critical', 'high', 'medium', 'low', 'info']);

function printHelp(): void {
  console.log(`mcp-scope v${TOOL_VERSION} — MCP Server Auditor, Token Profiler & Security Scanner

USAGE:
  mcp-scope inspect [options] -- <command> [args...]
  mcp-scope scan <manifest.json> [options]
  mcp-scope diff <before.json> <after.json> [options]
  mcp-scope audit-config [config-path] [options]
  mcp-scope rules [--format terminal|json|markdown]

COMMANDS:
  inspect        Spawn an MCP server over stdio, profile context tokens, lint schemas & scan for tool poisoning
  scan           Audit an offline MCP tools/list JSON manifest (no live server required)
  diff           Compare two MCP manifests for token delta, breaking schema changes & new findings
  audit-config   Audit claude_desktop_config.json, .mcp.json, Cursor or VS Code MCP configs
  rules          List all built-in security, schema, token, and config rules

OPTIONS:
  -f, --format <fmt>        Output format: terminal | json | markdown | sarif (default: terminal)
  -o, --output <file>       Write report to a file instead of stdout
  --max-tokens <n>          Fail if total context token footprint exceeds <n>
  --max-tool-tokens <n>     Warn on any single tool exceeding <n> tokens (default: 500)
  --fail-on <severity>      Exit code 1 on findings >= severity: critical | high | medium | low
  --timeout <ms>            Stdio MCP handshake/request timeout in ms (default: 15000)
  --live                    (audit-config) Also launch & inspect each configured stdio MCP server
  --no-color                Disable ANSI colors in terminal output
  -v, --version             Print mcp-scope version
  -h, --help                Show this help message

EXAMPLES:
  mcp-scope inspect -- node ./dist/mcp-server.js
  mcp-scope inspect --max-tokens 3000 --fail-on high -- npx -y @modelcontextprotocol/server-memory
  mcp-scope scan ./tools-manifest.json --format sarif -o mcp-scope.sarif
  mcp-scope audit-config ./claude_desktop_config.json --live --format markdown
`);
}

interface ParsedCliArgs {
  command?: string;
  positionals: string[];
  passthrough: string[];
  format: OutputFormat;
  output?: string;
  maxTokens?: number;
  maxToolTokens?: number;
  maxTokenIncrease?: number;
  failOn?: Severity;
  failOnBreaking: boolean;
  failOnNewHigh: boolean;
  timeoutMs?: number;
  live: boolean;
  useColor: boolean;
  help: boolean;
  version: boolean;
}

function parseNumberFlag(name: string, raw: string | undefined): number {
  if (!raw || !/^\d+$/.test(raw)) {
    throw new Error(`Flag ${name} requires a positive integer value.`);
  }
  return Number.parseInt(raw, 10);
}

function parseCliArgs(argv: string[]): ParsedCliArgs {
  const dashDashIdx = argv.indexOf('--');
  const mainArgs = dashDashIdx === -1 ? argv : argv.slice(0, dashDashIdx);
  const passthrough = dashDashIdx === -1 ? [] : argv.slice(dashDashIdx + 1);

  const parsed: ParsedCliArgs = {
    positionals: [],
    passthrough,
    format: 'terminal',
    live: false,
    failOnBreaking: false,
    failOnNewHigh: false,
    useColor: !process.env.NO_COLOR && Boolean(process.stdout.isTTY),
    help: false,
    version: false,
  };

  for (let i = 0; i < mainArgs.length; i++) {
    const arg = mainArgs[i]!;
    if (arg === '-h' || arg === '--help') {
      parsed.help = true;
    } else if (arg === '-v' || arg === '--version') {
      parsed.version = true;
    } else if (arg === '--live') {
      parsed.live = true;
    } else if (arg === '--no-color') {
      parsed.useColor = false;
    } else if (arg === '--color') {
      parsed.useColor = true;
    } else if (arg === '-f' || arg === '--format') {
      const val = mainArgs[++i] as OutputFormat | undefined;
      if (!val || !VALID_FORMATS.has(val)) {
        throw new Error(`Invalid --format "${val ?? ''}". Expected: terminal, json, markdown, or sarif.`);
      }
      parsed.format = val;
    } else if (arg === '-o' || arg === '--output') {
      const val = mainArgs[++i];
      if (!val) throw new Error('Flag --output requires a file path.');
      parsed.output = val;
    } else if (arg === '--max-tokens') {
      parsed.maxTokens = parseNumberFlag('--max-tokens', mainArgs[++i]);
    } else if (arg === '--max-tool-tokens') {
      parsed.maxToolTokens = parseNumberFlag('--max-tool-tokens', mainArgs[++i]);
    } else if (arg === '--max-token-increase') {
      parsed.maxTokenIncrease = parseNumberFlag('--max-token-increase', mainArgs[++i]);
    } else if (arg === '--fail-on-breaking') {
      parsed.failOnBreaking = true;
    } else if (arg === '--fail-on-new-high') {
      parsed.failOnNewHigh = true;
    } else if (arg === '--timeout') {
      parsed.timeoutMs = parseNumberFlag('--timeout', mainArgs[++i]);
    } else if (arg === '--fail-on') {
      const val = mainArgs[++i] as Severity | undefined;
      if (!val || !VALID_SEVERITIES.has(val)) {
        throw new Error(`Invalid --fail-on "${val ?? ''}". Expected: critical, high, medium, low, or info.`);
      }
      parsed.failOn = val;
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`);
    } else if (!parsed.command) {
      parsed.command = arg;
    } else {
      parsed.positionals.push(arg);
    }
  }

  return parsed;
}

function emitOutput(content: string, outputPath?: string): void {
  if (outputPath) {
    const abs = resolve(outputPath);
    writeFileSync(abs, content, 'utf8');
    console.error(`Report written to ${abs}`);
  } else {
    process.stdout.write(`${content}\n`);
  }
}

async function main(): Promise<void> {
  let args: ParsedCliArgs;
  try {
    args = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    console.error('Run "mcp-scope --help" for usage.');
    process.exitCode = 2;
    return;
  }

  if (args.version) {
    console.log(TOOL_VERSION);
    return;
  }

  if (args.help || !args.command) {
    printHelp();
    return;
  }

  const auditOptions: AuditOptions = {
    maxTokens: args.maxTokens,
    maxToolTokens: args.maxToolTokens,
    failOn: args.failOn,
  };

  try {
    if (args.command === 'rules') {
      const rendered = formatRulesList(ALL_RULES, args.format, args.useColor);
      emitOutput(rendered, args.output);
      return;
    }

    if (args.command === 'inspect') {
      const cmdParts = args.passthrough.length > 0 ? args.passthrough : args.positionals;
      if (cmdParts.length === 0) {
        throw new Error('Missing MCP server command. Usage: mcp-scope inspect -- <command> [args...]');
      }
      const [command, ...cmdArgs] = cmdParts;
      const report = await inspectAndAuditStdio(
        {
          command: command!,
          args: cmdArgs,
          timeoutMs: args.timeoutMs,
        },
        auditOptions,
      );
      emitOutput(formatAuditReport(report, args.format, args.useColor), args.output);
      if (!report.passed) process.exitCode = 1;
      return;
    }

    if (args.command === 'scan') {
      const manifestPath = args.positionals[0];
      if (!manifestPath) {
        throw new Error('Missing manifest file path. Usage: mcp-scope scan <manifest.json>');
      }
      const report = scanManifestFile(manifestPath, auditOptions);
      emitOutput(formatAuditReport(report, args.format, args.useColor), args.output);
      if (!report.passed) process.exitCode = 1;
      return;
    }

    if (args.command === 'diff') {
      const [beforePath, afterPath] = args.positionals;
      if (!beforePath || !afterPath) {
        throw new Error('Missing manifest paths. Usage: mcp-scope diff <before.json> <after.json>');
      }
      const beforeSnap = loadManifestSnapshot(beforePath);
      const afterSnap = loadManifestSnapshot(afterPath);
      const diffReport = diffSnapshots(beforeSnap, afterSnap, {
        maxTokenIncrease: args.maxTokenIncrease,
        failOnBreaking: args.failOnBreaking,
        failOnNewHigh: args.failOnNewHigh,
      });
      emitOutput(formatDiffReport(diffReport, args.format, args.useColor), args.output);
      if (!diffReport.passed) process.exitCode = 1;
      return;
    }

    if (args.command === 'audit-config') {
      let configPath = args.positionals[0];
      if (!configPath) {
        const discovered = discoverMcpConfigPaths();
        if (discovered.length === 0) {
          throw new Error(
            'No MCP config file found automatically. Pass a path: mcp-scope audit-config <path>',
          );
        }
        configPath = discovered[0]!;
      }

      const report = await auditConfigFile(configPath, {
        ...auditOptions,
        live: args.live,
        timeoutMs: args.timeoutMs,
      });
      emitOutput(formatConfigReport(report, args.format, args.useColor), args.output);
      if (!report.passed) process.exitCode = 1;
      return;
    }

    throw new Error(`Unknown command "${args.command}". Run "mcp-scope --help" for usage.`);
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    process.exitCode = 2;
  }
}

void main();
