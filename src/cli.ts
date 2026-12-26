#!/usr/bin/env node
import { existsSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  ALL_RULES,
  TOOL_VERSION,
  auditConfigFile,
  createStarterRulesetJson,
  diffSnapshots,
  createBaseline,
  checkDrift,
  loadBaseline,
  discoverMcpConfigPaths,
  discoverRulesetConfigPath,
  fixMcpConfigFile,
  formatAuditReport,
  formatConfigReport,
  formatDiffReport,
  formatDriftReport,
  formatDoctorReport,
  formatFixReport,
  formatRulesList,
  inspectAndAuditHttp,
  inspectAndAuditStdio,
  loadManifestSnapshot,
  loadRulesetConfig,
  runDoctor,
  scanManifestFile,
  startMcpScopeServer,
  type AuditOptions,
  type HttpTransportMode,
  type McpScopeRulesetConfig,
  type OutputFormat,
  type Severity,
} from './index.js';
import { estimateToolTokens } from './tokens.js';

const VALID_FORMATS = new Set<OutputFormat>(['terminal', 'json', 'markdown', 'sarif', 'html']);
const TEXT_FORMATS: OutputFormat[] = ['terminal', 'json', 'markdown'];
const HTML_FORMATS: OutputFormat[] = [...TEXT_FORMATS, 'html'];

function supportedFormats(command: string): OutputFormat[] {
  switch (command) {
    case 'rules':
    case 'doctor':
    case 'diff':
      return HTML_FORMATS;
    case 'fix':
    case 'diff --baseline':
      return TEXT_FORMATS;
    case 'baseline':
      return ['json'];
    case 'init':
    case 'mcp':
      return [];
    default:
      return [...VALID_FORMATS];
  }
}

const VALID_SEVERITIES = new Set<Severity>(['critical', 'high', 'medium', 'low', 'info']);
const VALID_TRANSPORTS = new Set<HttpTransportMode>(['auto', 'streamable-http', 'sse']);

function printHelp(): void {
  console.log(`mcp-scope v${TOOL_VERSION} — MCP Server Auditor, Token Profiler & Security Scanner

USAGE:
  mcp-scope inspect [options] -- <command> [args...]
  mcp-scope inspect [options] <https://...|http://...>
  mcp-scope scan <manifest.json> [options]
  mcp-scope diff <before.json> <after.json> [options]
  mcp-scope baseline <manifest.json> [-o baseline.json]
  mcp-scope diff --baseline <baseline.json> <current-manifest.json> [options]
  mcp-scope audit-config [config-path] [options]
  mcp-scope doctor [config-paths...] [options]
  mcp-scope fix [config-path] [options]
  mcp-scope init [options]
  mcp-scope mcp
  mcp-scope rules [--format terminal|json|markdown|html]

COMMANDS:
  inspect        Inspect a live MCP server (stdio command or Streamable HTTP / SSE URL)
  scan           Audit an offline MCP tools/list JSON manifest (no live server required)
  diff           Compare two MCP manifests for token delta, breaking schema changes & new findings
  baseline       Create a versioned tool baseline from a manifest
  audit-config   Audit claude_desktop_config.json, .mcp.json, Cursor, VS Code, Windsurf, Gemini CLI or Cline MCP configs
  doctor         One-command local environment & MCP health check across all discovered configs
  fix            Auto-fix MCP config secrets (CFG-001), unpinned npx (CFG-002), and HTTP URLs (CFG-005)
  init           Create a starter mcp-scope.config.json ruleset in the current directory
  mcp            Run mcp-scope itself as a stdio MCP server (for Claude Code / Cursor / Desktop)
  rules          List all built-in security, schema, token, and config rules

OPTIONS:
  -f, --format <fmt>        Report format (default: terminal)
                            inspect, scan, audit-config: ${[...VALID_FORMATS].join(' | ')}
                            rules, doctor, diff: ${HTML_FORMATS.join(' | ')}
                            fix, diff --baseline: ${TEXT_FORMATS.join(' | ')}
                            baseline: json only (default); init and mcp do not use --format
  -o, --output <file>       Write report to a file instead of stdout
  --rules-config <file>     Path to custom ruleset file (auto-discovers mcp-scope.config.json)
  --no-config               Disable auto-discovery of mcp-scope.config.json
  --force                   (init) Overwrite an existing mcp-scope.config.json
  --url <url>               Remote MCP server URL (alternative to positional URL)
  -H, --header <Key: Val>   Custom HTTP header for remote MCP inspection (repeatable)
  --transport <mode>        HTTP transport: auto | streamable-http | sse (default: auto)
  --max-tokens <n>          Fail if total context token footprint exceeds <n>
  --max-tool-tokens <n>     Warn on any single tool exceeding <n> tokens (default: 500)
  --fail-on <severity>      Exit code 1 on findings >= severity: critical | high | medium | low
  --timeout <ms>            MCP handshake/request timeout in ms (default: 15000)
  --live                    (audit-config / doctor) Also probe configured stdio & HTTP/SSE MCP servers
  --fix                     (doctor) Auto-remediate fixable issues across discovered configs
  --dry-run                 (fix / doctor --fix) Preview config changes without writing files
  --no-backup               (fix / doctor --fix) Do not create .bak backup before modifying config
  --pin-versions            (fix / doctor --fix) Resolve and pin unpinned npx packages via npm registry
  --no-color                Disable ANSI colors in terminal output
  -v, --version             Print mcp-scope version
  -h, --help                Show this help message

EXAMPLES:
  mcp-scope init
  mcp-scope inspect -- node ./dist/mcp-server.js
  mcp-scope inspect https://mcp.example.com/mcp -H "Authorization: Bearer $TOKEN"
  mcp-scope inspect --format html -o report.html -- node ./dist/mcp-server.js
  mcp-scope scan ./tools-manifest.json --format sarif -o mcp-scope.sarif
  mcp-scope audit-config ./claude_desktop_config.json --live --format html -o audit.html
  mcp-scope doctor --live
`);
}

interface ParsedCliArgs {
  command?: string;
  positionals: string[];
  passthrough: string[];
  format: OutputFormat;
  output?: string;
  rulesConfig?: string;
  noConfig: boolean;
  force: boolean;
  url?: string;
  headers: Record<string, string>;
  transport: HttpTransportMode;
  maxTokens?: number;
  maxToolTokens?: number;
  maxTokenIncrease?: number;
  baseline?: string;
  failOn?: Severity;
  failOnBreaking: boolean;
  failOnNewHigh: boolean;
  timeoutMs?: number;
  live: boolean;
  fix: boolean;
  dryRun: boolean;
  noBackup: boolean;
  pinVersions: boolean;
  useColor: boolean;
  help: boolean;
  version: boolean;
}

function parseHeaderFlag(raw: string | undefined): [string, string] {
  if (!raw) {
    throw new Error('Flag -H / --header requires a "Name: Value" string.');
  }
  const colonIdx = raw.indexOf(':');
  if (colonIdx <= 0) {
    throw new Error(`Invalid header "${raw}". Expected "Name: Value" format.`);
  }
  const name = raw.slice(0, colonIdx).trim();
  const value = raw.slice(colonIdx + 1).trim();
  if (!name) {
    throw new Error(`Invalid header "${raw}". Header name cannot be empty.`);
  }
  return [name, value];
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

  let formatRequested = false;
  const parsed: ParsedCliArgs = {
    positionals: [],
    passthrough,
    format: 'terminal',
    noConfig: false,
    force: false,
    headers: {},
    transport: 'auto',
    live: false,
    fix: false,
    dryRun: false,
    noBackup: false,
    pinVersions: false,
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
    } else if (arg === '--fix') {
      parsed.fix = true;
    } else if (arg === '--dry-run') {
      parsed.dryRun = true;
    } else if (arg === '--no-backup') {
      parsed.noBackup = true;
    } else if (arg === '--pin-versions') {
      parsed.pinVersions = true;
    } else if (arg === '--no-config') {
      parsed.noConfig = true;
    } else if (arg === '--force') {
      parsed.force = true;
    } else if (arg === '--no-color') {
      parsed.useColor = false;
    } else if (arg === '--color') {
      parsed.useColor = true;
    } else if (arg === '-f' || arg === '--format') {
      const val = mainArgs[++i] as OutputFormat | undefined;
      if (!val || !VALID_FORMATS.has(val)) {
        throw new Error(
          `Invalid --format "${val ?? ''}". Expected: terminal, json, markdown, sarif, or html.`,
        );
      }
      formatRequested = true;
      parsed.format = val;
    } else if (arg === '-o' || arg === '--output') {
      const val = mainArgs[++i];
      if (!val) throw new Error('Flag --output requires a file path.');
      parsed.output = val;
    } else if (arg === '--rules-config' || arg === '--ruleset') {
      const val = mainArgs[++i];
      if (!val) throw new Error(`Flag ${arg} requires a ruleset JSON file path.`);
      parsed.rulesConfig = val;
    } else if (arg === '--url') {
      const val = mainArgs[++i];
      if (!val) throw new Error('Flag --url requires an http:// or https:// URL.');
      parsed.url = val;
    } else if (arg === '-H' || arg === '--header') {
      const [name, value] = parseHeaderFlag(mainArgs[++i]);
      parsed.headers[name] = value;
    } else if (arg === '--transport') {
      const val = mainArgs[++i] as HttpTransportMode | undefined;
      if (!val || !VALID_TRANSPORTS.has(val)) {
        throw new Error(
          `Invalid --transport "${val ?? ''}". Expected: auto, streamable-http, or sse.`,
        );
      }
      parsed.transport = val;
    } else if (arg === '--max-tokens') {
      parsed.maxTokens = parseNumberFlag('--max-tokens', mainArgs[++i]);
    } else if (arg === '--max-tool-tokens') {
      parsed.maxToolTokens = parseNumberFlag('--max-tool-tokens', mainArgs[++i]);
    } else if (arg === '--max-token-increase') {
      parsed.maxTokenIncrease = parseNumberFlag('--max-token-increase', mainArgs[++i]);
    } else if (arg === '--baseline') {
      const val = mainArgs[++i];
      if (!val) throw new Error('Flag --baseline requires a file path.');
      parsed.baseline = val;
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

  // Options can precede the command, and --baseline changes the diff reporter.
  if (formatRequested && parsed.command && !parsed.help && !parsed.version) {
    const command = parsed.command === 'diff' && parsed.baseline ? 'diff --baseline' : parsed.command;
    const formats = supportedFormats(command);
    if (!formats.includes(parsed.format)) {
      throw new Error(
        `Unsupported --format "${parsed.format}" for ${command}. Supported formats: ${formats.join(', ') || 'none'}.`,
      );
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

  let ruleset: McpScopeRulesetConfig | undefined;
  let rulesetPath: string | undefined;
  if (!args.noConfig && args.command !== 'init' && args.command !== 'rules' && args.command !== 'mcp') {
    if (args.rulesConfig) {
      rulesetPath = resolve(args.rulesConfig);
      if (!existsSync(rulesetPath)) {
        console.error(`Error: Ruleset config file not found: ${rulesetPath}`);
        process.exitCode = 2;
        return;
      }
      try {
        ruleset = loadRulesetConfig(rulesetPath);
      } catch (err) {
        console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
        process.exitCode = 2;
        return;
      }
    } else {
      const discovered = discoverRulesetConfigPath();
      if (discovered) {
        try {
          rulesetPath = discovered;
          ruleset = loadRulesetConfig(discovered);
        } catch (err) {
          console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
          process.exitCode = 2;
          return;
        }
      }
    }
  }

  const auditOptions: AuditOptions = {
    maxTokens: args.maxTokens,
    maxToolTokens: args.maxToolTokens,
    failOn: args.failOn,
    ruleset,
    rulesetPath,
  };

  try {
    if (args.command === 'init') {
      const targetPath = resolve(args.output ?? args.positionals[0] ?? 'mcp-scope.config.json');
      if (existsSync(targetPath) && !args.force) {
        throw new Error(
          `File "${targetPath}" already exists. Pass --force to overwrite it.`,
        );
      }
      writeFileSync(targetPath, createStarterRulesetJson(), 'utf8');
      console.log(`Created starter ruleset config at ${targetPath}`);
      return;
    }

    if (args.command === 'mcp') {
      await startMcpScopeServer();
      return;
    }

    if (args.command === 'rules') {
      const rendered = formatRulesList(ALL_RULES, args.format, args.useColor);
      emitOutput(rendered, args.output);
      return;
    }

    if (args.command === 'inspect') {
      if (args.url && args.passthrough.length > 0) {
        throw new Error('Cannot combine --url with a stdio command after "--".');
      }

      const cmdParts = args.passthrough.length > 0 ? args.passthrough : args.positionals;
      const inferredUrl =
        args.url ??
        (cmdParts.length === 1 && /^https?:\/\//i.test(cmdParts[0]!) ? cmdParts[0]! : undefined);

      if (inferredUrl) {
        const report = await inspectAndAuditHttp(
          {
            url: inferredUrl,
            headers: Object.keys(args.headers).length > 0 ? args.headers : undefined,
            transport: args.transport,
            timeoutMs: args.timeoutMs,
          },
          auditOptions,
        );
        emitOutput(formatAuditReport(report, args.format, args.useColor), args.output);
        if (!report.passed) process.exitCode = 1;
        return;
      }

      if (cmdParts.length === 0) {
        throw new Error(
          'Missing MCP server target. Usage: mcp-scope inspect -- <command> [args...] OR mcp-scope inspect <https://...>',
        );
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

    if (args.command === 'baseline') {
      const path = args.positionals[0];
      if (!path) throw new Error('Baseline currently requires a manifest path: mcp-scope baseline <manifest.json>');
      const snap = loadManifestSnapshot(path);
      const baseline = createBaseline({ toolVersion: TOOL_VERSION, source: snap.source, serverInfo: snap.serverInfo, totalTokens: snap.tools.reduce((n, t) => n + estimateToolTokens(t).totalTokens, 0), tools: snap.tools.map(t => ({ name: t.name, description: t.description, inputSchema: t.inputSchema, tokens: estimateToolTokens(t).totalTokens })) });
      emitOutput(JSON.stringify(baseline, null, 2), args.output);
      return;
    }

    if (args.command === 'diff') {
      if (args.baseline) {
        const baselinePath = args.baseline, currentPath = args.positionals[0];
        if (!baselinePath || !currentPath) throw new Error('Usage: mcp-scope diff --baseline <baseline.json> <current-manifest.json>');
        const baseline = await loadBaseline(baselinePath), snap = loadManifestSnapshot(currentPath);
        const failOn = args.failOn === 'critical' || args.failOn === 'high' ? 'high' : args.failOn === 'medium' ? 'medium' : args.failOn === 'low' || args.failOn === 'info' ? 'low' : 'high';
        const report = checkDrift(baseline, { toolVersion: TOOL_VERSION, source: snap.source, serverInfo: snap.serverInfo, totalTokens: snap.tools.reduce((n, t) => n + estimateToolTokens(t).totalTokens, 0), tools: snap.tools.map(t => ({ name: t.name, description: t.description, inputSchema: t.inputSchema, tokens: estimateToolTokens(t).totalTokens })) }, { failOn, maxTokenIncrease: args.maxTokenIncrease });
        emitOutput(formatDriftReport(report, args.format, args.useColor), args.output);
        if (!report.passed) process.exitCode = 1;
        return;
      }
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

    if (args.command === 'fix') {
      const targetPaths =
        args.positionals.length > 0 ? args.positionals : discoverMcpConfigPaths();
      if (targetPaths.length === 0) {
        throw new Error(
          'No MCP config file found automatically. Pass a path: mcp-scope fix <path>',
        );
      }
      const fixReports = [];
      for (const cfgPath of targetPaths) {
        fixReports.push(
          await fixMcpConfigFile(cfgPath, {
            dryRun: args.dryRun,
            backup: !args.noBackup,
            pinVersions: args.pinVersions,
            timeoutMs: args.timeoutMs,
          }),
        );
      }
      if (args.format === 'json') {
        emitOutput(
          JSON.stringify(fixReports.length === 1 ? fixReports[0] : fixReports, null, 2),
          args.output,
        );
      } else {
        const rendered = fixReports
          .map((r) => formatFixReport(r, args.format, args.useColor))
          .join('\n');
        emitOutput(rendered, args.output);
      }
      return;
    }

    if (args.command === 'doctor') {
      if (args.fix) {
        const targetPaths =
          args.positionals.length > 0 ? args.positionals : discoverMcpConfigPaths();
        for (const cfgPath of targetPaths) {
          const fixReport = await fixMcpConfigFile(cfgPath, {
            dryRun: args.dryRun,
            backup: !args.noBackup,
            pinVersions: args.pinVersions,
            timeoutMs: args.timeoutMs,
          });
          if (args.format !== 'json' && fixReport.actions.length > 0) {
            console.error(formatFixReport(fixReport, 'terminal', args.useColor));
          }
        }
      }
      const report = await runDoctor({
        ...auditOptions,
        configPaths: args.positionals.length > 0 ? args.positionals : undefined,
        live: args.live,
        timeoutMs: args.timeoutMs,
      });
      emitOutput(formatDoctorReport(report, args.format, args.useColor), args.output);
      if (!report.summary.passed) process.exitCode = 1;
      return;
    }

    throw new Error(`Unknown command "${args.command}". Run "mcp-scope --help" for usage.`);
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    process.exitCode = 2;
  }
}

void main();
