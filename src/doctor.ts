import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { resolve } from 'node:path';
import {
  calculateHealthScore,
  countSeverities,
  evaluatePassStatus,
} from './analyzer/index.js';
import {
  auditConfigFile,
  discoverMcpConfigPaths,
  identifyMcpConfigClient,
} from './config/config-auditor.js';
import { discoverRulesetConfigPath, resolveEffectiveAuditOptions } from './ruleset.js';
import { estimateMonthlyContextCostUsd } from './tokens.js';
import {
  SEVERITY_ORDER,
  type AuditOptions,
  type ConfigAuditReport,
  type Finding,
  type HealthGrade,
  type Severity,
  type SeverityCounts,
} from './types.js';
import { TOOL_VERSION } from './version.js';

export type DoctorCheckStatus = 'pass' | 'warn' | 'fail';

export interface DoctorEnvCheck {
  id: string;
  name: string;
  status: DoctorCheckStatus;
  detail: string;
  fix?: string;
}

export interface DoctorConfigEntry {
  client: string;
  configPath: string;
  report?: ConfigAuditReport;
  error?: string;
}

export interface DoctorFixItem {
  priority: Severity;
  source: string;
  ruleId: string;
  target?: string;
  action: string;
}

export interface DoctorSummary {
  configsFound: number;
  configErrors: number;
  totalServers: number;
  enabledServers: number;
  disabledServers: number;
  liveProbedServers: number;
  liveFailedServers: number;
  totalLiveTokens: number;
  estimatedMonthlyCostUsd: number;
  findingsCount: number;
  severityCounts: SeverityCounts;
  overallScore: number;
  overallGrade: HealthGrade;
  passed: boolean;
  failureReasons: string[];
}

export interface DoctorReport {
  toolVersion: string;
  timestamp: string;
  cwd: string;
  live: boolean;
  durationMs: number;
  environment: DoctorEnvCheck[];
  configs: DoctorConfigEntry[];
  summary: DoctorSummary;
  checklist: DoctorFixItem[];
}

export interface DoctorOptions extends AuditOptions {
  cwd?: string;
  homeDir?: string;
  configPaths?: string[];
  live?: boolean;
  allowExecution?: boolean;
  timeoutMs?: number;
  maxMessageBytes?: number;
  allowUnsafeDestinations?: boolean;
  allowRedirects?: boolean;
  blockPrivateDestinations?: boolean;
  skipBinaryChecks?: boolean;
}

export function resolveWindowsNodeCli(
  cmd: string,
  pathValue = process.env.PATH ?? process.env.Path ?? '',
  platform: NodeJS.Platform = process.platform,
): string | undefined {
  if (platform !== 'win32') return undefined;
  for (const directory of pathValue.split(';').filter(Boolean)) {
    const wrapper = resolve(directory, `${cmd}.cmd`);
    if (!existsSync(wrapper)) continue;
    const cli = resolve(directory, 'node_modules', 'npm', 'bin', `${cmd}-cli.js`);
    if (existsSync(cli)) return cli;
  }
  return undefined;
}

function checkBinaryVersion(cmd: string): { ok: boolean; version?: string; error?: string } {
  const windowsCli = resolveWindowsNodeCli(cmd);
  const executable = process.platform === 'win32' ? (windowsCli ? process.execPath : '') : cmd;
  const args = process.platform === 'win32' ? (windowsCli ? [windowsCli, '--version'] : []) : ['--version'];
  if (!executable) return { ok: false, error: `${cmd}.cmd found but its npm CLI script could not be resolved safely` };
  const result = spawnSync(executable, args, {
    encoding: 'utf8',
    timeout: 5000,
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
  });
  if (result.error) {
    return { ok: false, error: result.error.message };
  }
  if (result.status !== 0) {
    const stderr = (result.stderr ?? '').trim();
    return { ok: false, error: stderr || `Exited with status ${result.status}` };
  }
  return { ok: true, version: (result.stdout ?? '').trim().split(/\r?\n/)[0] };
}

function runEnvironmentChecks(cwd: string, options: DoctorOptions): DoctorEnvCheck[] {
  const checks: DoctorEnvCheck[] = [];

  const major = Number.parseInt(process.versions.node.split('.')[0] ?? '0', 10);
  checks.push({
    id: 'node',
    name: 'Node.js runtime',
    status: major >= 20 ? 'pass' : 'fail',
    detail: `${process.version} (${process.platform}/${process.arch})`,
    fix: major >= 20 ? undefined : 'Upgrade Node.js to >= 20.0.0.',
  });

  if (!options.skipBinaryChecks) {
    const npm = checkBinaryVersion('npm');
    checks.push({
      id: 'npm',
      name: 'npm CLI',
      status: npm.ok ? 'pass' : 'warn',
      detail: npm.ok ? `v${npm.version}` : `Not available (${npm.error ?? 'not found in PATH'})`,
      fix: npm.ok ? undefined : 'Install Node.js / npm and ensure it is on your PATH.',
    });

    const npx = checkBinaryVersion('npx');
    checks.push({
      id: 'npx',
      name: 'npx runner',
      status: npx.ok ? 'pass' : 'warn',
      detail: npx.ok ? `v${npx.version}` : `Not available (${npx.error ?? 'not found in PATH'})`,
      fix: npx.ok
        ? undefined
        : 'Ensure npx is on your PATH so stdio MCP servers launched via npx can run.',
    });
  }

  const rulesetPath = options.rulesetPath ?? discoverRulesetConfigPath(cwd);
  checks.push({
    id: 'ruleset',
    name: 'Project ruleset',
    status: 'pass',
    detail: rulesetPath
      ? `Active: ${rulesetPath}`
      : 'None (using built-in rules; run "mcp-scope init" to customize)',
  });

  return checks;
}

/**
 * Runs a unified local environment & MCP configuration health check across
 * discovered Claude Desktop, Claude Code, Cursor, and VS Code MCP configs.
 */
export async function runDoctor(options: DoctorOptions = {}): Promise<DoctorReport> {
  const start = Date.now();
  const cwd = resolve(options.cwd ?? process.cwd());
  const homeDir = options.homeDir ?? homedir();
  const effectiveOptions = resolveEffectiveAuditOptions(options);

  const environment = runEnvironmentChecks(cwd, options);

  const rawPaths =
    options.configPaths && options.configPaths.length > 0
      ? options.configPaths.map((p) => resolve(cwd, p))
      : discoverMcpConfigPaths(cwd, homeDir);

  const uniquePaths = Array.from(new Set(rawPaths));
  const configs: DoctorConfigEntry[] = [];
  const allFindings: Finding[] = [];
  const checklist: DoctorFixItem[] = [];

  for (const envItem of environment) {
    if (envItem.status !== 'pass' && envItem.fix) {
      checklist.push({
        priority: envItem.status === 'fail' ? 'high' : 'low',
        source: 'Environment',
        ruleId: `ENV-${envItem.id.toUpperCase()}`,
        action: envItem.fix,
      });
    }
  }

  let totalServers = 0;
  let enabledServers = 0;
  let disabledServers = 0;
  let liveProbedServers = 0;
  let liveFailedServers = 0;
  let totalLiveTokens = 0;
  let configErrors = 0;

  for (const configPath of uniquePaths) {
    const client = identifyMcpConfigClient(configPath, cwd, homeDir);
    if (!existsSync(configPath)) {
      configErrors++;
      const msg = `Config file not found: ${configPath}`;
      configs.push({ client, configPath, error: msg });
      checklist.push({
        priority: 'high',
        source: client,
        ruleId: 'CFG-000',
        target: configPath,
        action: `Verify the path "${configPath}" exists or remove it from the doctor target list.`,
      });
      continue;
    }

    try {
      const report = await auditConfigFile(configPath, {
        ...effectiveOptions,
        // Defer combined maxTokens budget evaluation to doctor summary across all configs
        maxTokens: undefined,
        live: options.live,
        allowExecution: options.allowExecution,
        timeoutMs: options.timeoutMs,
        maxMessageBytes: options.maxMessageBytes,
        allowUnsafeDestinations: options.allowUnsafeDestinations,
        allowRedirects: options.allowRedirects,
        blockPrivateDestinations: options.blockPrivateDestinations,
      });

      configs.push({ client, configPath, report });

      for (const srv of report.servers) {
        totalServers++;
        if (srv.disabled) {
          disabledServers++;
        } else {
          enabledServers++;
        }
        if (srv.liveReport) {
          liveProbedServers++;
        }
        if (srv.liveError) {
          liveFailedServers++;
          checklist.push({
            priority: 'high',
            source: client,
            ruleId: 'LIVE-ERR',
            target: srv.name,
            action: `Fix live probe failure for "${srv.name}": ${srv.liveError}`,
          });
        }
      }

      totalLiveTokens += report.totalLiveTokens;

      for (const f of report.findings) {
        allFindings.push({ ...f, target: `${client} :: ${f.target}` });
        checklist.push({
          priority: f.severity,
          source: client,
          ruleId: f.ruleId,
          target: f.target,
          action: f.suggestion ?? f.message,
        });
      }
    } catch (err) {
      configErrors++;
      const msg = err instanceof Error ? err.message : String(err);
      configs.push({ client, configPath, error: msg });
      checklist.push({
        priority: 'high',
        source: client,
        ruleId: 'CFG-004',
        target: configPath,
        action: `Fix invalid MCP config JSON in ${configPath}: ${msg}`,
      });
    }
  }

  const budgetExceeded =
    options.live === true &&
    effectiveOptions.maxTokens !== undefined &&
    totalLiveTokens > effectiveOptions.maxTokens;

  if (budgetExceeded && effectiveOptions.maxTokens !== undefined) {
    const budgetFinding: Finding = {
      ruleId: 'TOK-001',
      category: 'tokens',
      severity: 'high',
      target: 'doctor:combined-configs',
      message: `Combined context footprint across all discovered MCP configs (~${totalLiveTokens} tokens) exceeds budget of ${effectiveOptions.maxTokens} tokens.`,
      suggestion: 'Disable unused MCP servers or trim high-token tool definitions.',
      details: { totalLiveTokens, maxTokens: effectiveOptions.maxTokens },
    };
    allFindings.push(budgetFinding);
    checklist.push({
      priority: 'high',
      source: 'Combined MCP Footprint',
      ruleId: 'TOK-001',
      action: budgetFinding.suggestion!,
    });
  }

  const severityCounts = countSeverities(allFindings);
  const { score: overallScore, grade: overallGrade } = calculateHealthScore(severityCounts);
  const passEval = evaluatePassStatus(allFindings, effectiveOptions, budgetExceeded);

  const failureReasons = [...passEval.failureReasons];
  if (environment.some((e) => e.status === 'fail')) {
    failureReasons.push('Environment requirement check failed (Node.js >= 20 required)');
  }
  if (configErrors > 0) {
    failureReasons.push(`${configErrors} MCP config file(s) failed to load`);
  }

  checklist.sort((a, b) => SEVERITY_ORDER[b.priority] - SEVERITY_ORDER[a.priority]);

  return {
    toolVersion: TOOL_VERSION,
    timestamp: new Date().toISOString(),
    cwd,
    live: Boolean(options.live),
    durationMs: Date.now() - start,
    environment,
    configs,
    summary: {
      configsFound: uniquePaths.length,
      configErrors,
      totalServers,
      enabledServers,
      disabledServers,
      liveProbedServers,
      liveFailedServers,
      totalLiveTokens,
      estimatedMonthlyCostUsd: estimateMonthlyContextCostUsd(totalLiveTokens),
      findingsCount: allFindings.length,
      severityCounts,
      overallScore,
      overallGrade,
      passed: failureReasons.length === 0,
      failureReasons,
    },
    checklist,
  };
}
