import type { SnapshotDiffReport } from '../diff.js';
import { estimateMonthlyContextCostUsd } from '../tokens.js';
import type {
  AuditReport,
  ConfigAuditReport,
  Finding,
  HealthGrade,
  RuleDefinition,
  Severity,
} from '../types.js';

const ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  magenta: '\x1b[35m',
  cyan: '\x1b[36m',
  white: '\x1b[37m',
  bgRed: '\x1b[41m',
};

function paint(text: string, color: string, useColor: boolean): string {
  return useColor ? `${color}${text}${ANSI.reset}` : text;
}

function severityBadge(severity: Severity, useColor: boolean): string {
  switch (severity) {
    case 'critical':
      return paint(' CRITICAL ', `${ANSI.bold}${ANSI.white}${ANSI.bgRed}`, useColor);
    case 'high':
      return paint('HIGH    ', `${ANSI.bold}${ANSI.red}`, useColor);
    case 'medium':
      return paint('MEDIUM  ', `${ANSI.bold}${ANSI.yellow}`, useColor);
    case 'low':
      return paint('LOW     ', `${ANSI.cyan}`, useColor);
    case 'info':
      return paint('INFO    ', `${ANSI.dim}`, useColor);
  }
}

function gradeColor(grade: HealthGrade): string {
  if (grade === 'A') return `${ANSI.bold}${ANSI.green}`;
  if (grade === 'B') return `${ANSI.bold}${ANSI.cyan}`;
  if (grade === 'C') return `${ANSI.bold}${ANSI.yellow}`;
  return `${ANSI.bold}${ANSI.red}`;
}

function progressBar(sharePercent: number, width = 16): string {
  const clamped = Math.max(0, Math.min(100, sharePercent));
  const filled = Math.round((clamped / 100) * width);
  return `${'#'.repeat(filled)}${'-'.repeat(width - filled)}`;
}

function formatFindingsSection(findings: Finding[], useColor: boolean): string[] {
  const lines: string[] = [];
  if (findings.length === 0) {
    lines.push(paint('  No issues found. Clean bill of health!', ANSI.green, useColor));
    return lines;
  }

  for (const f of findings) {
    lines.push(
      `  ${severityBadge(f.severity, useColor)} ${paint(f.ruleId, ANSI.bold, useColor)} ${paint(f.target, ANSI.dim, useColor)}`,
    );
    lines.push(`           ${f.message}`);
    if (f.suggestion) {
      lines.push(`           ${paint(`Fix: ${f.suggestion}`, ANSI.dim, useColor)}`);
    }
  }
  return lines;
}

export function formatTerminalAuditReport(report: AuditReport, useColor = true): string {
  const lines: string[] = [];
  const serverTitle = report.serverInfo
    ? `${report.serverInfo.name}${report.serverInfo.version ? `@${report.serverInfo.version}` : ''}`
    : report.source;

  lines.push('');
  lines.push(
    `${paint('mcp-scope', `${ANSI.bold}${ANSI.cyan}`, useColor)} ${paint(`v${report.toolVersion}`, ANSI.dim, useColor)}  ${paint('|', ANSI.dim, useColor)}  ${paint(serverTitle, ANSI.bold, useColor)}`,
  );
  lines.push(paint('-'.repeat(72), ANSI.dim, useColor));

  const monthlyCost = estimateMonthlyContextCostUsd(report.tokens.totalTokens);
  lines.push(
    `  Health Score : ${paint(`${report.score}/100 (Grade ${report.grade})`, gradeColor(report.grade), useColor)}    Transport: ${report.transport}    Duration: ${report.durationMs}ms`,
  );
  lines.push(
    `  Capabilities : ${report.counts.tools} tools, ${report.counts.resources} resources, ${report.counts.prompts} prompts`,
  );
  lines.push(
    `  Token Cost   : ${paint(`~${report.tokens.totalTokens.toLocaleString()} tokens/turn`, ANSI.bold, useColor)} (avg ${report.tokens.averageTokensPerTool}/tool, est. ~$${monthlyCost.toFixed(2)}/mo @ 100 turns/day)`,
  );
  if (report.tokens.maxTokensBudget !== undefined) {
    const budgetStatus = report.tokens.budgetExceeded
      ? paint(`EXCEEDED (limit: ${report.tokens.maxTokensBudget.toLocaleString()})`, ANSI.red, useColor)
      : paint(`OK (limit: ${report.tokens.maxTokensBudget.toLocaleString()})`, ANSI.green, useColor);
    lines.push(`  Token Budget : ${budgetStatus}`);
  }
  lines.push(
    `  Findings     : ${report.severityCounts.critical} critical, ${report.severityCounts.high} high, ${report.severityCounts.medium} medium, ${report.severityCounts.low} low`,
  );

  // Top token-consuming tools
  if (report.tokens.tools.length > 0) {
    lines.push('');
    lines.push(paint('Top Context Token Consumers', `${ANSI.bold}${ANSI.white}`, useColor));
    lines.push(paint('-'.repeat(72), ANSI.dim, useColor));
    const top = report.tokens.tools.slice(0, 10);
    const nameWidth = Math.min(32, Math.max(12, ...top.map((t) => t.name.length)));

    for (const tool of top) {
      const paddedName =
        tool.name.length > nameWidth
          ? `${tool.name.slice(0, nameWidth - 1)}~`
          : tool.name.padEnd(nameWidth);
      const tokStr = `${tool.totalTokens}`.padStart(5);
      const pctStr = `${tool.sharePercent.toFixed(1)}%`.padStart(5);
      lines.push(
        `  ${paddedName}  ${paint(tokStr, ANSI.bold, useColor)} tok  [${paint(progressBar(tool.sharePercent, 14), ANSI.cyan, useColor)}] ${pctStr}  (desc:${tool.descriptionTokens} schema:${tool.schemaTokens})`,
      );
    }
    if (report.tokens.tools.length > 10) {
      lines.push(paint(`  ... and ${report.tokens.tools.length - 10} more tool(s)`, ANSI.dim, useColor));
    }
  }

  // Findings
  lines.push('');
  lines.push(paint('Audit Findings', `${ANSI.bold}${ANSI.white}`, useColor));
  lines.push(paint('-'.repeat(72), ANSI.dim, useColor));
  lines.push(...formatFindingsSection(report.findings, useColor));

  lines.push('');
  lines.push(paint('-'.repeat(72), ANSI.dim, useColor));
  if (report.passed) {
    const label =
      report.findings.length === 0
        ? '  STATUS: PASSED'
        : '  STATUS: PASSED (advisory — pass --fail-on <severity> to fail CI)';
    lines.push(paint(label, `${ANSI.bold}${ANSI.green}`, useColor));
  } else {
    lines.push(
      paint(`  STATUS: FAILED (${report.failureReasons.join('; ')})`, `${ANSI.bold}${ANSI.red}`, useColor),
    );
  }
  lines.push('');

  return lines.join('\n');
}

export function formatTerminalConfigReport(report: ConfigAuditReport, useColor = true): string {
  const lines: string[] = [];
  lines.push('');
  lines.push(
    `${paint('mcp-scope', `${ANSI.bold}${ANSI.cyan}`, useColor)} ${paint(`v${report.toolVersion}`, ANSI.dim, useColor)}  ${paint('|', ANSI.dim, useColor)}  Config Audit`,
  );
  lines.push(paint('-'.repeat(72), ANSI.dim, useColor));
  lines.push(`  Config File  : ${report.configPath}`);
  lines.push(
    `  Health Score : ${paint(`${report.score}/100 (Grade ${report.grade})`, gradeColor(report.grade), useColor)}`,
  );
  lines.push(`  Servers      : ${report.servers.length} configured`);
  if (report.totalLiveTokens > 0) {
    lines.push(
      `  Total Tokens : ${paint(`~${report.totalLiveTokens.toLocaleString()} tokens/turn`, ANSI.bold, useColor)} across live servers`,
    );
  }

  lines.push('');
  lines.push(paint('Configured MCP Servers', `${ANSI.bold}${ANSI.white}`, useColor));
  lines.push(paint('-'.repeat(72), ANSI.dim, useColor));
  if (report.servers.length === 0) {
    lines.push(paint('  No MCP servers configured in this file.', ANSI.dim, useColor));
  } else {
    for (const s of report.servers) {
      const status = s.disabled
        ? paint('disabled', ANSI.dim, useColor)
        : s.liveError
          ? paint(`live-error: ${s.liveError.slice(0, 60)}`, ANSI.red, useColor)
          : s.liveReport
            ? paint(
                `${s.liveReport.counts.tools} tools, ~${s.liveReport.tokens.totalTokens} tok, grade ${s.liveReport.grade}`,
                ANSI.green,
                useColor,
              )
            : paint('static-only', ANSI.cyan, useColor);
      lines.push(`  - ${paint(s.name, ANSI.bold, useColor)} [${s.transport}]  ${status}`);
    }
  }

  lines.push('');
  lines.push(paint('Audit Findings', `${ANSI.bold}${ANSI.white}`, useColor));
  lines.push(paint('-'.repeat(72), ANSI.dim, useColor));
  lines.push(...formatFindingsSection(report.findings, useColor));

  lines.push('');
  lines.push(paint('-'.repeat(72), ANSI.dim, useColor));
  if (report.passed) {
    const label =
      report.findings.length === 0
        ? '  STATUS: PASSED'
        : '  STATUS: PASSED (advisory — pass --fail-on <severity> to fail CI)';
    lines.push(paint(label, `${ANSI.bold}${ANSI.green}`, useColor));
  } else {
    lines.push(
      paint(`  STATUS: FAILED (${report.failureReasons.join('; ')})`, `${ANSI.bold}${ANSI.red}`, useColor),
    );
  }
  lines.push('');

  return lines.join('\n');
}

export function formatTerminalRules(rules: RuleDefinition[], useColor = true): string {
  const lines: string[] = [];
  lines.push('');
  lines.push(paint('mcp-scope Built-in Rules', `${ANSI.bold}${ANSI.cyan}`, useColor));
  lines.push(paint('-'.repeat(72), ANSI.dim, useColor));
  for (const r of rules) {
    lines.push(
      `  ${paint(r.id.padEnd(10), ANSI.bold, useColor)} ${severityBadge(r.severity, useColor)} ${r.title}`,
    );
    lines.push(`             ${paint(r.description, ANSI.dim, useColor)}`);
  }
  lines.push('');
  return lines.join('\n');
}

export function formatTerminalDiffReport(report: SnapshotDiffReport, useColor = true): string {
  const lines: string[] = [];
  const sign = report.tokenDelta > 0 ? '+' : '';
  const deltaColor =
    report.tokenDelta > 0 ? ANSI.yellow : report.tokenDelta < 0 ? ANSI.green : ANSI.dim;

  lines.push('');
  lines.push(
    `${paint('mcp-scope', `${ANSI.bold}${ANSI.cyan}`, useColor)} ${paint(`v${report.toolVersion}`, ANSI.dim, useColor)}  ${paint('|', ANSI.dim, useColor)}  Snapshot Diff`,
  );
  lines.push(paint('-'.repeat(72), ANSI.dim, useColor));
  lines.push(`  Before : ${report.beforeSource} (~${report.beforeTokens} tokens)`);
  lines.push(`  After  : ${report.afterSource} (~${report.afterTokens} tokens)`);
  lines.push(
    `  Delta  : ${paint(`${sign}${report.tokenDelta} tokens (${sign}${report.tokenDeltaPercent}%)`, `${ANSI.bold}${deltaColor}`, useColor)}`,
  );
  lines.push(
    `  Summary: +${report.addedTools.length} added, -${report.removedTools.length} removed, ${report.modifiedTools.length} modified, ${report.breakingChangesCount} breaking change(s)`,
  );
  lines.push(
    `  Issues : ${report.newFindingsCount} new finding(s), ${report.resolvedFindingsCount} resolved`,
  );

  if (report.addedTools.length > 0) {
    lines.push('');
    lines.push(paint('Added Tools', `${ANSI.bold}${ANSI.green}`, useColor));
    for (const t of report.addedTools) {
      lines.push(`  + ${t.name} (+${t.tokens} tok)`);
    }
  }

  if (report.removedTools.length > 0) {
    lines.push('');
    lines.push(paint('Removed Tools (Breaking)', `${ANSI.bold}${ANSI.red}`, useColor));
    for (const t of report.removedTools) {
      lines.push(`  - ${t.name} (-${t.tokens} tok)`);
    }
  }

  if (report.modifiedTools.length > 0) {
    lines.push('');
    lines.push(paint('Modified Tools', `${ANSI.bold}${ANSI.white}`, useColor));
    for (const m of report.modifiedTools) {
      const mSign = m.tokenDelta > 0 ? '+' : '';
      lines.push(`  ~ ${m.name}: ${m.beforeTokens} -> ${m.afterTokens} (${mSign}${m.tokenDelta} tok)`);
      for (const b of m.breakingChanges) {
        lines.push(`      ${paint(`BREAKING: ${b}`, ANSI.red, useColor)}`);
      }
    }
  }

  if (report.newFindings.length > 0) {
    lines.push('');
    lines.push(paint('New Findings Introduced', `${ANSI.bold}${ANSI.white}`, useColor));
    lines.push(...formatFindingsSection(report.newFindings, useColor));
  }

  lines.push('');
  lines.push(paint('-'.repeat(72), ANSI.dim, useColor));
  if (report.passed) {
    lines.push(paint('  STATUS: PASSED', `${ANSI.bold}${ANSI.green}`, useColor));
  } else {
    lines.push(
      paint(`  STATUS: FAILED (${report.failureReasons.join('; ')})`, `${ANSI.bold}${ANSI.red}`, useColor),
    );
  }
  lines.push('');
  return lines.join('\n');
}
