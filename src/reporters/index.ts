import type { SnapshotDiffReport } from '../diff.js';
import type { DriftReport } from '../baseline.js';
import type { DoctorReport } from '../doctor.js';
import type {
  AuditReport,
  ConfigAuditReport,
  OutputFormat,
  RuleDefinition,
} from '../types.js';
import {
  formatHtmlAuditReport,
  formatHtmlConfigReport,
  formatHtmlDiffReport,
  formatHtmlDoctorReport,
  formatHtmlRules,
} from './html.js';
import { formatJsonReport } from './json.js';
import {
  formatMarkdownAuditReport,
  formatMarkdownConfigReport,
  formatMarkdownDiffReport,
  formatMarkdownDoctorReport,
  formatMarkdownRules,
} from './markdown.js';
import { formatSarifAuditReport, formatSarifConfigReport } from './sarif.js';
import {
  formatTerminalAuditReport,
  formatTerminalConfigReport,
  formatTerminalDiffReport,
  formatTerminalDoctorReport,
  formatTerminalRules,
} from './terminal.js';
import { redactSensitiveData } from '../redaction.js';

export function formatAuditReport(
  report: AuditReport,
  format: OutputFormat,
  useColor = true,
): string {
  report = redactSensitiveData(report);
  switch (format) {
    case 'json':
      return formatJsonReport(report);
    case 'markdown':
      return formatMarkdownAuditReport(report);
    case 'sarif':
      return formatSarifAuditReport(report);
    case 'html':
      return formatHtmlAuditReport(report);
    case 'terminal':
    default:
      return formatTerminalAuditReport(report, useColor);
  }
}

export function formatConfigReport(
  report: ConfigAuditReport,
  format: OutputFormat,
  useColor = true,
): string {
  report = redactSensitiveData(report);
  switch (format) {
    case 'json':
      return formatJsonReport(report);
    case 'markdown':
      return formatMarkdownConfigReport(report);
    case 'sarif':
      return formatSarifConfigReport(report);
    case 'html':
      return formatHtmlConfigReport(report);
    case 'terminal':
    default:
      return formatTerminalConfigReport(report, useColor);
  }
}

export function formatRulesList(
  rules: RuleDefinition[],
  format: OutputFormat,
  useColor = true,
): string {
  switch (format) {
    case 'json':
      return formatJsonReport(rules);
    case 'markdown':
      return formatMarkdownRules(rules);
    case 'html':
      return formatHtmlRules(rules);
    default:
      return formatTerminalRules(rules, useColor);
  }
}

export function formatDiffReport(
  report: SnapshotDiffReport,
  format: OutputFormat,
  useColor = true,
): string {
  switch (format) {
    case 'json':
      return formatJsonReport(report);
    case 'markdown':
      return formatMarkdownDiffReport(report);
    case 'html':
      return formatHtmlDiffReport(report);
    default:
      return formatTerminalDiffReport(report, useColor);
  }
}

export function formatDriftReport(report: DriftReport, format: OutputFormat, useColor = true): string {
  report = redactSensitiveData(report);
  if (format === 'json') return JSON.stringify(report, null, 2);
  const coverage = report.coverage === 'legacy'
    ? 'Coverage: legacy v1 (tool inventory, descriptions, input schemas, and estimated tokens)'
    : `Coverage: v2 (full tool definitions and estimated tokens). Server metadata compared: ${report.serverFieldsCompared.join(', ') || 'none supplied'}.`;
  const details = [coverage, ...(report.migrationGuidance ? [report.migrationGuidance] : []),
    `Token delta: ${report.tokenDelta >= 0 ? '+' : ''}${report.tokenDelta}`];
  if (format === 'markdown') {
    const lines = [`# Baseline Drift: ${report.passed ? 'PASS' : 'FAIL'}`, '', details.join('\n\n')];
    lines.push('', '| Rule | Severity | Tool | Finding |', '| --- | --- | --- | --- |');
    for (const finding of report.findings) lines.push(`| ${finding.ruleId} | ${finding.severity} | ${finding.toolName ?? '-'} | ${finding.message} |`);
    return lines.join('\n');
  }
  const status = report.passed ? 'PASS' : 'FAIL';
  const lines = [`${status}: baseline drift check`, ...details];
  for (const finding of report.findings) lines.push(`${finding.ruleId} ${finding.severity} ${finding.toolName ?? '-'}: ${finding.message}`);
  if (useColor) return report.passed ? `\u001b[32m${lines.join('\n')}\u001b[0m` : `\u001b[31m${lines.join('\n')}\u001b[0m`;
  return lines.join('\n');
}

export function formatDoctorReport(
  report: DoctorReport,
  format: OutputFormat,
  useColor = true,
): string {
  report = redactSensitiveData(report);
  switch (format) {
    case 'json':
      return formatJsonReport(report);
    case 'markdown':
      return formatMarkdownDoctorReport(report);
    case 'html':
      return formatHtmlDoctorReport(report);
    default:
      return formatTerminalDoctorReport(report, useColor);
  }
}
