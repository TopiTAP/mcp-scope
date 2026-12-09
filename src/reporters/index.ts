import type { SnapshotDiffReport } from '../diff.js';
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

export function formatAuditReport(
  report: AuditReport,
  format: OutputFormat,
  useColor = true,
): string {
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

export function formatDoctorReport(
  report: DoctorReport,
  format: OutputFormat,
  useColor = true,
): string {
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
