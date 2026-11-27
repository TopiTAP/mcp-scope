import type {
  AuditReport,
  ConfigAuditReport,
  OutputFormat,
  RuleDefinition,
} from '../types.js';
import { formatJsonReport } from './json.js';
import {
  formatMarkdownAuditReport,
  formatMarkdownConfigReport,
  formatMarkdownRules,
} from './markdown.js';
import { formatSarifAuditReport, formatSarifConfigReport } from './sarif.js';
import {
  formatTerminalAuditReport,
  formatTerminalConfigReport,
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
    default:
      return formatTerminalRules(rules, useColor);
  }
}
