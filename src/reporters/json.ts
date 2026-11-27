import type { AuditReport, ConfigAuditReport, RuleDefinition } from '../types.js';

export function formatJsonReport(report: AuditReport | ConfigAuditReport | RuleDefinition[]): string {
  return JSON.stringify(report, null, 2);
}
