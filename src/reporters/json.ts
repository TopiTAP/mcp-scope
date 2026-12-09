import type { SnapshotDiffReport } from '../diff.js';
import type { DoctorReport } from '../doctor.js';
import type { AuditReport, ConfigAuditReport, RuleDefinition } from '../types.js';

export function formatJsonReport(
  report: AuditReport | ConfigAuditReport | SnapshotDiffReport | DoctorReport | RuleDefinition[],
): string {
  return JSON.stringify(report, null, 2);
}
