import { loadManifestSnapshot } from './diff.js';
import { CORE_RULES, TOOL_VERSION, analyzeSnapshot } from './analyzer/index.js';
import {
  inspectHttpServer,
  type HttpInspectOptions,
} from './client/http-client.js';
import { inspectStdioServer, type StdioInspectOptions } from './client/stdio-client.js';
import {
  CONFIG_RULES,
  auditConfigFile,
  discoverMcpConfigPaths,
  type AuditConfigOptions,
} from './config/config-auditor.js';
import { formatAuditReport, formatConfigReport, formatRulesList } from './reporters/index.js';
import type {
  AuditOptions,
  AuditReport,
  RuleDefinition,
} from './types.js';

export * from './types.js';
export { redactSensitiveText, redactSensitiveData } from './redaction.js';
export {
  createBaseline,
  loadBaseline,
  checkDrift,
  type Baseline,
  type BaselineV1,
  type BaselineV2,
  type BaselineServerField,
  type BaselineSnapshot,
  type LoadBaselineOptions,
  type DriftOptions,
  type DriftReport,
  type DriftFinding,
} from './baseline.js';
export {
  estimateTokens,
  estimateJsonTokens,
  estimateToolTokens,
  estimateResourceTokens,
  estimatePromptTokens,
  estimateMonthlyContextCostUsd,
} from './tokens.js';
export { McpStdioClient, inspectStdioServer, type StdioInspectOptions } from './client/stdio-client.js';
export {
  McpHttpClient,
  SseStreamParser,
  inspectHttpServer,
  type HttpInspectOptions,
  type HttpTransportMode,
  type SseEvent,
} from './client/http-client.js';
export { lintToolSchemas, SCHEMA_RULES } from './analyzer/schema-linter.js';
export { scanSecurity, SECURITY_RULES } from './analyzer/security-scanner.js';
export { profileTokens, TOKEN_RULES } from './analyzer/token-profiler.js';
export {
  CORE_RULES,
  TOOL_VERSION,
  analyzeSnapshot,
  calculateHealthScore,
  countSeverities,
  evaluatePassStatus,
} from './analyzer/index.js';
export {
  CONFIG_RULES,
  auditConfigFile,
  discoverMcpConfigPaths,
  identifyMcpConfigClient,
  type AuditConfigOptions,
} from './config/config-auditor.js';
export {
  formatAuditReport,
  formatConfigReport,
  formatDiffReport,
  formatDriftReport,
  formatDoctorReport,
  formatRulesList,
} from './reporters/index.js';
export {
  runDoctor,
  type DoctorCheckStatus,
  type DoctorConfigEntry,
  type DoctorEnvCheck,
  type DoctorFixItem,
  type DoctorOptions,
  type DoctorReport,
  type DoctorSummary,
} from './doctor.js';
export {
  fixMcpConfigFile,
  formatFixReport,
  type ExtractedEnvHint,
  type FixAction,
  type FixConfigOptions,
  type FixConfigReport,
} from './fixer.js';
export {
  MCP_SCOPE_SERVER_TOOLS,
  startMcpScopeServer,
} from './mcp-server.js';
export {
  DEFAULT_RULESET_FILENAMES,
  applyRulesetPolicy,
  createStarterRulesetJson,
  discoverRulesetConfigPath,
  evaluateCustomRules,
  loadRulesetConfig,
  resolveEffectiveAuditOptions,
  toCustomRuleDefinitions,
} from './ruleset.js';
export {
  diffSnapshots,
  loadManifestSnapshot,
  type DiffOptions,
  type SnapshotDiffReport,
  type ToolDiffEntry,
} from './diff.js';

export const ALL_RULES: RuleDefinition[] = [...CORE_RULES, ...CONFIG_RULES];

export async function inspectAndAuditStdio(
  stdioOptions: StdioInspectOptions,
  auditOptions: AuditOptions = {},
): Promise<AuditReport> {
  const snapshot = await inspectStdioServer({ ...stdioOptions, maxPages: auditOptions.maxPages ?? stdioOptions.maxPages, maxItems: auditOptions.maxItems ?? stdioOptions.maxItems });
  return analyzeSnapshot(snapshot, auditOptions);
}

export async function inspectAndAuditHttp(
  httpOptions: HttpInspectOptions,
  auditOptions: AuditOptions = {},
): Promise<AuditReport> {
  const snapshot = await inspectHttpServer({ ...httpOptions, maxPages: auditOptions.maxPages ?? httpOptions.maxPages, maxItems: auditOptions.maxItems ?? httpOptions.maxItems });
  return analyzeSnapshot(snapshot, auditOptions);
}

/**
 * Audits an offline MCP manifest JSON file containing `{ tools: [...], resources?: [...], prompts?: [...] }`
 * or a plain JSON array of MCP tools.
 */
export function scanManifestFile(
  manifestPath: string,
  auditOptions: AuditOptions = {},
): AuditReport {
  const snapshot = loadManifestSnapshot(manifestPath);

  return analyzeSnapshot(snapshot, auditOptions);
}
