import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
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
  McpInspectionSnapshot,
  McpPrompt,
  McpResource,
  McpServerInfo,
  McpTool,
  RuleDefinition,
} from './types.js';

export * from './types.js';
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
  const snapshot = await inspectStdioServer(stdioOptions);
  return analyzeSnapshot(snapshot, auditOptions);
}

export async function inspectAndAuditHttp(
  httpOptions: HttpInspectOptions,
  auditOptions: AuditOptions = {},
): Promise<AuditReport> {
  const snapshot = await inspectHttpServer(httpOptions);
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
  const start = Date.now();
  const absolutePath = resolve(manifestPath);
  const raw = readFileSync(absolutePath, 'utf8');
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(
      `Invalid JSON in manifest file "${absolutePath}": ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  let tools: McpTool[] = [];
  let resources: McpResource[] = [];
  let prompts: McpPrompt[] = [];
  let serverInfo: McpServerInfo | undefined;

  if (Array.isArray(parsed)) {
    tools = parsed as McpTool[];
  } else if (parsed && typeof parsed === 'object') {
    const obj = parsed as Record<string, unknown>;
    if (Array.isArray(obj.tools)) tools = obj.tools as McpTool[];
    if (Array.isArray(obj.resources)) resources = obj.resources as McpResource[];
    if (Array.isArray(obj.prompts)) prompts = obj.prompts as McpPrompt[];
    if (obj.serverInfo && typeof obj.serverInfo === 'object') {
      const si = obj.serverInfo as Record<string, unknown>;
      serverInfo = {
        name: String(si.name ?? 'manifest'),
        version: si.version ? String(si.version) : undefined,
      };
    }
  } else {
    throw new Error(`Manifest "${absolutePath}" must be a JSON object or array of MCP tools.`);
  }

  const snapshot: McpInspectionSnapshot = {
    source: absolutePath,
    transport: 'manifest',
    serverInfo,
    tools,
    resources,
    prompts,
    durationMs: Date.now() - start,
  };

  return analyzeSnapshot(snapshot, auditOptions);
}
