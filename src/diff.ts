import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { TOOL_VERSION, analyzeSnapshot } from './analyzer/index.js';
import { estimateToolTokens } from './tokens.js';
import type {
  AuditReport,
  McpInspectionSnapshot,
  McpPrompt,
  McpResource,
  McpServerInfo,
  McpTool,
} from './types.js';

export interface ToolDiffEntry {
  name: string;
  beforeTokens: number;
  afterTokens: number;
  tokenDelta: number;
  breakingChanges: string[];
}

export interface SnapshotDiffReport {
  toolVersion: string;
  timestamp: string;
  beforeSource: string;
  afterSource: string;
  beforeTokens: number;
  afterTokens: number;
  tokenDelta: number;
  tokenDeltaPercent: number;
  addedTools: Array<{ name: string; tokens: number }>;
  removedTools: Array<{ name: string; tokens: number }>;
  modifiedTools: ToolDiffEntry[];
  breakingChangesCount: number;
  newFindingsCount: number;
  resolvedFindingsCount: number;
  newFindings: AuditReport['findings'];
  passed: boolean;
  failureReasons: string[];
}

export interface DiffOptions {
  maxTokenIncrease?: number;
  failOnBreaking?: boolean;
  failOnNewHigh?: boolean;
}

export function loadManifestSnapshot(manifestPath: string): McpInspectionSnapshot {
  const start = Date.now();
  const absolutePath = resolve(manifestPath);
  const raw = readFileSync(absolutePath, 'utf8');
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(
      `Invalid JSON in manifest "${absolutePath}": ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  let tools: McpTool[] = [];
  let resources: McpResource[] = [];
  let prompts: McpPrompt[] = [];
  let serverInfo: McpServerInfo | undefined;
  let capabilities: Record<string, unknown> | undefined;
  let instructions: string | undefined;

  const collection = (value: unknown, field: string): unknown[] => {
    if (!Array.isArray(value)) {
      throw new Error(`Invalid manifest "${absolutePath}": ${field} must be an array.`);
    }
    for (const [index, entry] of value.entries()) {
      if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
        throw new Error(`Invalid manifest "${absolutePath}": ${field}[${index}] must be an object.`);
      }
    }
    return value;
  };

  if (Array.isArray(parsed)) {
    tools = collection(parsed, 'tools') as McpTool[];
  } else if (parsed && typeof parsed === 'object') {
    const obj = parsed as Record<string, unknown>;
    if ('tools' in obj) tools = collection(obj.tools, 'tools') as McpTool[];
    if ('resources' in obj) resources = collection(obj.resources, 'resources') as McpResource[];
    if ('prompts' in obj) prompts = collection(obj.prompts, 'prompts') as McpPrompt[];
    const record = (value: unknown): Record<string, unknown> | undefined =>
      value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
    const si = record(obj.serverInfo) ?? record(record(obj._meta)?.['io.modelcontextprotocol/serverInfo']);
    if (si) {
      serverInfo = {
        ...si,
        name: String(si.name ?? 'manifest'),
        version: si.version == null ? undefined : String(si.version),
      };
    }
    capabilities = record(obj.capabilities);
    instructions = typeof obj.instructions === 'string' ? obj.instructions : undefined;
  } else {
    throw new Error(`Manifest "${absolutePath}" must be a JSON object or array of MCP tools.`);
  }

  return {
    source: absolutePath,
    transport: 'manifest',
    serverInfo,
    ...(capabilities === undefined ? {} : { capabilities }),
    ...(instructions === undefined ? {} : { instructions }),
    tools,
    resources,
    prompts,
    durationMs: Date.now() - start,
  };
}

function detectToolBreakingChanges(before: McpTool, after: McpTool): string[] {
  const breaking: string[] = [];
  const beforeReq = new Set(before.inputSchema?.required ?? []);
  const afterReq = new Set(after.inputSchema?.required ?? []);

  for (const reqField of afterReq) {
    if (!beforeReq.has(reqField)) {
      breaking.push(`Added new required parameter "${reqField}"`);
    }
  }

  const beforeProps = before.inputSchema?.properties ?? {};
  const afterProps = after.inputSchema?.properties ?? {};

  for (const [propName, beforeProp] of Object.entries(beforeProps)) {
    const afterProp = afterProps[propName];
    if (!afterProp) {
      breaking.push(`Removed parameter "${propName}"`);
      continue;
    }
    const beforeType = JSON.stringify(beforeProp.type ?? null);
    const afterType = JSON.stringify(afterProp.type ?? null);
    if (beforeType !== afterType) {
      breaking.push(`Changed type of "${propName}" (${beforeType} -> ${afterType})`);
    }
  }

  return breaking;
}

export function diffSnapshots(
  before: McpInspectionSnapshot,
  after: McpInspectionSnapshot,
  options: DiffOptions = {},
): SnapshotDiffReport {
  const beforeReport = analyzeSnapshot(before);
  const afterReport = analyzeSnapshot(after);

  const beforeMap = new Map(before.tools.map((t) => [t.name, t]));
  const afterMap = new Map(after.tools.map((t) => [t.name, t]));

  const addedTools: Array<{ name: string; tokens: number }> = [];
  const removedTools: Array<{ name: string; tokens: number }> = [];
  const modifiedTools: ToolDiffEntry[] = [];
  let breakingChangesCount = 0;

  for (const [name, tool] of afterMap) {
    if (!beforeMap.has(name)) {
      addedTools.push({ name, tokens: estimateToolTokens(tool).totalTokens });
    }
  }

  for (const [name, tool] of beforeMap) {
    if (!afterMap.has(name)) {
      removedTools.push({ name, tokens: estimateToolTokens(tool).totalTokens });
      breakingChangesCount++;
    }
  }

  for (const [name, afterTool] of afterMap) {
    const beforeTool = beforeMap.get(name);
    if (!beforeTool) continue;

    const beforeTok = estimateToolTokens(beforeTool).totalTokens;
    const afterTok = estimateToolTokens(afterTool).totalTokens;
    const tokenDelta = afterTok - beforeTok;
    const breakingChanges = detectToolBreakingChanges(beforeTool, afterTool);
    breakingChangesCount += breakingChanges.length;

    if (tokenDelta !== 0 || breakingChanges.length > 0) {
      modifiedTools.push({
        name,
        beforeTokens: beforeTok,
        afterTokens: afterTok,
        tokenDelta,
        breakingChanges,
      });
    }
  }

  const findingKey = (f: AuditReport['findings'][number]) => `${f.ruleId}::${f.target}`;
  const beforeFindingKeys = new Set(beforeReport.findings.map(findingKey));
  const afterFindingKeys = new Set(afterReport.findings.map(findingKey));

  const newFindings = afterReport.findings.filter((f) => !beforeFindingKeys.has(findingKey(f)));
  const resolvedFindingsCount = beforeReport.findings.filter(
    (f) => !afterFindingKeys.has(findingKey(f)),
  ).length;

  const beforeTokens = beforeReport.tokens.totalTokens;
  const afterTokens = afterReport.tokens.totalTokens;
  const tokenDelta = afterTokens - beforeTokens;
  const tokenDeltaPercent =
    beforeTokens > 0 ? Number(((tokenDelta / beforeTokens) * 100).toFixed(1)) : 0;

  const failureReasons: string[] = [];
  if (options.failOnBreaking && breakingChangesCount > 0) {
    failureReasons.push(`Detected ${breakingChangesCount} breaking schema/tool change(s)`);
  }
  if (options.maxTokenIncrease !== undefined && tokenDelta > options.maxTokenIncrease) {
    failureReasons.push(
      `Token increase (+${tokenDelta}) exceeds allowed max (+${options.maxTokenIncrease})`,
    );
  }
  if (options.failOnNewHigh) {
    const newHigh = newFindings.filter((f) => f.severity === 'critical' || f.severity === 'high');
    if (newHigh.length > 0) {
      failureReasons.push(`Introduced ${newHigh.length} new critical/high finding(s)`);
    }
  }

  return {
    toolVersion: TOOL_VERSION,
    timestamp: new Date().toISOString(),
    beforeSource: before.source,
    afterSource: after.source,
    beforeTokens,
    afterTokens,
    tokenDelta,
    tokenDeltaPercent,
    addedTools: addedTools.sort((a, b) => b.tokens - a.tokens),
    removedTools: removedTools.sort((a, b) => b.tokens - a.tokens),
    modifiedTools: modifiedTools.sort((a, b) => Math.abs(b.tokenDelta) - Math.abs(a.tokenDelta)),
    breakingChangesCount,
    newFindingsCount: newFindings.length,
    resolvedFindingsCount,
    newFindings,
    passed: failureReasons.length === 0,
    failureReasons,
  };
}
