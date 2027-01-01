import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';

export type BaselineSeverity = 'low' | 'medium' | 'high';

export interface BaselineTool {
  name: string;
  descriptionHash: string;
  schemaHash: string;
  tokens: number;
}

export interface BaselineToolV2 extends BaselineTool {
  definitionHash: string;
  metadataHash: string;
}

const SERVER_FIELDS = ['serverInfo', 'instructions', 'capabilities'] as const;
export type BaselineServerField = typeof SERVER_FIELDS[number];

interface BaselineHeader {
  toolVersion: string;
  createdAt: string;
  source: string;
  totalTokens: number;
}

export interface BaselineV1 extends BaselineHeader {
  baselineVersion: 1;
  serverInfo?: unknown;
  tools: BaselineTool[];
}

export interface BaselineV2 extends BaselineHeader {
  baselineVersion: 2;
  serverHashes: Partial<Record<BaselineServerField, string>>;
  tools: BaselineToolV2[];
}

export type Baseline = BaselineV1 | BaselineV2;

interface ToolDefinitionFields {
  name: string;
  description?: string;
  inputSchema?: unknown;
}

export type BaselineToolDefinition = ToolDefinitionFields | (ToolDefinitionFields & Record<string, unknown>);

export interface BaselineSnapshot {
  toolVersion: string;
  source: string;
  serverInfo?: unknown;
  instructions?: string;
  capabilities?: Record<string, unknown>;
  totalTokens: number;
  // The wrapper keeps the token estimate distinct from fields in the definition.
  tools: Array<{ definition: BaselineToolDefinition; tokens: number } | (BaselineToolDefinition & { tokens: number })>;
}

export interface LoadBaselineOptions {
  /** SHA-256 of the exact file bytes, obtained from a trusted source. */
  expectedSha256?: string;
}

export interface DriftOptions {
  failOn?: BaselineSeverity;
  maxTokenIncrease?: number;
}

export interface DriftFinding {
  ruleId: string;
  severity: BaselineSeverity;
  toolName?: string;
  message: string;
}

export interface DriftReport {
  baselineVersion: Baseline['baselineVersion'];
  coverage: 'legacy' | 'full-tool-definitions';
  serverFieldsCompared: BaselineServerField[];
  migrationGuidance?: string;
  passed: boolean;
  findings: DriftFinding[];
  addedTools: string[];
  removedTools: string[];
  changedTools: string[];
  tokenDelta: number;
  baselineTotalTokens: number;
  currentTotalTokens: number;
}

function legacyStable(value: unknown): string {
  if (value === undefined) return 'null';
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(legacyStable).join(',')}]`;
  const object = value as Record<string, unknown>;
  return `{${Object.keys(object).filter((key) => object[key] !== undefined).sort().map((key) => `${JSON.stringify(key)}:${legacyStable(object[key])}`).join(',')}}`;
}

function canonicalJson(value: unknown, active = new Set<object>()): string {
  if (value === undefined || value === null) return 'null';
  if (typeof value === 'string' || typeof value === 'boolean' || (typeof value === 'number' && Number.isFinite(value))) {
    return JSON.stringify(value);
  }
  if (typeof value !== 'object' || (!Array.isArray(value) && ![null, Object.prototype].includes(Object.getPrototypeOf(value)))) {
    throw new Error('Invalid baseline snapshot: definitions must contain only JSON values');
  }
  if (active.has(value)) throw new Error('Invalid baseline snapshot: definitions must not contain cycles');
  active.add(value);
  try {
    if (Array.isArray(value)) {
      return `[${Array.from({ length: value.length }, (_, index) => canonicalJson(value[index], active)).join(',')}]`;
    }
    const object = value as Record<string, unknown>;
    return `{${Object.keys(object).sort().flatMap((key) => {
      const entry = object[key];
      return entry === undefined ? [] : [`${JSON.stringify(key)}:${canonicalJson(entry, active)}`];
    }).join(',')}}`;
  } finally {
    active.delete(value);
  }
}

function sha256(value: string | Uint8Array): string {
  return createHash('sha256').update(value).digest('hex');
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function requireUniqueName(names: Set<string>, name: unknown, context: string): asserts name is string {
  if (typeof name !== 'string' || name.trim().length === 0) throw new Error(`${context}.name must be a non-empty string`);
  if (names.has(name)) throw new Error(`${context}: duplicate tool name ${JSON.stringify(name)}`);
  names.add(name);
}

function requireTokenCount(value: unknown, context: string): asserts value is number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
    throw new Error(`${context} must be a finite number >= 0`);
  }
}

function snapshotTools(snapshot: BaselineSnapshot): Array<{ definition: BaselineToolDefinition; tokens: number }> {
  requireTokenCount(snapshot.totalTokens, 'Invalid baseline snapshot: totalTokens');
  if (!Array.isArray(snapshot.tools)) throw new Error('Invalid baseline snapshot: expected a tools array');
  const names = new Set<string>();
  return Array.from(snapshot.tools, (tool, index) => {
    const context = `Invalid baseline snapshot: tools[${index}]`;
    if (!isRecord(tool)) throw new Error(`${context} must be an object`);
    const { tokens, ...rest } = tool;
    const definition = Object.hasOwn(tool, 'name') ? rest : tool.definition;
    if (!isRecord(definition)) throw new Error(`${context} definition must be an object`);
    requireUniqueName(names, definition.name, context);
    requireTokenCount(tokens, `${context}.tokens`);
    return { definition: definition as BaselineToolDefinition, tokens };
  });
}

function legacyTool({ definition, tokens }: ReturnType<typeof snapshotTools>[number]): BaselineTool {
  return {
    name: definition.name,
    descriptionHash: sha256(legacyStable(definition.description ?? '')),
    schemaHash: sha256(legacyStable(definition.inputSchema ?? {})),
    tokens,
  };
}

function fullTool({ definition, tokens }: ReturnType<typeof snapshotTools>[number]): BaselineToolV2 {
  const { name, description, inputSchema, ...metadata } = definition;
  return {
    name,
    descriptionHash: sha256(canonicalJson({ description })),
    schemaHash: sha256(canonicalJson({ inputSchema })),
    definitionHash: sha256(canonicalJson(definition)),
    metadataHash: sha256(canonicalJson(metadata)),
    tokens,
  };
}

const byName = (a: BaselineTool, b: BaselineTool): number => a.name < b.name ? -1 : a.name > b.name ? 1 : 0;

function hashServer(snapshot: BaselineSnapshot): BaselineV2['serverHashes'] {
  const hashes: BaselineV2['serverHashes'] = {};
  for (const field of SERVER_FIELDS) {
    if (snapshot[field] !== undefined) hashes[field] = sha256(canonicalJson(snapshot[field]));
  }
  return hashes;
}

export function createBaseline(snapshot: BaselineSnapshot): BaselineV2 {
  const tools = snapshotTools(snapshot).map(fullTool).sort(byName);
  return {
    baselineVersion: 2,
    toolVersion: snapshot.toolVersion,
    createdAt: new Date().toISOString(),
    source: snapshot.source,
    serverHashes: hashServer(snapshot),
    totalTokens: snapshot.totalTokens,
    tools,
  };
}

const SHA256_PATTERN = /^[0-9a-f]{64}$/;

function requireHash(value: unknown, context: string): void {
  if (typeof value !== 'string' || value.length !== 64 || !SHA256_PATTERN.test(value)) {
    throw new Error(`${context} must be a 64-character lowercase hex string`);
  }
}

function validateBaseline(value: unknown): asserts value is Baseline {
  if (!isRecord(value) || (value.baselineVersion !== 1 && value.baselineVersion !== 2) || !Array.isArray(value.tools)) {
    throw new Error('Invalid baseline: expected baselineVersion 1 or 2 and a tools array');
  }
  const v2 = value.baselineVersion === 2;
  requireTokenCount(value.totalTokens, 'Invalid baseline: totalTokens');
  if (v2) {
    for (const field of ['toolVersion', 'createdAt', 'source']) {
      if (typeof value[field] !== 'string') throw new Error(`Invalid baseline: ${field} must be a string`);
    }
    if (!isRecord(value.serverHashes)) throw new Error('Invalid baseline: serverHashes must be an object');
    for (const [field, digest] of Object.entries(value.serverHashes)) {
      if (!SERVER_FIELDS.some((known) => known === field)) throw new Error('Invalid baseline: unexpected field in serverHashes');
      requireHash(digest, `Invalid baseline: serverHashes.${field}`);
    }
  }
  const names = new Set<string>();
  for (const [index, tool] of value.tools.entries()) {
    const context = `Invalid baseline: tools[${index}]`;
    if (!isRecord(tool)) throw new Error(`${context} must be an object`);
    requireUniqueName(names, tool.name, context);
    requireHash(tool.descriptionHash, `${context}.descriptionHash`);
    requireHash(tool.schemaHash, `${context}.schemaHash`);
    if (v2) {
      requireHash(tool.definitionHash, `${context}.definitionHash`);
      requireHash(tool.metadataHash, `${context}.metadataHash`);
    }
    requireTokenCount(tool.tokens, `${context}.tokens`);
  }
}

export async function loadBaseline(path: string, options: LoadBaselineOptions = {}): Promise<Baseline> {
  const expected = options.expectedSha256?.toLowerCase();
  if (expected !== undefined) requireHash(expected, 'Expected baseline SHA-256');
  let value: unknown;
  try {
    const bytes = await readFile(path);
    if (expected !== undefined && sha256(bytes) !== expected) throw new Error('baseline SHA-256 does not match the trusted digest');
    value = JSON.parse(bytes.toString('utf8'));
  } catch (error) {
    throw new Error(`Unable to load baseline: ${error instanceof Error ? error.message : String(error)}`);
  }
  validateBaseline(value);
  return value;
}

export function checkDrift(
  baseline: Baseline,
  snapshot: BaselineSnapshot,
  options: DriftOptions = {},
): DriftReport {
  validateBaseline(baseline);
  const v2 = baseline.baselineVersion === 2;
  const current = v2 ? createBaseline(snapshot) : undefined;
  const currentTools = current?.tools ?? snapshotTools(snapshot).map(legacyTool);
  const findings: DriftFinding[] = [];
  const baselineTools = v2 ? [...baseline.tools].sort(byName) : baseline.tools;
  const before = new Map(baselineTools.map((tool) => [tool.name, tool]));
  const after = new Map(currentTools.map((tool) => [tool.name, tool]));
  const addedTools = [...after.keys()].filter((name) => !before.has(name));
  const removedTools = [...before.keys()].filter((name) => !after.has(name));
  const changedTools: string[] = [];

  for (const name of addedTools) {
    findings.push({ ruleId: 'DRIFT-002', severity: 'medium', toolName: name, message: `Tool added: ${name}` });
  }
  for (const name of removedTools) {
    findings.push({ ruleId: 'DRIFT-002', severity: 'medium', toolName: name, message: `Tool removed: ${name}` });
  }
  for (const [name, tool] of after) {
    const old = before.get(name);
    if (!old) continue;
    const descriptionChanged = old.descriptionHash !== tool.descriptionHash;
    const schemaChanged = old.schemaHash !== tool.schemaHash;
    if (descriptionChanged) {
      findings.push({ ruleId: 'DRIFT-001', severity: 'high', toolName: name, message: `Tool description changed: ${name}` });
    }
    if (schemaChanged) {
      findings.push({ ruleId: 'DRIFT-003', severity: 'high', toolName: name, message: `Tool input schema changed: ${name}` });
    }
    const otherChanged = v2 && 'metadataHash' in old && 'metadataHash' in tool && (
      old.metadataHash !== tool.metadataHash ||
      (!descriptionChanged && !schemaChanged && 'definitionHash' in old && 'definitionHash' in tool && old.definitionHash !== tool.definitionHash)
    );
    if (otherChanged) {
      findings.push({ ruleId: 'DRIFT-005', severity: 'high', toolName: name, message: `Tool definition metadata changed: ${name}` });
    }
    if (descriptionChanged || schemaChanged || otherChanged) changedTools.push(name);
  }

  const serverFieldsCompared: BaselineServerField[] = [];
  if (v2 && current) {
    for (const field of SERVER_FIELDS) {
      const beforeHash = baseline.serverHashes[field];
      const afterHash = current.serverHashes[field];
      if (beforeHash === undefined && afterHash === undefined) continue;
      serverFieldsCompared.push(field);
      if (beforeHash !== afterHash) {
        const change = beforeHash === undefined ? 'added' : afterHash === undefined ? 'removed' : 'changed';
        findings.push({ ruleId: 'DRIFT-006', severity: 'high', message: `Server metadata ${change}: ${field}` });
      }
    }
  }

  const tokenDelta = snapshot.totalTokens - baseline.totalTokens;
  if (options.maxTokenIncrease !== undefined && tokenDelta > options.maxTokenIncrease) {
    findings.push({ ruleId: 'DRIFT-004', severity: 'high', message: `Token increase ${tokenDelta} exceeds maximum ${options.maxTokenIncrease}` });
  }
  const rank = { low: 0, medium: 1, high: 2 };
  const threshold = rank[options.failOn ?? 'high'];
  return {
    baselineVersion: baseline.baselineVersion,
    coverage: v2 ? 'full-tool-definitions' : 'legacy',
    serverFieldsCompared,
    ...(v2 ? {} : {
      migrationGuidance: 'Regenerate v2 from a reviewed manifest: mcp-scope baseline <reviewed-manifest.json> -o baseline-v2.json. A v1 file cannot supply the missing fields.',
    }),
    passed: !findings.some((finding) => rank[finding.severity] >= threshold),
    findings,
    addedTools,
    removedTools,
    changedTools,
    tokenDelta,
    baselineTotalTokens: baseline.totalTokens,
    currentTotalTokens: snapshot.totalTokens,
  };
}
