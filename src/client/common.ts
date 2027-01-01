import type {
  McpInspectionSnapshot,
  McpPrompt,
  McpResource,
  McpServerInfo,
  McpTool,
  McpTransport,
} from '../types.js';
import { TOOL_VERSION } from '../version.js';

export const DEFAULT_TIMEOUT_MS = 15_000;
export const MODERN_PROTOCOL_VERSION = '2026-07-28';
export const LEGACY_PROTOCOL_VERSIONS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'] as const;
export const LEGACY_SSE_VERSION = '2024-11-05';
export const MCP_META = {
  version: 'io.modelcontextprotocol/protocolVersion',
  clientCapabilities: 'io.modelcontextprotocol/clientCapabilities',
  clientInfo: 'io.modelcontextprotocol/clientInfo',
  serverInfo: 'io.modelcontextprotocol/serverInfo',
} as const;
export const CLIENT_INFO = { name: 'mcp-scope', version: TOOL_VERSION };
export const DEFAULT_MAX_MESSAGE_BYTES = 8 * 1024 * 1024;

export function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export function isLegacyVersion(version: unknown): version is typeof LEGACY_PROTOCOL_VERSIONS[number] {
  return LEGACY_PROTOCOL_VERSIONS.some((supported) => supported === version);
}

export function checkRequestedVersion(version?: string): void {
  if (version !== undefined && version !== MODERN_PROTOCOL_VERSION && !isLegacyVersion(version)) {
    throw new Error(`Unsupported MCP protocol version ${JSON.stringify(version)} requested by caller`);
  }
}

export function modernRequestParams(params: Record<string, unknown>): Record<string, unknown> {
  return {
    ...params,
    _meta: { [MCP_META.version]: MODERN_PROTOCOL_VERSION, [MCP_META.clientCapabilities]: {}, [MCP_META.clientInfo]: CLIENT_INFO },
  };
}

export function legacyInitializeParams(protocolVersion: string = LEGACY_PROTOCOL_VERSIONS[0]): Record<string, unknown> {
  return { protocolVersion, capabilities: {}, clientInfo: CLIENT_INFO };
}

export interface JsonRpcResponse {
  jsonrpc?: string;
  id?: number | string | null;
  result?: Record<string, unknown>;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

export class McpRpcError extends Error {
  readonly code: number;
  readonly data: unknown;
  readonly httpStatus?: number;

  constructor(error: NonNullable<JsonRpcResponse['error']>, method: string, httpStatus?: number) {
    super(`${httpStatus === undefined ? '' : `HTTP ${httpStatus}: `}MCP error (${error.code}) on ${method}: ${error.message}`);
    this.code = error.code;
    this.data = error.data;
    this.httpStatus = httpStatus;
  }
}

export function isModernProtocolError(err: unknown): err is McpRpcError {
  return err instanceof McpRpcError && [-32020, -32021, -32022].includes(err.code);
}

export function modernDiscoveryError(error: McpRpcError): Error {
  if (error.code !== -32022) return error;
  const supported = isRecord(error.data) ? error.data.supported : undefined;
  if (!Array.isArray(supported) || !supported.every((version) => typeof version === 'string')) {
    return new Error(`Invalid MCP unsupported-version response (expected a supported versions list)`, { cause: error });
  }
  // This client supports one stateless revision. Do not retry it or switch eras after a modern error.
  return new Error(`MCP server rejected stateless version ${MODERN_PROTOCOL_VERSION}; server-supported versions: ${JSON.stringify(supported.slice(0, 10).map((version: string) => version.slice(0, 32)))}`, { cause: error });
}

export function validateModernResult(result: Record<string, unknown>, method: string): void {
  validateCompleteResult(result, method, true);
  if ((result.cacheScope !== 'private' && result.cacheScope !== 'public') ||
      (result.ttlMs !== undefined && !Number.isInteger(result.ttlMs))) {
    throw new Error(`Invalid ${method} result: expected valid ttlMs and cacheScope`);
  }
}

function validateCompleteResult(result: Record<string, unknown>, method: string, modern = false): void {
  if (result.resultType === 'input_required') throw new Error(`${method} requires client input; live inspection cannot complete it`);
  if (result.resultType !== 'complete' && (modern || Object.hasOwn(result, 'resultType'))) {
    throw new Error(`Invalid ${method} result: expected resultType "complete"`);
  }
}

export function validateJsonRpcResponse(
  value: unknown,
  expectedId?: number | string,
): JsonRpcResponse & { id: number | string } {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('JSON-RPC response must be an object');
  }
  const response = value as JsonRpcResponse;
  if (response.jsonrpc !== '2.0') throw new Error('JSON-RPC response must use version 2.0');
  if (!((typeof response.id === 'number' && Number.isSafeInteger(response.id)) || typeof response.id === 'string')) {
    throw new Error('JSON-RPC response must have a string or safe integer id');
  }
  if (expectedId !== undefined && response.id !== expectedId) {
    throw new Error(`JSON-RPC response id does not match request id ${expectedId}`);
  }
  const hasResult = Object.hasOwn(response, 'result');
  const hasError = Object.hasOwn(response, 'error');
  if (hasResult === hasError) {
    throw new Error('JSON-RPC response must contain exactly one of result or error');
  }
  if (hasError) {
    const error = response.error;
    if (!error || typeof error !== 'object' || !Number.isInteger(error.code) || typeof error.message !== 'string') {
      throw new Error('JSON-RPC error response has an invalid error object');
    }
  } else if (!response.result || typeof response.result !== 'object' || Array.isArray(response.result)) {
    throw new Error('JSON-RPC MCP result must be an object');
  }
  return response as JsonRpcResponse & { id: number | string };
}

export interface McpClientSession {
  connect(): Promise<{
    serverInfo?: McpServerInfo;
    capabilities?: Record<string, unknown>;
    instructions?: string;
    transport?: McpTransport;
  }>;
  listTools(): Promise<McpTool[]>;
  listResources(): Promise<McpResource[]>;
  listPrompts(): Promise<McpPrompt[]>;
  getStderr?(): string;
  getIncompleteReasons?(): string[];
  setPaginationLimits?(options: { maxPages?: number; maxItems?: number }): void;
  close(): Promise<void>;
}

function parseCapabilities(value: unknown, method: string): Record<string, unknown> {
  if (!isRecord(value)) throw new Error(`Invalid ${method} result: expected capabilities object`);
  for (const key of ['tools', 'resources', 'prompts']) {
    if (Object.hasOwn(value, key) && !isRecord(value[key])) {
      throw new Error(`Invalid ${method} result: expected ${key} capability object`);
    }
  }
  return value;
}

function parseConnection(rawInfo: unknown, version: string, capabilities: Record<string, unknown>): {
  serverInfo: McpServerInfo;
  capabilities: Record<string, unknown>;
} {
  const info = isRecord(rawInfo) ? rawInfo : {};
  return { serverInfo: {
    name: typeof info.name === 'string' ? info.name : 'unknown',
    version: typeof info.version === 'string' ? info.version : undefined,
    protocolVersion: version,
  }, capabilities };
}

export function parseLegacyInitialize(result: Record<string, unknown>, sse = false) {
  validateCompleteResult(result, 'initialize');
  const version = result.protocolVersion;
  if (!isLegacyVersion(version) || (sse && version !== LEGACY_SSE_VERSION)) {
    throw new Error('Unsupported or missing MCP protocol version in initialize response');
  }
  return parseConnection(result.serverInfo, version, parseCapabilities(result.capabilities, 'initialize'));
}

export function parseDiscovery(result: Record<string, unknown>) {
  validateModernResult(result, 'server/discover');
  const versions = result.supportedVersions;
  if (!Array.isArray(versions) || !versions.every((version) => typeof version === 'string') || !versions.includes(MODERN_PROTOCOL_VERSION)) {
    throw new Error(`Invalid server/discover result: supportedVersions must include ${MODERN_PROTOCOL_VERSION}`);
  }
  const info = isRecord(result._meta) ? result._meta[MCP_META.serverInfo] : undefined;
  return {
    ...parseConnection(info, MODERN_PROTOCOL_VERSION, parseCapabilities(result.capabilities, 'server/discover')),
    instructions: typeof result.instructions === 'string' ? result.instructions : undefined,
  };
}

export async function paginatedRequest<T>(
  requestFn: (method: string, params: Record<string, unknown>) => Promise<Record<string, unknown>>,
  method: string,
  field: string,
  options: { maxPages?: number; maxItems?: number } = {},
): Promise<{ items: T[]; incompleteReason?: string }> {
  const maxPages = options.maxPages ?? 50;
  const maxItems = options.maxItems ?? 10_000;
  if (!Number.isSafeInteger(maxPages) || maxPages < 1 || !Number.isSafeInteger(maxItems) || maxItems < 1) {
    throw new Error('Pagination limits must be positive safe integers');
  }
  const items: T[] = [];
  let cursor: string | undefined;
  const seen = new Set<string>();
  const identity = field === 'resources' ? 'uri' : 'name';

  for (let page = 1; page <= maxPages; page++) {
    const params = cursor === undefined ? {} : { cursor };
    let res: Record<string, unknown>;
    try {
      res = await requestFn(method, params);
      validateCompleteResult(res, method);
    } catch (err) {
      if (page === 1) throw err;
      throw new Error(`${method} failed on page ${page}: ${err instanceof Error ? err.message : String(err)}`, { cause: err });
    }
    const pageItems = res[field];
    if (!Array.isArray(pageItems)) throw new Error(`Invalid ${method} result: expected ${field} array`);
    for (const item of pageItems) {
      if (!isRecord(item) || typeof item[identity] !== 'string' || item[identity] === '') {
        throw new Error(`Invalid ${method} result: expected entries with a nonempty ${identity}`);
      }
      if (items.length >= maxItems) return { items, incompleteReason: `${method} reached the ${maxItems}-item inspection limit` };
      items.push(item as T);
    }
    const nextCursor = res.nextCursor;
    if (nextCursor == null) return { items };
    if (typeof nextCursor !== 'string') throw new Error(`Invalid ${method} result: nextCursor must be a string`);
    if (seen.has(nextCursor)) throw new Error(`${method} returned a repeated pagination cursor`);
    seen.add(nextCursor);
    cursor = nextCursor;
  }

  return { items, incompleteReason: `${method} reached the ${maxPages}-page inspection limit while more pages remained` };
}

export async function collectServerSnapshot(
  client: McpClientSession,
  source: string,
  defaultTransport: McpTransport,
  limits: { maxPages?: number; maxItems?: number } = {},
): Promise<McpInspectionSnapshot> {
  const start = Date.now();
  try {
    client.setPaginationLimits?.(limits);
    const { serverInfo, capabilities, instructions, transport } = await client.connect();

    let tools: McpTool[] = [];
    let resources: McpResource[] = [];
    let prompts: McpPrompt[] = [];

    // Older servers sometimes omit tools from their handshake but implement tools/list.
    const toolsAdvertised = capabilities?.tools !== undefined;
    if (toolsAdvertised || serverInfo?.protocolVersion !== MODERN_PROTOCOL_VERSION) {
      try {
        tools = await client.listTools();
      } catch (err) {
        if (toolsAdvertised || !(err instanceof McpRpcError && err.code === -32601)) throw err;
      }
    }

    if (capabilities?.resources !== undefined) resources = await client.listResources();
    if (capabilities?.prompts !== undefined) prompts = await client.listPrompts();

    const stderr = client.getStderr?.().trim();
    return {
      source,
      transport: transport ?? defaultTransport,
      serverInfo,
      capabilities,
      instructions,
      tools,
      resources,
      prompts,
      incompleteReasons: client.getIncompleteReasons?.() ?? [],
      stderr: stderr || undefined,
      durationMs: Date.now() - start,
    };
  } finally {
    await client.close();
  }
}
