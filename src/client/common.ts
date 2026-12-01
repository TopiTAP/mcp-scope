import type {
  McpInspectionSnapshot,
  McpPrompt,
  McpResource,
  McpServerInfo,
  McpTool,
  McpTransport,
} from '../types.js';

export const DEFAULT_TIMEOUT_MS = 15_000;
export const DEFAULT_PROTOCOL_VERSION = '2025-03-26';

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

export interface McpClientSession {
  connect(): Promise<{
    serverInfo?: McpServerInfo;
    capabilities?: Record<string, unknown>;
    transport?: McpTransport;
  }>;
  listTools(): Promise<McpTool[]>;
  listResources(): Promise<McpResource[]>;
  listPrompts(): Promise<McpPrompt[]>;
  getStderr?(): string;
  close(): Promise<void>;
}

export function isMethodNotFound(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  const code = (err as Error & { code?: number }).code;
  return code === -32601 || /method not found|not supported|not implemented/i.test(err.message);
}

export function parseServerInfo(initResult: Record<string, unknown>): {
  serverInfo?: McpServerInfo;
  capabilities: Record<string, unknown>;
} {
  const rawServerInfo = initResult.serverInfo as Record<string, unknown> | undefined;
  const serverInfo: McpServerInfo | undefined = rawServerInfo
    ? {
        name: String(rawServerInfo.name ?? 'unknown'),
        version: rawServerInfo.version ? String(rawServerInfo.version) : undefined,
        protocolVersion: initResult.protocolVersion
          ? String(initResult.protocolVersion)
          : undefined,
      }
    : undefined;

  const capabilities = (initResult.capabilities as Record<string, unknown> | undefined) ?? {};
  return { serverInfo, capabilities };
}

export async function paginatedRequest<T>(
  requestFn: (method: string, params: Record<string, unknown>) => Promise<Record<string, unknown>>,
  method: string,
  field: string,
): Promise<T[]> {
  const items: T[] = [];
  let cursor: string | undefined;
  let pages = 0;

  while (pages < 50) {
    pages++;
    const params = cursor ? { cursor } : {};
    const res = await requestFn(method, params);
    const pageItems = res[field];
    if (Array.isArray(pageItems)) {
      items.push(...(pageItems as T[]));
    }
    const nextCursor = res.nextCursor;
    if (typeof nextCursor === 'string' && nextCursor.length > 0) {
      cursor = nextCursor;
    } else {
      break;
    }
  }

  return items;
}

export async function collectServerSnapshot(
  client: McpClientSession,
  source: string,
  defaultTransport: McpTransport,
): Promise<McpInspectionSnapshot> {
  const start = Date.now();
  try {
    const { serverInfo, capabilities, transport } = await client.connect();

    let tools: McpTool[] = [];
    let resources: McpResource[] = [];
    let prompts: McpPrompt[] = [];

    try {
      tools = await client.listTools();
    } catch (err) {
      if (!isMethodNotFound(err)) throw err;
    }

    if (!capabilities || capabilities.resources !== undefined) {
      try {
        resources = await client.listResources();
      } catch (err) {
        if (!isMethodNotFound(err)) {
          // Non-fatal: some servers advertise empty capabilities but omit resources/list
        }
      }
    }

    if (!capabilities || capabilities.prompts !== undefined) {
      try {
        prompts = await client.listPrompts();
      } catch (err) {
        if (!isMethodNotFound(err)) {
          // Non-fatal
        }
      }
    }

    const stderr = client.getStderr?.().trim();
    return {
      source,
      transport: transport ?? defaultTransport,
      serverInfo,
      capabilities,
      tools,
      resources,
      prompts,
      stderr: stderr || undefined,
      durationMs: Date.now() - start,
    };
  } finally {
    await client.close();
  }
}
