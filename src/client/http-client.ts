import type {
  McpInspectionSnapshot,
  McpPrompt,
  McpResource,
  McpServerInfo,
  McpTool,
  McpTransport,
} from '../types.js';
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import {
  DEFAULT_TIMEOUT_MS,
  DEFAULT_MAX_MESSAGE_BYTES,
  LEGACY_SSE_VERSION,
  MODERN_PROTOCOL_VERSION,
  McpRpcError,
  checkRequestedVersion,
  collectServerSnapshot,
  isLegacyVersion,
  isModernProtocolError,
  isRecord,
  legacyInitializeParams,
  modernDiscoveryError,
  modernRequestParams,
  paginatedRequest,
  parseDiscovery,
  parseLegacyInitialize,
  validateJsonRpcResponse,
  validateModernResult,
  type JsonRpcResponse,
} from './common.js';

export type HttpTransportMode = 'auto' | 'streamable-http' | 'sse';

export interface HttpInspectOptions {
  url: string;
  headers?: Record<string, string>;
  transport?: HttpTransportMode;
  timeoutMs?: number;
  protocolVersion?: string;
  maxMessageBytes?: number;
  maxPages?: number;
  maxItems?: number;
  allowUnsafeDestinations?: boolean;
  allowRedirects?: boolean;
  blockPrivateDestinations?: boolean;
}

export interface SseEvent {
  event: string;
  data: string;
  id?: string;
}

interface PendingRequest {
  resolve: (value: Record<string, unknown>) => void;
  reject: (err: Error) => void;
  timer: NodeJS.Timeout;
  method: string;
}

class HttpStatusError extends Error {
  constructor(
    public readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = 'HttpStatusError';
  }
}

class UnexpectedContentError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UnexpectedContentError';
  }
}

class LegacyEndpointEventError extends UnexpectedContentError {}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const METADATA_HOSTS = new Set(['metadata', 'metadata.google.internal', 'instance-data.ec2.internal']);

function destinationClass(address: string): 'blocked' | 'private' | 'other' {
  let ip = address.toLowerCase().split('%')[0]!;
  if (isIP(ip) === 6) {
    ip = new URL(`http://[${ip}]/`).hostname.slice(1, -1);
    const mapped = /^::ffff:([\da-f]+):([\da-f]+)$/.exec(ip);
    if (mapped) {
      const high = Number.parseInt(mapped[1]!, 16);
      const low = Number.parseInt(mapped[2]!, 16);
      return destinationClass(`${high >> 8}.${high & 255}.${low >> 8}.${low & 255}`);
    }
    const prefix = Number.parseInt(ip.split(':')[0]!, 16);
    if (ip === '::1' || ip === '::' || ip === 'fd00:ec2::254' || (prefix & 0xffc0) === 0xfe80) return 'blocked';
    return (prefix & 0xfe00) === 0xfc00 ? 'private' : 'other';
  }
  const [a, b, c, d] = ip.split('.').map(Number);
  if (a === 127 || a === 0 || (a === 169 && b === 254) || (a === 100 && b === 100 && c === 100 && d === 200)) return 'blocked';
  if (a === 10 || (a === 172 && b! >= 16 && b! <= 31) || (a === 192 && b === 168) || (a === 100 && b! >= 64 && b! <= 127)) return 'private';
  return 'other';
}

const STREAMABLE_FALLBACK_STATUSES = new Set([400, 404, 405, 406, 501]);

// Follow schema-valued keywords only. Examples, defaults and other instance
// values can contain a literal "x-mcp-header" without defining an annotation.
const SCHEMA_MAPS = ['patternProperties', '$defs', 'definitions', 'dependentSchemas', 'dependencies'];
const SCHEMA_CHILDREN = ['additionalProperties', 'additionalItems', 'unevaluatedProperties', 'propertyNames', 'items', 'contains', 'unevaluatedItems', 'not', 'if', 'then', 'else', 'contentSchema', 'allOf', 'anyOf', 'oneOf', 'prefixItems'];

function validateToolHeaderAnnotations(tool: McpTool): void {
  const pending = [{ schema: tool.inputSchema as unknown, reachable: false, propertyChildrenReachable: true }];
  const names = new Set<string>();
  const invalid = () => new Error(`Invalid tools/list result: x-mcp-header annotation on tool ${JSON.stringify(tool.name.slice(0, 120))}`);
  while (pending.length > 0) {
    const { schema, reachable, propertyChildrenReachable } = pending.pop()!;
    if (!isRecord(schema)) continue;
    if (Object.hasOwn(schema, 'x-mcp-header')) {
      const name = schema['x-mcp-header'];
      if (!reachable || typeof name !== 'string' || !/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name) ||
          (schema.type !== 'string' && schema.type !== 'integer' && schema.type !== 'boolean') ||
          names.has(name.toLowerCase())) throw invalid();
      names.add(name.toLowerCase());
    }
    if (isRecord(schema.properties)) {
      for (const child of Object.values(schema.properties)) {
        pending.push({ schema: child, reachable: propertyChildrenReachable, propertyChildrenReachable });
      }
    }
    for (const keyword of SCHEMA_MAPS) {
      const map = schema[keyword];
      if (isRecord(map)) for (const child of Object.values(map)) {
        pending.push({ schema: child, reachable: false, propertyChildrenReachable: false });
      }
    }
    for (const keyword of SCHEMA_CHILDREN) {
      const child = schema[keyword];
      if (Array.isArray(child)) {
        for (const entry of child) pending.push({ schema: entry, reachable: false, propertyChildrenReachable: false });
      } else if (isRecord(child)) {
        pending.push({ schema: child, reachable: false, propertyChildrenReachable: false });
      }
    }
  }
}

/**
 * Incremental Server-Sent Events (SSE) parser supporting LF, CRLF, multi-line data,
 * event names, IDs, and comment lines across arbitrary chunk boundaries.
 */
export class SseStreamParser {
  private buffer = '';
  private eventName: string | undefined;
  private eventId: string | undefined;
  private dataLines: string[] = [];

  constructor(private readonly maxEventBytes = DEFAULT_MAX_MESSAGE_BYTES) {}

  push(chunk: string): SseEvent[] {
    this.buffer += chunk;
    const events: SseEvent[] = [];

    while (true) {
      let lineEnd = -1;
      let sepLen = 1;
      for (let i = 0; i < this.buffer.length; i++) {
        const ch = this.buffer[i];
        if (ch === '\n') {
          lineEnd = i;
          sepLen = 1;
          break;
        }
        if (ch === '\r') {
          if (i + 1 === this.buffer.length) {
            // Wait for next chunk in case this is a split \r\n
            return events;
          }
          lineEnd = i;
          sepLen = this.buffer[i + 1] === '\n' ? 2 : 1;
          break;
        }
      }

      if (lineEnd === -1) {
        if (Buffer.byteLength(this.buffer, 'utf8') > this.maxEventBytes) {
          throw new Error(`SSE event exceeds configured limit of ${this.maxEventBytes} bytes`);
        }
        break;
      }
      if (Buffer.byteLength(this.buffer.slice(0, lineEnd), 'utf8') > this.maxEventBytes) {
        throw new Error(`SSE event line exceeds configured limit of ${this.maxEventBytes} bytes`);
      }

      const line = this.buffer.slice(0, lineEnd);
      this.buffer = this.buffer.slice(lineEnd + sepLen);
      const dispatched = this.processLine(line);
      if (dispatched) events.push(dispatched);
    }

    return events;
  }

  flush(): SseEvent[] {
    const events: SseEvent[] = [];
    if (this.buffer.length > 0) {
      const trailing = this.buffer.endsWith('\r') ? this.buffer.slice(0, -1) : this.buffer;
      this.buffer = '';
      const dispatched = this.processLine(trailing);
      if (dispatched) events.push(dispatched);
    }
    const finalEvent = this.dispatch();
    if (finalEvent) events.push(finalEvent);
    return events;
  }

  private processLine(line: string): SseEvent | null {
    if (line === '') {
      return this.dispatch();
    }
    if (line.startsWith(':')) {
      return null;
    }

    const colonIdx = line.indexOf(':');
    const field = colonIdx === -1 ? line : line.slice(0, colonIdx);
    let value = colonIdx === -1 ? '' : line.slice(colonIdx + 1);
    if (value.startsWith(' ')) {
      value = value.slice(1);
    }

    if (field === 'event') {
      this.eventName = value;
    } else if (field === 'data') {
      this.dataLines.push(value);
      const eventBytes = this.dataLines.reduce((total, part) => total + Buffer.byteLength(part, 'utf8') + 1, 0);
      if (eventBytes > this.maxEventBytes) {
        throw new Error(`SSE event exceeds configured limit of ${this.maxEventBytes} bytes`);
      }
    } else if (field === 'id' && !value.includes('\0')) {
      this.eventId = value;
    }
    return null;
  }

  private dispatch(): SseEvent | null {
    if (this.dataLines.length === 0) {
      this.eventName = undefined;
      return null;
    }
    const event: SseEvent = {
      event: this.eventName ?? 'message',
      data: this.dataLines.join('\n'),
      ...(this.eventId !== undefined ? { id: this.eventId } : {}),
    };
    this.eventName = undefined;
    this.dataLines = [];
    return event;
  }
}

function mergeHeaders(
  base?: Record<string, string>,
  overrides?: Record<string, string>,
): Record<string, string> {
  const map = new Map<string, { name: string; value: string }>();
  for (const source of [base, overrides]) {
    if (!source) continue;
    for (const [key, value] of Object.entries(source)) {
      map.set(key.toLowerCase(), { name: key, value });
    }
  }
  const result: Record<string, string> = {};
  for (const entry of map.values()) {
    result[entry.name] = entry.value;
  }
  return result;
}

function parseJsonRpcMessages(raw: string, expectedId?: number, allowBatch = true): JsonRpcResponse[] {
  const parsed = JSON.parse(raw) as unknown;
  if (Array.isArray(parsed)) {
    if (!allowBatch) throw new Error('Stateless MCP requires a single JSON-RPC message');
    return parsed
      .filter((item) => !(item && typeof item === 'object' && !Array.isArray(item) &&
        (item as Record<string, unknown>).jsonrpc === '2.0' &&
        typeof (item as Record<string, unknown>).method === 'string' &&
        !Object.hasOwn(item, 'id')))
      .map((item) => validateJsonRpcResponse(item, expectedId));
  }
  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed) &&
      (parsed as Record<string, unknown>).jsonrpc === '2.0' &&
      typeof (parsed as Record<string, unknown>).method === 'string' &&
      !Object.hasOwn(parsed, 'id')) return [];
  return [validateJsonRpcResponse(parsed, expectedId)];
}

export class McpHttpClient {
  private readonly url: URL;
  private readonly timeoutMs: number;
  private readonly maxMessageBytes: number;
  private readonly incompleteReasons: string[] = [];
  private nextId = 1;
  private activeTransport: 'streamable-http' | 'sse' | null = null;
  private sessionId: string | undefined;
  private modern = false;
  private negotiatedProtocolVersion: string | undefined;
  private messageEndpoint: string | undefined;
  private sseAbortController: AbortController | null = null;
  private pending = new Map<number, PendingRequest>();
  private closed = false;

  constructor(private readonly options: HttpInspectOptions) {
    checkRequestedVersion(options.protocolVersion);
    if (options.transport === 'sse' && options.protocolVersion !== undefined && options.protocolVersion !== LEGACY_SSE_VERSION) {
      throw new Error(`Legacy HTTP+SSE requires MCP protocol version ${LEGACY_SSE_VERSION}`);
    }
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(options.url);
    } catch {
      throw new Error(`Invalid MCP server URL: "${options.url}"`);
    }
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      throw new Error(
        `Unsupported URL protocol "${parsedUrl.protocol}". Expected http:// or https://.`,
      );
    }
    if (parsedUrl.username || parsedUrl.password) {
      throw new Error('MCP probe URLs must not contain credentials');
    }
    this.url = parsedUrl;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.maxMessageBytes = options.maxMessageBytes ?? DEFAULT_MAX_MESSAGE_BYTES;
    if (!Number.isSafeInteger(this.maxMessageBytes) || this.maxMessageBytes < 1024) {
      throw new Error('maxMessageBytes must be a safe integer of at least 1024 bytes');
    }
  }

  async connect(): Promise<{
    serverInfo?: McpServerInfo;
    capabilities?: Record<string, unknown>;
    transport?: McpTransport;
  }> {
    const mode = this.options.transport ?? 'auto';

    if (mode === 'sse') {
      return this.connectLegacySse();
    }

    if (mode === 'streamable-http') {
      return this.connectStreamableHttp();
    }

    try {
      return await this.connectStreamableHttp();
    } catch (err) {
      if (this.options.protocolVersion === MODERN_PROTOCOL_VERSION) throw err;
      if (err instanceof HttpStatusError) {
        if (err.status === 401 || err.status === 403) {
          throw err;
        }
        if (!STREAMABLE_FALLBACK_STATUSES.has(err.status)) {
          throw err;
        }
      } else if (!(err instanceof LegacyEndpointEventError)) {
        throw err;
      }

      // Fall back to legacy MCP HTTP+SSE (2024-11-05)
      try {
        return await this.connectLegacySse();
      } catch (sseErr) {
        const primaryMsg = err instanceof Error ? err.message : String(err);
        const fallbackMsg = sseErr instanceof Error ? sseErr.message : String(sseErr);
        throw new Error(
          `Failed to connect to remote MCP server "${this.url.toString()}" using Streamable HTTP (${primaryMsg}) and legacy SSE fallback (${fallbackMsg})`,
        );
      }
    }
  }

  async listTools(): Promise<McpTool[]> {
    const tools = await this.paginatedList<McpTool>('tools/list', 'tools');
    // This is a complete-inventory audit, so rejecting a definition invalidates the scan.
    if (this.modern) for (const tool of tools) validateToolHeaderAnnotations(tool);
    return tools;
  }

  async listResources(): Promise<McpResource[]> {
    return this.paginatedList<McpResource>('resources/list', 'resources');
  }

  async listPrompts(): Promise<McpPrompt[]> {
    return this.paginatedList<McpPrompt>('prompts/list', 'prompts');
  }

  getIncompleteReasons(): string[] { return [...this.incompleteReasons]; }
  setPaginationLimits(options: { maxPages?: number; maxItems?: number }): void {
    (this.options as HttpInspectOptions).maxPages = options.maxPages;
    (this.options as HttpInspectOptions).maxItems = options.maxItems;
  }

  private async paginatedList<T>(method: string, field: string): Promise<T[]> {
    const result = await paginatedRequest<T>((m, p) => this.request(m, p), method, field, {
      maxPages: this.options.maxPages,
      maxItems: this.options.maxItems,
    });
    if (result.incompleteReason) this.incompleteReasons.push(result.incompleteReason);
    return result.items;
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;

    for (const req of this.pending.values()) {
      clearTimeout(req.timer);
      req.reject(new Error('MCP HTTP client closed'));
    }
    this.pending.clear();

    if (this.sseAbortController) {
      this.sseAbortController.abort();
      this.sseAbortController = null;
    }
    if (this.activeTransport === 'streamable-http' && this.sessionId) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), Math.min(2000, this.timeoutMs));
      try {
        const response = await this.fetchWithPolicy(this.url, {
          method: 'DELETE',
          headers: mergeHeaders(this.options.headers, {
            'Mcp-Session-Id': this.sessionId,
            ...(this.negotiatedProtocolVersion
              ? { 'MCP-Protocol-Version': this.negotiatedProtocolVersion }
              : {}),
          }),
          signal: controller.signal,
        }, true);
        await response.body?.cancel().catch(() => {});
      } catch {
        // Best-effort session termination
      } finally {
        clearTimeout(timer);
      }
    }
  }

  private async connectStreamableHttp(): Promise<{
    serverInfo?: McpServerInfo;
    capabilities?: Record<string, unknown>;
    transport: McpTransport;
  }> {
    const requested = this.options.protocolVersion;
    if (!isLegacyVersion(requested)) {
      let discovery: Record<string, unknown> | undefined;
      try {
        discovery = await this.streamableRequest('server/discover', {}, true);
      } catch (err) {
        if (isModernProtocolError(err)) throw modernDiscoveryError(err);
        // 404 with a correlated Method not found is a modern protocol failure;
        // a plain HTTP 404 can be an older Streamable HTTP or HTTP+SSE endpoint.
        const legacyResponse = err instanceof HttpStatusError && STREAMABLE_FALLBACK_STATUSES.has(err.status) ||
          err instanceof McpRpcError && (err.httpStatus === 400 ||
            (err.httpStatus === undefined && [-32601, -32600, -32602].includes(err.code)));
        if (requested === MODERN_PROTOCOL_VERSION || !legacyResponse) throw err;
      }
      if (discovery) {
        const parsed = parseDiscovery(discovery);
        this.modern = true;
        this.activeTransport = 'streamable-http';
        return { ...parsed, transport: 'streamable-http' };
      }
    }

    const initResult = await this.streamableRequest('initialize', legacyInitializeParams(requested));
    this.activeTransport = 'streamable-http';
    const parsed = parseLegacyInitialize(initResult);
    this.negotiatedProtocolVersion = parsed.serverInfo.protocolVersion;

    await this.streamableNotify('notifications/initialized', {});

    return {
      ...parsed,
      transport: 'streamable-http',
    };
  }

  private async connectLegacySse(): Promise<{
    serverInfo?: McpServerInfo;
    capabilities?: Record<string, unknown>;
    transport: McpTransport;
  }> {
    this.sseAbortController = new AbortController();
    const connectTimer = setTimeout(() => {
      this.sseAbortController?.abort();
    }, this.timeoutMs);

    let res: Response;
    try {
      res = await this.fetchWithPolicy(this.url, {
        method: 'GET',
        headers: mergeHeaders(this.options.headers, {
          Accept: 'text/event-stream',
          'Cache-Control': 'no-cache',
        }),
        signal: this.sseAbortController.signal,
      }, true);
    } catch (err) {
      clearTimeout(connectTimer);
      throw new Error(
        `Failed to open SSE stream at "${this.url.toString()}": ${err instanceof Error ? err.message : String(err)}`,
      );
    }

    if (res.status === 401 || res.status === 403) {
      clearTimeout(connectTimer);
      throw new HttpStatusError(
        res.status,
        `Authentication failed (HTTP ${res.status}) for "${this.url.toString()}". Pass credentials via --header "Authorization: Bearer <token>".`,
      );
    }

    if (!res.ok) {
      clearTimeout(connectTimer);
      throw new HttpStatusError(
        res.status,
        `HTTP ${res.status} ${res.statusText} from SSE endpoint "${this.url.toString()}"`,
      );
    }

    if (!res.body) {
      clearTimeout(connectTimer);
      throw new UnexpectedContentError('SSE response has no readable body.');
    }

    const contentType = res.headers.get('content-type') ?? '';
    if (contentType && !contentType.toLowerCase().includes('text/event-stream')) {
      clearTimeout(connectTimer);
      throw new UnexpectedContentError(
        `Expected "text/event-stream" from SSE endpoint, received "${contentType}".`,
      );
    }

    const endpointPromise = new Promise<string>((resolve, reject) => {
      const reader = res.body!.getReader();
      const decoder = new TextDecoder();
      const parser = new SseStreamParser(this.maxMessageBytes);
      let endpointResolved = false;

      const failAll = (reason: Error) => {
        if (!endpointResolved) {
          endpointResolved = true;
          reject(reason);
        }
        for (const req of this.pending.values()) {
          clearTimeout(req.timer);
          req.reject(reason);
        }
        this.pending.clear();
      };

      const handleEvent = (ev: SseEvent) => {
        if (ev.event === 'endpoint') {
          const target = ev.data.trim();
          if (!target) return;
          try {
            const endpointUrl = new URL(target, res.url || this.url);
            if (endpointUrl.protocol !== 'http:' && endpointUrl.protocol !== 'https:') {
              throw new Error('unsupported URL scheme');
            }
            if (endpointUrl.username || endpointUrl.password) {
              throw new Error('URL credentials are not allowed');
            }
            if (endpointUrl.origin !== this.url.origin) {
              throw new Error('endpoint must use the MCP server origin');
            }
            if (!endpointResolved) {
              endpointResolved = true;
              resolve(endpointUrl.toString());
            }
          } catch (err) {
            const reason = err instanceof Error ? ` (${err.message})` : '';
            failAll(new Error(`Invalid SSE endpoint URL received${reason}`));
          }
          return;
        }

        if (ev.event === 'message' || ev.data.trim().startsWith('{') || ev.data.trim().startsWith('[')) {
          this.handleSseJsonPayload(ev.data);
        }
      };

      (async () => {
        try {
          while (!this.closed) {
            const { done, value } = await reader.read();
            if (done) {
              for (const ev of parser.flush()) handleEvent(ev);
              break;
            }
            const text = decoder.decode(value, { stream: true });
            for (const ev of parser.push(text)) handleEvent(ev);
          }
          if (!this.closed) {
            failAll(new Error('SSE stream closed before completing MCP inspection.'));
          }
        } catch (err) {
          if (!this.closed) {
            failAll(err instanceof Error ? err : new Error(String(err)));
          }
        }
      })();
    });

    try {
      this.messageEndpoint = await endpointPromise;
    } finally {
      clearTimeout(connectTimer);
    }

    this.activeTransport = 'sse';

    const initResult = await this.legacySseRequest('initialize', legacyInitializeParams(LEGACY_SSE_VERSION));
    const parsed = parseLegacyInitialize(initResult, true);

    await this.legacySseNotify('notifications/initialized', {});

    return {
      ...parsed,
      transport: 'sse',
    };
  }

  private handleSseJsonPayload(raw: string): void {
    let messages: JsonRpcResponse[];
    try {
      messages = parseJsonRpcMessages(raw);
    } catch {
      return;
    }

    for (const msg of messages) {
      if (typeof msg.id !== 'number') continue;
      const req = this.pending.get(msg.id);
      if (!req) continue;
      this.pending.delete(msg.id);
      clearTimeout(req.timer);

      if (msg.error) {
        req.reject(new McpRpcError(msg.error, req.method));
      } else {
        req.resolve(msg.result ?? {});
      }
    }
  }

  private async request(
    method: string,
    params: Record<string, unknown>,
  ): Promise<Record<string, unknown>> {
    if (this.activeTransport === 'sse') {
      return this.legacySseRequest(method, params);
    }
    const result = await this.streamableRequest(method, params, this.modern);
    if (this.modern) validateModernResult(result, method);
    return result;
  }

  private async streamableRequest(
    method: string,
    params: Record<string, unknown>,
    modern = false,
  ): Promise<Record<string, unknown>> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      return await this.sendStreamableRequest(method, params, modern, controller.signal);
    } catch (err) {
      if (controller.signal.aborted) throw new Error(`MCP request "${method}" timed out after ${this.timeoutMs}ms`);
      throw err;
    } finally {
      clearTimeout(timer);
      controller.abort();
    }
  }

  private async sendStreamableRequest(
    method: string,
    params: Record<string, unknown>,
    modern: boolean,
    signal: AbortSignal,
  ): Promise<Record<string, unknown>> {
    const id = this.nextId++;
    const payload = JSON.stringify({
      jsonrpc: '2.0',
      id,
      method,
      params: modern ? modernRequestParams(params) : params,
    });

    const protocolHeaders = {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      ...(modern ? { 'MCP-Protocol-Version': MODERN_PROTOCOL_VERSION, 'Mcp-Method': method } : {}),
    };
    const headers = new Headers(mergeHeaders(this.options.headers, {
      ...protocolHeaders,
      ...(!modern && this.sessionId ? { 'Mcp-Session-Id': this.sessionId } : {}),
      ...(!modern && this.negotiatedProtocolVersion ? { 'MCP-Protocol-Version': this.negotiatedProtocolVersion } : {}),
    }));
    if (modern) headers.delete('Mcp-Session-Id');

    const res = await this.fetchWithPolicy(this.url, {
      method: 'POST',
      headers,
      body: payload,
      signal,
    }, false, protocolHeaders);

    this.assertContentLength(res);

    if (res.status === 401 || res.status === 403) {
      throw new HttpStatusError(
        res.status,
        `Authentication failed (HTTP ${res.status}) for "${this.url.toString()}". Pass credentials via --header "Authorization: Bearer <token>".`,
      );
    }

    if (!res.ok) {
      const raw = await this.readResponseText(res);
      if (modern) {
        let rpcError: JsonRpcResponse['error'];
        try {
          rpcError = validateJsonRpcResponse(JSON.parse(raw), id).error;
        } catch {
          // Older servers and intermediaries can return plain HTTP errors.
        }
        if (rpcError) throw new McpRpcError(rpcError, method, res.status);
      }
      throw new HttpStatusError(
        res.status,
        `HTTP ${res.status} ${res.statusText} on ${method}`,
      );
    }

    const contentType = (res.headers.get('content-type') ?? '').toLowerCase();
    const sessionHeader = res.headers.get('mcp-session-id');
    if (!modern && method === 'initialize' && sessionHeader && (!res.url || new URL(res.url).origin === this.url.origin)) {
      this.sessionId = sessionHeader;
    }

    if (contentType.includes('text/event-stream')) {
      return this.readStreamableSseResponse(res, id, method, modern);
    }

    const rawBody = await this.readResponseText(res);
    if (!rawBody.trim()) {
      throw new UnexpectedContentError(`Empty HTTP ${res.status} response on ${method}`);
    }

    let messages: JsonRpcResponse[];
    try {
      messages = parseJsonRpcMessages(rawBody, id, !modern);
    } catch (err) {
      throw new Error(
        `Invalid JSON-RPC response (${contentType || 'unknown content-type'}) on ${method}: ${err instanceof Error ? err.message : String(err)}`,
      );
    }

    const match = messages.find((m) => m.id === id);
    if (!match) {
      throw new UnexpectedContentError(`JSON response missing matching JSON-RPC id ${id} for ${method}`);
    }
    if (match.error) {
      throw new McpRpcError(match.error, method);
    }
    return match.result ?? {};
  }

  private async readStreamableSseResponse(
    res: Response,
    expectedId: number,
    method: string,
    modern: boolean,
  ): Promise<Record<string, unknown>> {
    if (!res.body) {
      throw new UnexpectedContentError(`Empty SSE body on ${method}`);
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    const parser = new SseStreamParser(this.maxMessageBytes);
    const inspectEvents = (events: SseEvent[]): Record<string, unknown> | null => {
      for (const ev of events) {
        if (ev.event === 'endpoint') {
          throw new LegacyEndpointEventError('Received legacy SSE endpoint event on POST');
        }
        let messages: JsonRpcResponse[];
        try {
          messages = parseJsonRpcMessages(ev.data, expectedId, !modern);
        } catch (err) {
          throw new UnexpectedContentError(
            `Invalid JSON-RPC SSE response on ${method}: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
        const match = messages.find((m) => m.id === expectedId);
        if (match) {
          if (match.error) throw new McpRpcError(match.error, method);
          return match.result ?? {};
        }
      }
      return null;
    };

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          const finalResult = inspectEvents(parser.flush());
          if (finalResult) return finalResult;
          break;
        }
        const text = decoder.decode(value, { stream: true });
        const result = inspectEvents(parser.push(text));
        if (result) return result;
      }
      throw new UnexpectedContentError(
        `SSE response for "${method}" ended without matching JSON-RPC id ${expectedId}`,
      );
    } finally {
      void reader.cancel().catch(() => {});
    }
  }

  private async streamableNotify(
    method: string,
    params: Record<string, unknown>,
  ): Promise<void> {
    const headers = mergeHeaders(this.options.headers, {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      ...(this.sessionId ? { 'Mcp-Session-Id': this.sessionId } : {}),
      ...(this.negotiatedProtocolVersion
        ? { 'MCP-Protocol-Version': this.negotiatedProtocolVersion }
        : {}),
    });

    try {
      await this.fetchWithTimeout(this.url.toString(), {
        method: 'POST',
        headers,
        body: JSON.stringify({
          jsonrpc: '2.0',
          method,
          params,
        }),
      });
    } catch {
      // Best-effort notification
    }
  }

  private async legacySseRequest(
    method: string,
    params: Record<string, unknown>,
  ): Promise<Record<string, unknown>> {
    if (!this.messageEndpoint) {
      throw new Error(`Cannot send "${method}": legacy SSE message endpoint is not initialized`);
    }

    const id = this.nextId++;
    const payload = JSON.stringify({
      jsonrpc: '2.0',
      id,
      method,
      params,
    });

    const responsePromise = new Promise<Record<string, unknown>>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`MCP request "${method}" timed out after ${this.timeoutMs}ms`));
      }, this.timeoutMs);
      this.pending.set(id, { resolve, reject, timer, method });
    });

    try {
      const res = await this.fetchWithTimeout(this.messageEndpoint, {
        method: 'POST',
        headers: mergeHeaders(this.options.headers, {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
        }),
        body: payload,
      });

      this.assertContentLength(res);

      if (!res.ok) {
        const bodyText = (await this.readResponseText(res)).slice(0, 200).trim();
        throw new HttpStatusError(
          res.status,
          `HTTP ${res.status} ${res.statusText} posting "${method}" to ${this.messageEndpoint}${
            bodyText ? `: ${bodyText}` : ''
          }`,
        );
      }

      // Some servers respond inline on POST instead of over the SSE channel
      const contentType = (res.headers.get('content-type') ?? '').toLowerCase();
      if (contentType.includes('application/json')) {
        const bodyText = await this.readResponseText(res);
        if (bodyText.trim()) {
          this.handleSseJsonPayload(bodyText);
        }
      }
    } catch (err) {
      const req = this.pending.get(id);
      if (req) {
        clearTimeout(req.timer);
        this.pending.delete(id);
        req.reject(err instanceof Error ? err : new Error(String(err)));
      }
    }

    return responsePromise;
  }

  private async legacySseNotify(
    method: string,
    params: Record<string, unknown>,
  ): Promise<void> {
    if (!this.messageEndpoint) return;
    try {
      await this.fetchWithTimeout(this.messageEndpoint, {
        method: 'POST',
        headers: mergeHeaders(this.options.headers, {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
        }),
        body: JSON.stringify({
          jsonrpc: '2.0',
          method,
          params,
        }),
      });
    } catch {
      // Best-effort notification
    }
  }

  private async fetchWithTimeout(targetUrl: string, init: RequestInit): Promise<Response> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      return await this.fetchWithPolicy(new URL(targetUrl), { ...init, signal: controller.signal },
        this.activeTransport === 'sse');
    } catch (err) {
      if (controller.signal.aborted) {
        throw new Error(`MCP HTTP request timed out after ${this.timeoutMs}ms`);
      }
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }

  private async fetchWithPolicy(start: URL, init: RequestInit, sameOriginOnly: boolean, postHeaders?: Record<string, string>): Promise<Response> {
    let url = start;
    let request = { ...init, redirect: 'manual' as const };
    for (let redirects = 0; ; redirects++) {
      request.signal?.throwIfAborted();
      await this.assertSafeDestination(url, request.signal);
      request.signal?.throwIfAborted();
      const response = await fetch(url, request);
      if (!REDIRECT_STATUSES.has(response.status)) return response;
      const location = response.headers.get('location');
      await response.body?.cancel().catch(() => {});
      if (this.options.allowRedirects !== true) {
        throw new Error('HTTP redirects are disabled for MCP probes; use --allow-redirects or allowRedirects for trusted endpoints');
      }
      if (!location) throw new Error('HTTP redirect is missing a destination');
      if (redirects >= 4) throw new Error('HTTP redirect limit exceeded for MCP probe');
      let next: URL;
      try {
        next = new URL(location, url);
      } catch {
        throw new Error('Invalid HTTP redirect destination');
      }
      if (next.origin !== url.origin) {
        if (sameOriginOnly) throw new Error('Cross-origin redirects are blocked for legacy SSE and session cleanup');
        // All caller headers are potentially sensitive, including nonstandard names.
        request.headers = request.method === 'POST' && postHeaders ? postHeaders : {
          Accept: 'application/json, text/event-stream',
          ...(request.body != null ? { 'Content-Type': 'application/json' } : {}),
        };
      }
      if ((response.status === 303 && request.method !== 'HEAD') ||
          ((response.status === 301 || response.status === 302) && request.method === 'POST')) {
        const headers = new Headers(request.headers);
        for (const name of ['content-encoding', 'content-language', 'content-length', 'content-location', 'content-type', 'mcp-method', 'mcp-protocol-version']) headers.delete(name);
        request = { ...request, headers, method: 'GET', body: undefined };
      }
      url = next;
    }
  }

  private async assertSafeDestination(url: URL, signal?: AbortSignal | null): Promise<void> {
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      throw new Error('MCP probes require an HTTP or HTTPS destination');
    }
    if (url.username || url.password) throw new Error('MCP probe URLs must not contain credentials');
    const host = url.hostname.replace(/^\[|\]$/g, '');
    const hostLabel = host.toLowerCase().replace(/\.$/, '');
    const allowUnsafe = this.options.allowUnsafeDestinations === true;
    const blockPrivate = this.options.blockPrivateDestinations === true;
    const blockedMessage = 'Blocked loopback, link-local, or cloud-metadata MCP probe destination';
    const checkAddress = (address: string) => {
      const category = destinationClass(address);
      if (!allowUnsafe && category === 'blocked') throw new Error(blockedMessage);
      if (blockPrivate && category === 'private') throw new Error('Blocked private-network MCP probe destination');
    };
    if (!allowUnsafe && (METADATA_HOSTS.has(hostLabel) || hostLabel === 'localhost' || hostLabel.endsWith('.localhost'))) {
      throw new Error(blockedMessage);
    }
    if (isIP(host)) return checkAddress(host);
    if (allowUnsafe && !blockPrivate) return;
    const abortLookup = () => signal?.throwIfAborted();
    let onAbort: () => void = () => {};
    try {
      abortLookup();
      const stopped = new Promise<never>((_, reject) => {
        onAbort = () => reject(signal?.reason);
        signal?.addEventListener('abort', onAbort, { once: true });
      });
      const addresses = await Promise.race([lookup(host, { all: true, verbatim: true }), stopped]);
      if (addresses.length === 0) throw new Error('Could not resolve MCP probe destination');
      for (const { address } of addresses) checkAddress(address);
    } finally {
      signal?.removeEventListener('abort', onAbort);
    }
  }

  private assertContentLength(res: Response): void {
    const raw = res.headers.get('content-length');
    if (raw === null) return;
    if (!/^\d+$/.test(raw) || !Number.isSafeInteger(Number(raw))) {
      throw new UnexpectedContentError('Invalid HTTP Content-Length header');
    }
    if (Number(raw) > this.maxMessageBytes) {
      throw new UnexpectedContentError(`HTTP response exceeds configured limit of ${this.maxMessageBytes} bytes`);
    }
  }

  private async readResponseText(res: Response): Promise<string> {
    this.assertContentLength(res);
    if (!res.body) return '';
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > this.maxMessageBytes) {
        await reader.cancel().catch(() => {});
        throw new UnexpectedContentError(`HTTP response exceeds configured limit of ${this.maxMessageBytes} bytes`);
      }
      chunks.push(value);
    }
    const bytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return new TextDecoder().decode(bytes);
  }
}

/**
 * Connects to a remote MCP server over Streamable HTTP or legacy HTTP+SSE,
 * collects tools/resources/prompts, and cleanly closes the session.
 */
export async function inspectHttpServer(
  options: HttpInspectOptions,
): Promise<McpInspectionSnapshot> {
  const client = new McpHttpClient(options);
  return collectServerSnapshot(
    client,
    options.url,
    options.transport === 'sse' ? 'sse' : 'streamable-http',
    options,
  );
}
