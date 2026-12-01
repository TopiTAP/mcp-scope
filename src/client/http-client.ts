import type {
  McpInspectionSnapshot,
  McpPrompt,
  McpResource,
  McpServerInfo,
  McpTool,
  McpTransport,
} from '../types.js';
import { TOOL_VERSION } from '../version.js';
import {
  DEFAULT_PROTOCOL_VERSION,
  DEFAULT_TIMEOUT_MS,
  collectServerSnapshot,
  paginatedRequest,
  parseServerInfo,
  type JsonRpcResponse,
} from './common.js';

export type HttpTransportMode = 'auto' | 'streamable-http' | 'sse';

export interface HttpInspectOptions {
  url: string;
  headers?: Record<string, string>;
  transport?: HttpTransportMode;
  timeoutMs?: number;
  protocolVersion?: string;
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

const STREAMABLE_FALLBACK_STATUSES = new Set([400, 404, 405, 406, 501]);

/**
 * Incremental Server-Sent Events (SSE) parser supporting LF, CRLF, multi-line data,
 * event names, IDs, and comment lines across arbitrary chunk boundaries.
 */
export class SseStreamParser {
  private buffer = '';
  private eventName: string | undefined;
  private eventId: string | undefined;
  private dataLines: string[] = [];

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

      if (lineEnd === -1) break;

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

function parseJsonRpcMessages(raw: string): JsonRpcResponse[] {
  const parsed = JSON.parse(raw) as unknown;
  if (Array.isArray(parsed)) {
    return parsed.filter((item): item is JsonRpcResponse => Boolean(item && typeof item === 'object'));
  }
  if (parsed && typeof parsed === 'object') {
    return [parsed as JsonRpcResponse];
  }
  return [];
}

function extractResponseError(msg: JsonRpcResponse, method: string): Error {
  const err = new Error(
    `MCP error (${msg.error!.code}) on ${method}: ${msg.error!.message}`,
  );
  (err as Error & { code?: number }).code = msg.error!.code;
  return err;
}

export class McpHttpClient {
  private readonly url: URL;
  private readonly timeoutMs: number;
  private readonly protocolVersion: string;
  private nextId = 1;
  private activeTransport: 'streamable-http' | 'sse' | null = null;
  private sessionId: string | undefined;
  private negotiatedProtocolVersion: string | undefined;
  private messageEndpoint: string | undefined;
  private sseAbortController: AbortController | null = null;
  private pending = new Map<number, PendingRequest>();
  private closed = false;

  constructor(private readonly options: HttpInspectOptions) {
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
    this.url = parsedUrl;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.protocolVersion = options.protocolVersion ?? DEFAULT_PROTOCOL_VERSION;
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
      if (err instanceof HttpStatusError) {
        if (err.status === 401 || err.status === 403) {
          throw err;
        }
        if (!STREAMABLE_FALLBACK_STATUSES.has(err.status)) {
          throw err;
        }
      } else if (!(err instanceof UnexpectedContentError)) {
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
    return paginatedRequest<McpTool>((m, p) => this.request(m, p), 'tools/list', 'tools');
  }

  async listResources(): Promise<McpResource[]> {
    return paginatedRequest<McpResource>((m, p) => this.request(m, p), 'resources/list', 'resources');
  }

  async listPrompts(): Promise<McpPrompt[]> {
    return paginatedRequest<McpPrompt>((m, p) => this.request(m, p), 'prompts/list', 'prompts');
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
        await fetch(this.url, {
          method: 'DELETE',
          headers: mergeHeaders(this.options.headers, {
            'Mcp-Session-Id': this.sessionId,
            ...(this.negotiatedProtocolVersion
              ? { 'MCP-Protocol-Version': this.negotiatedProtocolVersion }
              : {}),
          }),
          signal: controller.signal,
        });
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
    const initResult = await this.streamableRequest('initialize', {
      protocolVersion: this.protocolVersion,
      capabilities: {},
      clientInfo: {
        name: 'mcp-scope',
        version: TOOL_VERSION,
      },
    });

    this.activeTransport = 'streamable-http';
    const parsed = parseServerInfo(initResult);
    this.negotiatedProtocolVersion = parsed.serverInfo?.protocolVersion ?? this.protocolVersion;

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
      res = await fetch(this.url, {
        method: 'GET',
        headers: mergeHeaders(this.options.headers, {
          Accept: 'text/event-stream',
          'Cache-Control': 'no-cache',
        }),
        signal: this.sseAbortController.signal,
      });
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
      const parser = new SseStreamParser();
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
            const resolvedUrl = new URL(target, this.url).toString();
            if (!endpointResolved) {
              endpointResolved = true;
              resolve(resolvedUrl);
            }
          } catch {
            failAll(new Error(`Invalid SSE endpoint URL received: "${target}"`));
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

    const initResult = await this.legacySseRequest('initialize', {
      protocolVersion: this.protocolVersion,
      capabilities: {},
      clientInfo: {
        name: 'mcp-scope',
        version: TOOL_VERSION,
      },
    });

    const parsed = parseServerInfo(initResult);
    this.negotiatedProtocolVersion = parsed.serverInfo?.protocolVersion ?? this.protocolVersion;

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
        req.reject(extractResponseError(msg, req.method));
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
    return this.streamableRequest(method, params);
  }

  private async streamableRequest(
    method: string,
    params: Record<string, unknown>,
  ): Promise<Record<string, unknown>> {
    const id = this.nextId++;
    const payload = JSON.stringify({
      jsonrpc: '2.0',
      id,
      method,
      params,
    });

    const headers = mergeHeaders(this.options.headers, {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      ...(this.sessionId ? { 'Mcp-Session-Id': this.sessionId } : {}),
      ...(this.negotiatedProtocolVersion
        ? { 'MCP-Protocol-Version': this.negotiatedProtocolVersion }
        : {}),
    });

    const res = await this.fetchWithTimeout(this.url.toString(), {
      method: 'POST',
      headers,
      body: payload,
    });

    const sessionHeader = res.headers.get('mcp-session-id');
    if (sessionHeader) {
      this.sessionId = sessionHeader;
    }

    if (res.status === 401 || res.status === 403) {
      throw new HttpStatusError(
        res.status,
        `Authentication failed (HTTP ${res.status}) for "${this.url.toString()}". Pass credentials via --header "Authorization: Bearer <token>".`,
      );
    }

    if (!res.ok) {
      const bodyPreview = (await res.text().catch(() => '')).slice(0, 200).trim();
      throw new HttpStatusError(
        res.status,
        `HTTP ${res.status} ${res.statusText} on ${method}${bodyPreview ? `: ${bodyPreview}` : ''}`,
      );
    }

    const contentType = (res.headers.get('content-type') ?? '').toLowerCase();

    if (contentType.includes('text/event-stream')) {
      return this.readStreamableSseResponse(res, id, method);
    }

    const rawBody = await res.text();
    if (!rawBody.trim()) {
      throw new UnexpectedContentError(`Empty HTTP ${res.status} response on ${method}`);
    }

    let messages: JsonRpcResponse[];
    try {
      messages = parseJsonRpcMessages(rawBody);
    } catch {
      throw new UnexpectedContentError(
        `Non-JSON response (${contentType || 'unknown content-type'}) on ${method}`,
      );
    }

    const match = messages.find((m) => m.id === id) ?? messages[0];
    if (!match) {
      throw new UnexpectedContentError(`JSON response missing JSON-RPC payload for ${method}`);
    }
    if (match.error) {
      throw extractResponseError(match, method);
    }
    return match.result ?? {};
  }

  private async readStreamableSseResponse(
    res: Response,
    expectedId: number,
    method: string,
  ): Promise<Record<string, unknown>> {
    if (!res.body) {
      throw new UnexpectedContentError(`Empty SSE body on ${method}`);
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    const parser = new SseStreamParser();
    const timeoutController = new AbortController();
    const timer = setTimeout(() => timeoutController.abort(), this.timeoutMs);

    const onAbort = () => {
      reader.cancel().catch(() => {});
    };
    timeoutController.signal.addEventListener('abort', onAbort, { once: true });

    const inspectEvents = async (events: SseEvent[]): Promise<Record<string, unknown> | null> => {
      for (const ev of events) {
        if (ev.event === 'endpoint') {
          throw new UnexpectedContentError('Received legacy SSE endpoint event on POST');
        }
        let messages: JsonRpcResponse[];
        try {
          messages = parseJsonRpcMessages(ev.data);
        } catch {
          continue;
        }
        const match = messages.find((m) => m.id === expectedId);
        if (match) {
          await reader.cancel().catch(() => {});
          if (match.error) throw extractResponseError(match, method);
          return match.result ?? {};
        }
      }
      return null;
    };

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          const finalResult = await inspectEvents(parser.flush());
          if (finalResult) return finalResult;
          break;
        }
        const text = decoder.decode(value, { stream: true });
        const result = await inspectEvents(parser.push(text));
        if (result) return result;
      }
      if (timeoutController.signal.aborted) {
        throw new Error(`MCP request "${method}" timed out after ${this.timeoutMs}ms`);
      }
      throw new UnexpectedContentError(
        `SSE response for "${method}" ended without matching JSON-RPC id ${expectedId}`,
      );
    } finally {
      clearTimeout(timer);
      timeoutController.signal.removeEventListener('abort', onAbort);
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

      if (!res.ok) {
        const bodyText = (await res.text().catch(() => '')).slice(0, 200).trim();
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
        const bodyText = await res.text();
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
      return await fetch(targetUrl, {
        ...init,
        signal: controller.signal,
      });
    } catch (err) {
      if (controller.signal.aborted) {
        throw new Error(`HTTP request to "${targetUrl}" timed out after ${this.timeoutMs}ms`);
      }
      throw new Error(
        `Network error connecting to "${targetUrl}": ${err instanceof Error ? err.message : String(err)}`,
      );
    } finally {
      clearTimeout(timer);
    }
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
  );
}
