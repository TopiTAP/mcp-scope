import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import type {
  McpInspectionSnapshot,
  McpPrompt,
  McpResource,
  McpServerInfo,
  McpTool,
} from '../types.js';
import { redactSensitiveText } from '../redaction.js';
import {
  DEFAULT_TIMEOUT_MS,
  DEFAULT_MAX_MESSAGE_BYTES,
  MODERN_PROTOCOL_VERSION,
  McpRpcError,
  checkRequestedVersion,
  collectServerSnapshot,
  isLegacyVersion,
  isModernProtocolError,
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

export interface StdioInspectOptions {
  command: string;
  args?: string[];
  env?: Record<string, string>;
  cwd?: string;
  timeoutMs?: number;
  protocolVersion?: string;
  maxMessageBytes?: number;
  maxPages?: number;
  maxItems?: number;
}

interface PendingRequest {
  resolve: (value: Record<string, unknown>) => void;
  reject: (err: Error) => void;
  timer: NodeJS.Timeout;
  method: string;
}

class RequestTimeoutError extends Error {}

export class McpStdioClient {
  private proc: ChildProcessWithoutNullStreams | null = null;
  private nextId = 1;
  private pending = new Map<number, PendingRequest>();
  private cancelledIds = new Set<number>();
  private modern = false;
  private buffer = Buffer.alloc(0);
  private stderrTail = Buffer.alloc(0);
  private closed = false;
  private readonly timeoutMs: number;
  private readonly maxMessageBytes: number;
  private readonly incompleteReasons: string[] = [];

  constructor(private readonly options: StdioInspectOptions) {
    checkRequestedVersion(options.protocolVersion);
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.maxMessageBytes = options.maxMessageBytes ?? DEFAULT_MAX_MESSAGE_BYTES;
    if (!Number.isSafeInteger(this.maxMessageBytes) || this.maxMessageBytes < 1024) {
      throw new Error('maxMessageBytes must be a safe integer of at least 1024 bytes');
    }
  }

  async connect(): Promise<{
    serverInfo?: McpServerInfo;
    capabilities?: Record<string, unknown>;
  }> {
    const mergedEnv = {
      ...process.env,
      ...(this.options.env ?? {}),
    };

    const isWindowsCmd =
      process.platform === 'win32' &&
      /\.(cmd|bat)$/i.test(this.options.command);

    this.proc = spawn(this.options.command, this.options.args ?? [], {
      cwd: this.options.cwd ?? process.cwd(),
      env: mergedEnv,
      stdio: ['pipe', 'pipe', 'pipe'],
      shell: isWindowsCmd,
      windowsHide: true,
    });

    const spawnErrorPromise = new Promise<never>((_, reject) => {
      this.proc!.once('error', (err) => {
        reject(new Error(`Failed to spawn MCP server "${this.options.command}": ${err.message}`));
      });
    });

    this.proc.stdout.on('data', (chunk: Buffer) => this.handleStdoutData(chunk));
    this.proc.stderr.on('data', (chunk: Buffer) => {
      const combined = Buffer.concat([this.stderrTail, chunk]);
      this.stderrTail = combined.subarray(Math.max(0, combined.length - 4096));
    });

    this.proc.once('exit', (code, signal) => {
      this.closed = true;
      const stderrSummary = this.getStderr().trim();
      const reason = `MCP server exited prematurely (code=${code ?? 'null'}, signal=${signal ?? 'null'})${
        stderrSummary ? `\nstderr: ${stderrSummary.slice(0, 500)}` : ''
      }`;
      for (const req of this.pending.values()) {
        clearTimeout(req.timer);
        req.reject(new Error(reason));
      }
      this.pending.clear();
    });

    return Promise.race([spawnErrorPromise, this.negotiate()]);
  }

  private async negotiate() {
    const requested = this.options.protocolVersion;
    if (!isLegacyVersion(requested)) {
      let discovery: Record<string, unknown> | undefined;
      try {
        const timeout = requested === MODERN_PROTOCOL_VERSION ? this.timeoutMs : Math.min(this.timeoutMs, 2_000);
        discovery = await this.request('server/discover', modernRequestParams({}), timeout, true);
      } catch (err) {
        if (isModernProtocolError(err)) throw modernDiscoveryError(err);
        if (requested === MODERN_PROTOCOL_VERSION || !(err instanceof McpRpcError || err instanceof RequestTimeoutError)) throw err;
      }
      if (discovery) {
        const connection = parseDiscovery(discovery);
        this.modern = true;
        return connection;
      }
    }

    const initResult = await this.request('initialize', legacyInitializeParams(requested));
    const connection = parseLegacyInitialize(initResult);
    this.notify('notifications/initialized', {});
    return connection;
  }

  async listTools(): Promise<McpTool[]> {
    return this.paginatedList<McpTool>('tools/list', 'tools');
  }

  async listResources(): Promise<McpResource[]> {
    return this.paginatedList<McpResource>('resources/list', 'resources');
  }

  async listPrompts(): Promise<McpPrompt[]> {
    return this.paginatedList<McpPrompt>('prompts/list', 'prompts');
  }

  getStderr(): string {
    return redactSensitiveText(this.stderrTail.toString('utf8'));
  }

  getIncompleteReasons(): string[] { return [...this.incompleteReasons]; }
  setPaginationLimits(options: { maxPages?: number; maxItems?: number }): void {
    (this.options as { maxPages?: number; maxItems?: number }).maxPages = options.maxPages;
    (this.options as { maxPages?: number; maxItems?: number }).maxItems = options.maxItems;
  }

  async close(): Promise<void> {
    if (!this.proc) return;
    const proc = this.proc;
    this.proc = null;

    for (const req of this.pending.values()) {
      clearTimeout(req.timer);
      req.reject(new Error('MCP client closed'));
    }
    this.pending.clear();

    if (this.closed || proc.exitCode !== null) {
      return;
    }

    try {
      proc.stdin.end();
    } catch {
      // ignore closed stdin
    }

    await new Promise<void>((resolve) => {
      let settled = false;
      const finish = () => {
        if (settled) return;
        settled = true;
        clearTimeout(graceTimer);
        clearTimeout(forceTimer);
        resolve();
      };
      const graceTimer = setTimeout(() => {
        if (proc.exitCode !== null || proc.signalCode !== null) return finish();
        try { proc.kill('SIGTERM'); } catch { return finish(); }
        forceTimer = setTimeout(() => {
          if (proc.exitCode !== null || proc.signalCode !== null) return finish();
          try { proc.kill('SIGKILL'); } catch { /* process may already have exited */ }
          finish();
        }, 500);
      }, 1000);
      let forceTimer: NodeJS.Timeout;
      proc.once('exit', finish);
      proc.once('close', finish);
      if (proc.exitCode !== null || proc.signalCode !== null) finish();
    });
  }

  private async paginatedList<T>(method: string, field: string): Promise<T[]> {
    const result = await paginatedRequest<T>(async (m, p) => {
      const result = await this.request(m, this.modern ? modernRequestParams(p) : p, this.timeoutMs, this.modern);
      if (this.modern) validateModernResult(result, m);
      return result;
    }, method, field, { maxPages: this.options.maxPages, maxItems: this.options.maxItems });
    if (result.incompleteReason) this.incompleteReasons.push(result.incompleteReason);
    return result.items;
  }

  private request(method: string, params: Record<string, unknown>, timeoutMs = this.timeoutMs, cancelOnTimeout = false): Promise<Record<string, unknown>> {
    if (!this.proc || this.closed) {
      return Promise.reject(new Error(`Cannot send "${method}": MCP server process is not running`));
    }

    const id = this.nextId++;
    const payload = JSON.stringify({
      jsonrpc: '2.0',
      id,
      method,
      params,
    });

    return new Promise<Record<string, unknown>>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        if (cancelOnTimeout) {
          // Keep a bounded record so late probe replies cannot fail the legacy handshake.
          if (this.cancelledIds.size >= 64) this.cancelledIds.delete(this.cancelledIds.values().next().value!);
          this.cancelledIds.add(id);
          this.notify('notifications/cancelled', { requestId: id, reason: 'Request timed out' });
        }
        reject(new RequestTimeoutError(`MCP request "${method}" timed out after ${timeoutMs}ms`));
      }, timeoutMs);

      this.pending.set(id, { resolve, reject, timer, method });
      try {
        this.proc!.stdin.write(`${payload}\n`, 'utf8');
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  private notify(method: string, params: Record<string, unknown>): void {
    if (!this.proc || this.closed) return;
    const payload = JSON.stringify({
      jsonrpc: '2.0',
      method,
      params,
    });
    try {
      this.proc.stdin.write(`${payload}\n`, 'utf8');
    } catch {
      // ignore notification errors on closing pipes
    }
  }

  private handleStdoutData(chunk: Buffer): void {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    if (this.buffer.length > this.maxMessageBytes + 8192 && this.buffer.indexOf(0x0a) === -1 && this.buffer.indexOf('\r\n\r\n') === -1) {
      this.failPending(`MCP stdio frame exceeds configured limit of ${this.maxMessageBytes} bytes`);
      this.buffer = Buffer.alloc(0);
      return;
    }
    this.drainBuffer();
  }

  private drainBuffer(): void {
    while (this.buffer.length > 0) {
      // Support Content-Length LSP-style framing if a server uses it
      const preview = this.buffer.subarray(0, Math.min(this.buffer.length, 32)).toString('ascii');
      if (/^Content-Length:\s*\d+/i.test(preview)) {
        const headerEnd = this.buffer.indexOf('\r\n\r\n');
        if (headerEnd === -1) {
          if (this.buffer.length > 8192) {
            this.failPending('MCP stdio framing headers exceed 8192 bytes');
            this.buffer = Buffer.alloc(0);
          }
          return;
        }
        const headerStr = this.buffer.subarray(0, headerEnd).toString('ascii');
        const match = /Content-Length:\s*(\d+)/i.exec(headerStr);
        if (!match?.[1] || !Number.isSafeInteger(Number(match[1]))) {
          this.failPending('Invalid MCP stdio Content-Length header');
          this.buffer = Buffer.alloc(0);
          return;
        }
        const contentLength = Number.parseInt(match[1], 10);
        if (contentLength > this.maxMessageBytes) {
          this.failPending(`MCP stdio frame exceeds configured limit of ${this.maxMessageBytes} bytes`);
          this.buffer = Buffer.alloc(0);
          return;
        }
        const messageStart = headerEnd + 4;
        const messageEnd = messageStart + contentLength;
        if (this.buffer.length < messageEnd) return;

        const rawJson = this.buffer.subarray(messageStart, messageEnd).toString('utf8');
        this.buffer = this.buffer.subarray(messageEnd);
        this.handleMessage(rawJson);
        continue;
      }

      // Standard MCP stdio newline-delimited JSON (NDJSON)
      const newlineIdx = this.buffer.indexOf(0x0a);
      if (newlineIdx === -1) {
        if (this.buffer.length > this.maxMessageBytes) {
          this.failPending(`MCP stdio line exceeds configured limit of ${this.maxMessageBytes} bytes`);
          this.buffer = Buffer.alloc(0);
        }
        return;
      }
      if (newlineIdx > this.maxMessageBytes) {
        this.failPending(`MCP stdio line exceeds configured limit of ${this.maxMessageBytes} bytes`);
        this.buffer = this.buffer.subarray(newlineIdx + 1);
        continue;
      }

      const line = this.buffer.subarray(0, newlineIdx).toString('utf8').trim();
      this.buffer = this.buffer.subarray(newlineIdx + 1);
      if (!line) continue;

      this.handleMessage(line);
    }
  }

  private handleMessage(raw: string): void {
    let parsed: JsonRpcResponse & { id: number | string };
    try {
      const value = JSON.parse(raw) as unknown;
      if (
        value && typeof value === 'object' && !Array.isArray(value) &&
        (value as Record<string, unknown>).jsonrpc === '2.0' &&
        typeof (value as Record<string, unknown>).method === 'string' &&
        !Object.hasOwn(value, 'id')
      ) {
        return;
      }
      parsed = validateJsonRpcResponse(value);
    } catch (error) {
      this.failPending(`Invalid MCP stdio JSON-RPC response: ${error instanceof Error ? error.message : String(error)}`);
      return;
    }

    if (typeof parsed.id !== 'number') {
      this.failPending('Received a string JSON-RPC response id for a numeric stdio request');
      return;
    }
    if (this.cancelledIds.has(parsed.id)) return;
    const req = this.pending.get(parsed.id);
    if (!req) {
      this.failPending(`Received unmatched JSON-RPC response id ${parsed.id}`);
      return;
    }

    this.pending.delete(parsed.id);
    clearTimeout(req.timer);

    if (parsed.error) {
      req.reject(new McpRpcError(parsed.error, req.method));
      return;
    }

    req.resolve(parsed.result ?? {});
  }

  private failPending(message: string): void {
    const error = new Error(message);
    for (const req of this.pending.values()) {
      clearTimeout(req.timer);
      req.reject(error);
    }
    this.pending.clear();
  }
}

/**
 * Spawns an MCP server over stdio, selects the MCP protocol, collects tools/resources/prompts,
 * and cleanly shuts down the process.
 */
export async function inspectStdioServer(
  options: StdioInspectOptions,
): Promise<McpInspectionSnapshot> {
  const client = new McpStdioClient(options);
  const sourceLabel = [options.command, ...(options.args ?? [])].join(' ');
  return collectServerSnapshot(client, sourceLabel, 'stdio', options);
}
