import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import type {
  McpInspectionSnapshot,
  McpPrompt,
  McpResource,
  McpServerInfo,
  McpTool,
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

export interface StdioInspectOptions {
  command: string;
  args?: string[];
  env?: Record<string, string>;
  cwd?: string;
  timeoutMs?: number;
  protocolVersion?: string;
}

interface PendingRequest {
  resolve: (value: Record<string, unknown>) => void;
  reject: (err: Error) => void;
  timer: NodeJS.Timeout;
  method: string;
}

export class McpStdioClient {
  private proc: ChildProcessWithoutNullStreams | null = null;
  private nextId = 1;
  private pending = new Map<number, PendingRequest>();
  private buffer = Buffer.alloc(0);
  private stderrChunks: string[] = [];
  private closed = false;
  private readonly timeoutMs: number;

  constructor(private readonly options: StdioInspectOptions) {
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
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
      if (this.stderrChunks.length < 200) {
        this.stderrChunks.push(chunk.toString('utf8'));
      }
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

    const initResult = await Promise.race([
      spawnErrorPromise,
      this.request('initialize', {
        protocolVersion: this.options.protocolVersion ?? DEFAULT_PROTOCOL_VERSION,
        capabilities: {},
        clientInfo: {
          name: 'mcp-scope',
          version: TOOL_VERSION,
        },
      }),
    ]);

    this.notify('notifications/initialized', {});

    return parseServerInfo(initResult);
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
    return this.stderrChunks.join('');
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
      const killTimer = setTimeout(() => {
        try {
          proc.kill('SIGKILL');
        } catch {
          // ignore
        }
        resolve();
      }, 1000);

      proc.once('exit', () => {
        clearTimeout(killTimer);
        resolve();
      });

      try {
        proc.kill();
      } catch {
        clearTimeout(killTimer);
        resolve();
      }
    });
  }

  private async paginatedList<T>(method: string, field: string): Promise<T[]> {
    return paginatedRequest<T>((m, p) => this.request(m, p), method, field);
  }

  private request(method: string, params: Record<string, unknown>): Promise<Record<string, unknown>> {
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
        reject(new Error(`MCP request "${method}" timed out after ${this.timeoutMs}ms`));
      }, this.timeoutMs);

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
    this.drainBuffer();
  }

  private drainBuffer(): void {
    while (this.buffer.length > 0) {
      // Support Content-Length LSP-style framing if a server uses it
      const preview = this.buffer.subarray(0, Math.min(this.buffer.length, 32)).toString('ascii');
      if (/^Content-Length:\s*\d+/i.test(preview)) {
        const headerEnd = this.buffer.indexOf('\r\n\r\n');
        if (headerEnd === -1) return;
        const headerStr = this.buffer.subarray(0, headerEnd).toString('ascii');
        const match = /Content-Length:\s*(\d+)/i.exec(headerStr);
        if (!match?.[1]) {
          this.buffer = this.buffer.subarray(headerEnd + 4);
          continue;
        }
        const contentLength = Number.parseInt(match[1], 10);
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
      if (newlineIdx === -1) return;

      const line = this.buffer.subarray(0, newlineIdx).toString('utf8').trim();
      this.buffer = this.buffer.subarray(newlineIdx + 1);
      if (!line) continue;

      this.handleMessage(line);
    }
  }

  private handleMessage(raw: string): void {
    let parsed: JsonRpcResponse;
    try {
      parsed = JSON.parse(raw) as JsonRpcResponse;
    } catch {
      // Ignore non-JSON stdout noise (some servers mistakenly log banners to stdout)
      return;
    }

    if (typeof parsed.id !== 'number') {
      return;
    }

    const req = this.pending.get(parsed.id);
    if (!req) return;

    this.pending.delete(parsed.id);
    clearTimeout(req.timer);

    if (parsed.error) {
      const err = new Error(
        `MCP error (${parsed.error.code}) on ${req.method}: ${parsed.error.message}`,
      );
      (err as Error & { code?: number }).code = parsed.error.code;
      req.reject(err);
      return;
    }

    req.resolve(parsed.result ?? {});
  }
}

/**
 * Spawns an MCP server over stdio, performs the MCP handshake, collects tools/resources/prompts,
 * and cleanly shuts down the process.
 */
export async function inspectStdioServer(
  options: StdioInspectOptions,
): Promise<McpInspectionSnapshot> {
  const client = new McpStdioClient(options);
  const sourceLabel = [options.command, ...(options.args ?? [])].join(' ');
  return collectServerSnapshot(client, sourceLabel, 'stdio');
}
