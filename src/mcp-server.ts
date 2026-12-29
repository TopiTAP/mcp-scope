import {
  ALL_RULES,
  auditConfigFile,
  discoverMcpConfigPaths,
  inspectAndAuditHttp,
  inspectAndAuditStdio,
  runDoctor,
  scanManifestFile,
} from './index.js';
import { formatAuditReport, formatConfigReport, formatDoctorReport } from './reporters/index.js';
import type { McpTool } from './types.js';
import { TOOL_VERSION } from './version.js';
import { LEGACY_PROTOCOL_VERSIONS, MCP_META, MODERN_PROTOCOL_VERSION, isLegacyVersion, isRecord } from './client/common.js';
import { redactSensitiveText } from './redaction.js';

const SERVER_INFO = { name: 'mcp-scope', version: TOOL_VERSION };
const SERVER_CAPABILITIES = { tools: {} };
const CACHE_HINTS = { ttlMs: 0, cacheScope: 'public' };

const httpProbeProperties = {
  allowUnsafeDestinations: {
    type: 'boolean',
    description: 'Allow loopback, link-local, and known metadata HTTP targets.',
  },
  allowRedirects: {
    type: 'boolean',
    description: 'Allow HTTP redirects subject to destination checks.',
  },
  blockPrivateDestinations: {
    type: 'boolean',
    description: 'Block other private-network HTTP targets.',
  },
};

const MAX_TOOL_STRING_LENGTH = 4096;
const MAX_TOOL_ARGS = 256;
const MAX_TOOL_TOKEN_BUDGET = 10_000_000;

export function validateMcpToolArguments(name: string, args: Record<string, unknown>): string | undefined {
  const allowed: Record<string, Set<string>> = {
    audit_mcp_config: new Set(['configPath', 'live', 'allowExecution', 'allowUnsafeDestinations', 'allowRedirects', 'blockPrivateDestinations']),
    inspect_mcp_server: new Set(['url', 'command', 'args', 'allowExecution', 'maxTokens', 'allowUnsafeDestinations', 'allowRedirects', 'blockPrivateDestinations']),
    scan_mcp_manifest: new Set(['manifestPath', 'maxTokens']),
    list_mcp_scope_rules: new Set(),
    run_mcp_doctor: new Set(['live', 'allowExecution', 'allowUnsafeDestinations', 'allowRedirects', 'blockPrivateDestinations']),
  };
  const fields = allowed[name];
  if (!fields) return `Unknown tool: ${name}`;
  const unknown = Object.keys(args).find((key) => !fields.has(key));
  if (unknown) return `Unexpected argument: ${unknown}`;
  for (const key of ['configPath', 'manifestPath', 'url', 'command'] as const) {
    const value = args[key];
    if (value !== undefined && (typeof value !== 'string' || value.length === 0 || value.length > MAX_TOOL_STRING_LENGTH || value.includes('\0'))) return `${key} must be a non-empty string of at most ${MAX_TOOL_STRING_LENGTH} characters without NUL characters.`;
  }
  for (const key of ['live', 'allowExecution', 'allowUnsafeDestinations', 'allowRedirects', 'blockPrivateDestinations'] as const) {
    if (args[key] !== undefined && typeof args[key] !== 'boolean') return `${key} must be a boolean.`;
  }
  if (args.args !== undefined && (!Array.isArray(args.args) || args.args.length > MAX_TOOL_ARGS || args.args.some((value) => typeof value !== 'string' || value.length > MAX_TOOL_STRING_LENGTH || value.includes('\0')))) return `args must contain at most ${MAX_TOOL_ARGS} strings of at most ${MAX_TOOL_STRING_LENGTH} characters each.`;
  if (args.maxTokens !== undefined && (typeof args.maxTokens !== 'number' || !Number.isSafeInteger(args.maxTokens) || args.maxTokens < 0 || args.maxTokens > MAX_TOOL_TOKEN_BUDGET)) return `maxTokens must be a safe integer between 0 and ${MAX_TOOL_TOKEN_BUDGET}.`;
  if (name === 'scan_mcp_manifest' && typeof args.manifestPath !== 'string') return 'manifestPath is required.';
  if (name === 'inspect_mcp_server') {
    const hasUrl = typeof args.url === 'string' && args.url.trim().length > 0;
    const hasCommand = typeof args.command === 'string' && args.command.trim().length > 0;
    if (hasUrl === hasCommand) return 'Provide exactly one of "url" or "command".';
    if (hasUrl && args.args !== undefined) return 'args can only be supplied with command.';
    if (hasUrl && (!/^https?:\/\//i.test(args.url as string) || !URL.canParse(args.url as string))) return 'url must be a valid absolute http:// or https:// URL.';
  }
  return undefined;
}

function httpProbeOptions(args: Record<string, unknown>) {
  return {
    allowUnsafeDestinations: args.allowUnsafeDestinations === true,
    allowRedirects: args.allowRedirects === true,
    blockPrivateDestinations: args.blockPrivateDestinations === true,
  };
}

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: number | string | null;
  method: string;
  params?: Record<string, unknown>;
}

export const MCP_SCOPE_SERVER_TOOLS: McpTool[] = [
  {
    name: 'audit_mcp_config',
    title: 'Audit MCP Config',
    description:
      'Audit an MCP client config (Claude, Cursor, VS Code, Windsurf, Gemini CLI) for hardcoded secrets, unpinned npx packages, shell wrappers, and HTTP endpoints. Read-only unless live. Returns Markdown report with grade and findings. Example: audit_mcp_config with configPath "./.mcp.json".',
    inputSchema: {
      type: 'object',
      properties: {
        configPath: {
          type: 'string',
          minLength: 1,
          maxLength: MAX_TOOL_STRING_LENGTH,
          description: 'Config file path; omitted = auto-discover first local config.',
        },
        live: {
          type: 'boolean',
          description: 'Also contact enabled HTTP/SSE servers. Default false.',
        },
        allowExecution: {
          type: 'boolean',
          description: 'Allow the live audit to launch configured stdio commands. They run with caller permissions.',
        },
        ...httpProbeProperties,
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: 'inspect_mcp_server',
    title: 'Inspect MCP Server',
    description:
      'Inspect a live MCP server for token, schema, and security risks. HTTP contacts the supplied URL; stdio launches a command and requires allowExecution=true.',
    inputSchema: {
      type: 'object',
      properties: {
        url: {
          type: 'string',
          minLength: 1,
          maxLength: MAX_TOOL_STRING_LENGTH,
          description: 'HTTP(S) server URL. Use instead of command.',
        },
        command: {
          type: 'string',
          minLength: 1,
          maxLength: MAX_TOOL_STRING_LENGTH,
          description: 'Stdio executable. Use instead of url.',
        },
        args: {
          type: 'array',
          maxItems: MAX_TOOL_ARGS,
          items: { type: 'string', maxLength: MAX_TOOL_STRING_LENGTH },
          description: 'Stdio command arguments.',
        },
        allowExecution: {
          type: 'boolean',
          description: 'Required to launch a stdio command; runs with caller permissions.',
        },
        maxTokens: {
          type: 'integer',
          minimum: 0,
          maximum: MAX_TOOL_TOKEN_BUDGET,
          description: 'Total token budget, e.g. 3000; omitted = none.',
        },
        ...httpProbeProperties,
      },
      additionalProperties: false,
      allOf: [{ oneOf: [{ required: ['url'], not: { required: ['command'] } }, { required: ['command'], not: { required: ['url'] } }] }],
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
  },
  {
    name: 'scan_mcp_manifest',
    title: 'Scan MCP Manifest',
    description:
      'Audit an offline tools/list JSON manifest for token cost, schema quality, and security findings, without spawning a server. Read-only, no network. Returns Markdown report. Example: scan_mcp_manifest with manifestPath "./tools.json", maxTokens 3000.',
    inputSchema: {
      type: 'object',
      properties: {
        manifestPath: {
          type: 'string',
          minLength: 1,
          maxLength: MAX_TOOL_STRING_LENGTH,
          description: 'Path to tools/list JSON manifest, e.g. "./tools.json".',
        },
        maxTokens: {
          type: 'integer',
          minimum: 0,
          maximum: MAX_TOOL_TOKEN_BUDGET,
          description: 'Total token budget, e.g. 3000; omitted = none.',
        },
      },
      additionalProperties: false,
      required: ['manifestPath'],
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: 'list_mcp_scope_rules',
    title: 'List mcp-scope Rules',
    description:
      'List all built-in rules (security, schema, token, config) with ID, severity, and description, e.g. before configuring overrides. Read-only. Returns JSON array. Example: list_mcp_scope_rules with no arguments.',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: 'run_mcp_doctor',
    title: 'Run MCP Doctor',
    description:
      'Health-check local Node/npm/npx and audit discovered MCP configs. With live=true, contacts enabled HTTP/SSE servers; stdio commands require allowExecution=true and run with caller permissions. Returns Markdown report.',
    inputSchema: {
      type: 'object',
      properties: {
        live: {
          type: 'boolean',
          description: 'Also probe enabled servers live. Default false.',
        },
        allowExecution: {
          type: 'boolean',
          description: 'Allow live probes to launch configured stdio commands. Runs with caller permissions.',
        },
        ...httpProbeProperties,
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
];

async function handleToolCall(
  name: string,
  args: Record<string, unknown>,
): Promise<{ content: Array<{ type: 'text'; text: string }>; isError?: boolean }> {
  try {
    const validationError = validateMcpToolArguments(name, args);
    if (validationError) return { isError: true, content: [{ type: 'text', text: validationError }] };
    if (name === 'list_mcp_scope_rules') {
      return {
        content: [{ type: 'text', text: JSON.stringify(ALL_RULES, null, 2) }],
      };
    }

    if (name === 'run_mcp_doctor') {
      const live = Boolean(args.live);
      const report = await runDoctor({ live, allowExecution: args.allowExecution === true, ...httpProbeOptions(args) });
      return {
        content: [{ type: 'text', text: formatDoctorReport(report, 'markdown') }],
      };
    }

    if (name === 'scan_mcp_manifest') {
      const manifestPath = typeof args.manifestPath === 'string' ? args.manifestPath : '';
      if (!manifestPath) {
        return {
          isError: true,
          content: [{ type: 'text', text: 'Missing required argument: manifestPath' }],
        };
      }
      const maxTokens = typeof args.maxTokens === 'number' ? args.maxTokens : undefined;
      const report = scanManifestFile(manifestPath, { maxTokens });
      return {
        content: [{ type: 'text', text: formatAuditReport(report, 'markdown') }],
      };
    }

    if (name === 'audit_mcp_config') {
      let configPath = typeof args.configPath === 'string' ? args.configPath : undefined;
      if (!configPath) {
        const discovered = discoverMcpConfigPaths();
        if (discovered.length === 0) {
          return {
            isError: true,
            content: [{ type: 'text', text: 'No MCP config file found automatically in cwd or standard locations.' }],
          };
        }
        configPath = discovered[0]!;
      }
      const live = Boolean(args.live);
      const report = await auditConfigFile(configPath, {
        live,
        allowExecution: args.allowExecution === true,
        ...httpProbeOptions(args),
      });
      return {
        content: [{ type: 'text', text: formatConfigReport(report, 'markdown') }],
      };
    }

    if (name === 'inspect_mcp_server') {
      const maxTokens = typeof args.maxTokens === 'number' ? args.maxTokens : undefined;
      const url = typeof args.url === 'string' ? args.url.trim() : '';
      const command = typeof args.command === 'string' ? args.command.trim() : '';

      if (url) {
        const report = await inspectAndAuditHttp({ url, ...httpProbeOptions(args) }, { maxTokens });
        return {
          content: [{ type: 'text', text: formatAuditReport(report, 'markdown') }],
        };
      }
      if (command) {
        if (args.allowExecution !== true) {
          return {
            isError: true,
            content: [{ type: 'text', text: 'Stdio inspection launches a local process. Set allowExecution=true only for a trusted command.' }],
          };
        }
        const cmdArgs = Array.isArray(args.args) ? args.args.map(String) : [];
        const report = await inspectAndAuditStdio({ command, args: cmdArgs }, { maxTokens });
        return {
          content: [{ type: 'text', text: formatAuditReport(report, 'markdown') }],
        };
      }
      return {
        isError: true,
        content: [{ type: 'text', text: 'Provide either "url" or "command" to inspect an MCP server.' }],
      };
    }

    return {
      isError: true,
      content: [{ type: 'text', text: `Unknown tool: ${name}` }],
    };
  } catch (err) {
    return {
      isError: true,
      content: [{ type: 'text', text: redactSensitiveText(err instanceof Error ? err.message : String(err)) }],
    };
  }
}

function writeResponse(id: number | string | null, result?: unknown, error?: { code: number; message: string; data?: unknown }): void {
  const payload = error
    ? { jsonrpc: '2.0', id, error }
    : { jsonrpc: '2.0', id, result };
  process.stdout.write(`${JSON.stringify(payload)}\n`);
}

export function startMcpScopeServer(): Promise<void> {
  return new Promise<void>((resolve) => {
    let buffer = Buffer.alloc(0);
    let legacyState: 'new' | 'initialized' | 'ready' = 'new';
    const inFlight = new Map<number | string, { cancelled: boolean }>();

    const dispatchMessage = async (raw: string) => {
      let req: JsonRpcRequest;
      try {
        req = JSON.parse(raw) as JsonRpcRequest;
      } catch {
        return;
      }
      if (!req || req.jsonrpc !== '2.0' || typeof req.method !== 'string') return;
      if (req.id === undefined) {
        if (req.method === 'notifications/initialized' && legacyState === 'initialized') legacyState = 'ready';
        if (req.method === 'notifications/cancelled') {
          const id = req.params?.requestId;
          const call = typeof id === 'string' || typeof id === 'number' ? inFlight.get(id) : undefined;
          if (call) call.cancelled = true;
        }
        return;
      }
      const id = req.id;
      if (typeof id !== 'string' && (typeof id !== 'number' || !Number.isInteger(id))) return;
      if (inFlight.has(id)) return;
      const meta = req.params?._meta;
      const modern = req.method === 'server/discover' || (isRecord(meta) && Object.hasOwn(meta, MCP_META.version));
      const fail = (code: number, message: string, data?: unknown) => writeResponse(id, undefined, { code, message, data });
      const complete = (result: Record<string, unknown>) => writeResponse(id, modern ? {
        ...result, resultType: 'complete', _meta: { [MCP_META.serverInfo]: SERVER_INFO },
      } : result);

      if (modern) {
        if (!isRecord(meta) || typeof meta[MCP_META.version] !== 'string' || !isRecord(meta[MCP_META.clientCapabilities])) {
          fail(-32602, 'MCP request requires protocolVersion and clientCapabilities in _meta');
          return;
        }
        const requested = meta[MCP_META.version];
        if (requested !== MODERN_PROTOCOL_VERSION) {
          fail(-32022, 'Unsupported protocol version', { requested, supported: [MODERN_PROTOCOL_VERSION] });
          return;
        }
      } else if (req.method === 'initialize') {
        const requested = req.params?.protocolVersion;
        if (typeof requested !== 'string' || !isRecord(req.params?.capabilities) || !isRecord(req.params?.clientInfo)) {
          fail(-32602, 'initialize requires protocolVersion, capabilities, and clientInfo');
          return;
        }
        legacyState = 'initialized';
        complete({
          protocolVersion: isLegacyVersion(requested) ? requested : '2025-03-26',
          serverInfo: SERVER_INFO,
          capabilities: SERVER_CAPABILITIES,
        });
        return;
      }

      if (req.method === 'server/discover') {
        complete({ supportedVersions: [MODERN_PROTOCOL_VERSION, ...LEGACY_PROTOCOL_VERSIONS], capabilities: SERVER_CAPABILITIES, ...CACHE_HINTS });
      } else if (!modern && req.method === 'ping') {
        complete({});
      } else if (!modern && legacyState !== 'ready') {
        fail(-32600, 'MCP request requires legacy initialization or modern per-request metadata');
      } else if (req.method === 'tools/list') {
        if (req.params?.cursor !== undefined) {
          fail(-32602, 'Invalid tools/list cursor: this list has only one page');
          return;
        }
        complete({ tools: MCP_SCOPE_SERVER_TOOLS, ...(modern ? CACHE_HINTS : {}) });
      } else if (req.method === 'tools/call') {
        const toolName = req.params?.name;
        const toolArgs = req.params?.arguments;
        if (typeof toolName !== 'string' || (toolArgs !== undefined && !isRecord(toolArgs))) {
          fail(-32602, 'tools/call requires a tool name and optional arguments object');
          return;
        }
        if (modern && !MCP_SCOPE_SERVER_TOOLS.some((tool) => tool.name === toolName)) {
          fail(-32602, 'Unknown tool');
          return;
        }
        const call = { cancelled: false };
        inFlight.set(id, call);
        try {
          const result = await handleToolCall(toolName, toolArgs ?? {});
          if (!call.cancelled) complete(result);
        } finally {
          inFlight.delete(id);
        }
      } else {
        fail(-32601, 'Method not found');
      }
    };

    const drain = () => {
      while (buffer.length > 0) {
        const preview = buffer.subarray(0, Math.min(buffer.length, 32)).toString('ascii');
        if (/^Content-Length:\s*\d+/i.test(preview)) {
          const headerEnd = buffer.indexOf('\r\n\r\n');
          if (headerEnd === -1) return;
          const headerStr = buffer.subarray(0, headerEnd).toString('ascii');
          const match = /Content-Length:\s*(\d+)/i.exec(headerStr);
          if (!match?.[1]) {
            buffer = buffer.subarray(headerEnd + 4);
            continue;
          }
          const len = Number.parseInt(match[1], 10);
          const msgStart = headerEnd + 4;
          const msgEnd = msgStart + len;
          if (buffer.length < msgEnd) return;
          const rawJson = buffer.subarray(msgStart, msgEnd).toString('utf8');
          buffer = buffer.subarray(msgEnd);
          void dispatchMessage(rawJson);
          continue;
        }

        const nl = buffer.indexOf(0x0a);
        if (nl === -1) return;
        const line = buffer.subarray(0, nl).toString('utf8').trim();
        buffer = buffer.subarray(nl + 1);
        if (line) void dispatchMessage(line);
      }
    };

    process.stdin.on('data', (chunk: Buffer) => {
      buffer = Buffer.concat([buffer, chunk]);
      drain();
    });

    process.stdin.once('end', () => resolve());
    process.stdin.once('close', () => resolve());
  });
}
