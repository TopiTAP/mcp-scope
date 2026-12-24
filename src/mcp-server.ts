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
          description: 'Config file path; omitted = auto-discover first local config.',
        },
        live: {
          type: 'boolean',
          description: 'Also probe enabled servers live. Default false.',
        },
      },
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
      'Inspect a live MCP server (stdio or HTTP/SSE) for token bloat, schema issues, and tool-poisoning risks. Only handshake + tools/list, writes nothing, but the spawned command runs with your permissions — inspect only trusted servers. Returns Markdown report. Example: inspect_mcp_server with command "npx", args ["-y", "some-server"].',
    inputSchema: {
      type: 'object',
      properties: {
        url: {
          type: 'string',
          description: 'Remote server URL (http/https). Provide this or command.',
        },
        command: {
          type: 'string',
          description: 'Stdio executable to spawn, e.g. "npx". Provide this or url.',
        },
        args: {
          type: 'array',
          items: { type: 'string' },
          description: 'Arguments for the stdio command, e.g. ["./dist/server.js"].',
        },
        maxTokens: {
          type: 'integer',
          description: 'Total token budget, e.g. 3000; omitted = none.',
        },
      },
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
          description: 'Path to tools/list JSON manifest, e.g. "./tools.json".',
        },
        maxTokens: {
          type: 'integer',
          description: 'Total token budget, e.g. 3000; omitted = none.',
        },
      },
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
      'Health-check local Node/npm/npx and audit all discovered MCP configs, with a prioritized fix checklist. Read-only, no auto-fixes; live probes enabled servers. Returns Markdown report. Example: run_mcp_doctor with live false.',
    inputSchema: {
      type: 'object',
      properties: {
        live: {
          type: 'boolean',
          description: 'Also probe enabled servers live. Default false.',
        },
      },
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
    if (name === 'list_mcp_scope_rules') {
      return {
        content: [{ type: 'text', text: JSON.stringify(ALL_RULES, null, 2) }],
      };
    }

    if (name === 'run_mcp_doctor') {
      const live = Boolean(args.live);
      const report = await runDoctor({ live });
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
      const report = await auditConfigFile(configPath, { live });
      return {
        content: [{ type: 'text', text: formatConfigReport(report, 'markdown') }],
      };
    }

    if (name === 'inspect_mcp_server') {
      const maxTokens = typeof args.maxTokens === 'number' ? args.maxTokens : undefined;
      const url = typeof args.url === 'string' ? args.url.trim() : '';
      const command = typeof args.command === 'string' ? args.command.trim() : '';

      if (url) {
        const report = await inspectAndAuditHttp({ url }, { maxTokens });
        return {
          content: [{ type: 'text', text: formatAuditReport(report, 'markdown') }],
        };
      }
      if (command) {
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
      content: [{ type: 'text', text: err instanceof Error ? err.message : String(err) }],
    };
  }
}

function writeResponse(id: number | string | null, result?: unknown, error?: { code: number; message: string }): void {
  const payload = error
    ? { jsonrpc: '2.0', id, error }
    : { jsonrpc: '2.0', id, result };
  process.stdout.write(`${JSON.stringify(payload)}\n`);
}

export function startMcpScopeServer(): Promise<void> {
  return new Promise<void>((resolve) => {
    let buffer = Buffer.alloc(0);

    const dispatchMessage = async (raw: string) => {
      let req: JsonRpcRequest;
      try {
        req = JSON.parse(raw) as JsonRpcRequest;
      } catch {
        return;
      }
      if (!req || typeof req.method !== 'string') return;
      const hasId = req.id !== undefined && req.id !== null;

      if (req.method === 'initialize') {
        if (hasId) {
          // Negotiate: echo the client's version when we support it, else
          // offer our latest verified version for the client to accept/reject.
          const SUPPORTED = ['2024-11-05', '2025-03-26', '2025-06-18'];
          const requested = req.params?.protocolVersion;
          const protocolVersion =
            typeof requested === 'string' && SUPPORTED.includes(requested) ? requested : '2025-03-26';
          writeResponse(req.id!, {
            protocolVersion,
            serverInfo: {
              name: 'mcp-scope',
              version: TOOL_VERSION,
            },
            capabilities: {
              tools: {},
            },
          });
        }
        return;
      }

      if (req.method === 'notifications/initialized') {
        return;
      }

      if (req.method === 'ping') {
        if (hasId) writeResponse(req.id!, {});
        return;
      }

      if (req.method === 'tools/list') {
        if (hasId) writeResponse(req.id!, { tools: MCP_SCOPE_SERVER_TOOLS });
        return;
      }

      if (req.method === 'tools/call') {
        const toolName = String(req.params?.name ?? '');
        const toolArgs = (req.params?.arguments as Record<string, unknown> | undefined) ?? {};
        const result = await handleToolCall(toolName, toolArgs);
        if (hasId) writeResponse(req.id!, result);
        return;
      }

      if (hasId) {
        writeResponse(req.id!, undefined, {
          code: -32601,
          message: `Method not found: ${req.method}`,
        });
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
