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
    description:
      'Audit an MCP client configuration file (Claude Desktop, Cursor, VS Code, or project MCP config) for hardcoded secrets, unpinned npx, shell wrappers, and optional live token usage.',
    inputSchema: {
      type: 'object',
      properties: {
        configPath: {
          type: 'string',
          description: 'Optional path to MCP config file (auto-discovers local configs if omitted).',
        },
        live: {
          type: 'boolean',
          description: 'Probe enabled servers live to measure context token footprint.',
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
    description:
      'Inspect a live MCP server (stdio command or Streamable HTTP / SSE URL) for context token bloat, JSON Schema issues, and tool-poisoning risks.',
    inputSchema: {
      type: 'object',
      properties: {
        url: {
          type: 'string',
          description: 'Remote MCP server URL (http:// or https://).',
        },
        command: {
          type: 'string',
          description: 'Stdio executable command (e.g. node, npx, python).',
        },
        args: {
          type: 'array',
          items: { type: 'string' },
          description: 'Arguments for the stdio command.',
        },
        maxTokens: {
          type: 'integer',
          description: 'Optional total context token budget.',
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
    description:
      'Audit an offline MCP tools/list JSON manifest file for token cost, schema quality, and security findings.',
    inputSchema: {
      type: 'object',
      properties: {
        manifestPath: {
          type: 'string',
          description: 'Path to the MCP manifest JSON file.',
        },
        maxTokens: {
          type: 'integer',
          description: 'Optional total context token budget.',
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
    description:
      'List all built-in security, schema, token, and config audit rules supported by mcp-scope.',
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
    description:
      'Check local Node/npm/npx environment and audit all discovered Claude, Cursor, and VS Code MCP configs with a fix checklist.',
    inputSchema: {
      type: 'object',
      properties: {
        live: {
          type: 'boolean',
          description: 'Probe enabled servers live to measure combined token usage.',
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
          writeResponse(req.id!, {
            protocolVersion: '2025-03-26',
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
