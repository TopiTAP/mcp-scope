#!/usr/bin/env node
import { createInterface } from 'node:readline';

const tools = [
  {
    name: 'list_notes',
    description: 'Lists saved workspace notes with optional tag filtering.',
    inputSchema: {
      type: 'object',
      properties: {
        tag: {
          type: 'string',
          description: 'Optional tag name to filter notes by.',
        },
        limit: {
          type: 'integer',
          description: 'Maximum number of notes to return (1-100).',
        },
      },
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
    },
  },
  {
    name: 'delete_note',
    description: 'Permanently deletes a note by its unique ID.',
    inputSchema: {
      type: 'object',
      properties: {
        id: {
          type: 'string',
          description: 'Unique note identifier.',
        },
      },
      required: ['id'],
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
    },
  },
];

const resources = [
  {
    uri: 'notes://index',
    name: 'Notes Index',
    description: 'Overview of all workspace notes.',
    mimeType: 'application/json',
  },
];

const prompts = [
  {
    name: 'summarize_notes',
    description: 'Summarize notes matching a topic.',
    arguments: [{ name: 'topic', description: 'Topic to summarize', required: true }],
  },
];

let modern = false;
const serverInfo = { name: 'healthy-notes-mcp', version: '1.0.0' };
const capabilities = { tools: {}, resources: {}, prompts: {} };
const cache = { ttlMs: 0, cacheScope: 'public' };
function respond(id, result, error) {
  process.stdout.write(JSON.stringify(error
    ? { jsonrpc: '2.0', id, error }
    : { jsonrpc: '2.0', id, result: modern ? { ...result, resultType: 'complete', _meta: { 'io.modelcontextprotocol/serverInfo': serverInfo } } : result }) + '\n');
}

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });

rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let req;
  try {
    req = JSON.parse(trimmed);
  } catch {
    return;
  }

  if (req.id === undefined) return;

  if (req.method === 'server/discover') {
    const meta = req.params?._meta;
    if (meta?.['io.modelcontextprotocol/protocolVersion'] !== '2026-07-28' || !meta?.['io.modelcontextprotocol/clientCapabilities']) {
      respond(req.id, undefined, { code: -32602, message: 'Missing modern metadata' });
      return;
    }
    modern = true;
    respond(req.id, { supportedVersions: ['2026-07-28'], capabilities, ...cache });
    return;
  }
  if (modern && req.params?._meta?.['io.modelcontextprotocol/protocolVersion'] !== '2026-07-28') {
    respond(req.id, undefined, { code: -32602, message: 'Missing modern metadata' });
    return;
  }

  if (req.method === 'initialize') {
    modern = false;
    respond(req.id, { protocolVersion: '2025-03-26', serverInfo, capabilities });
    return;
  }

  if (req.method === 'tools/list') {
    respond(req.id, { tools, ...(modern ? cache : {}) });
    return;
  }

  if (req.method === 'resources/list') {
    respond(req.id, { resources, ...(modern ? cache : {}) });
    return;
  }

  if (req.method === 'prompts/list') {
    respond(req.id, { prompts, ...(modern ? cache : {}) });
    return;
  }

  respond(req.id, undefined, { code: -32601, message: `Method not found: ${req.method}` });
});
