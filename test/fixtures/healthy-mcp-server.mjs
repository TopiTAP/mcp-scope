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

  if (req.method === 'initialize') {
    process.stdout.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: req.id,
        result: {
          protocolVersion: '2025-03-26',
          serverInfo: { name: 'healthy-notes-mcp', version: '1.0.0' },
          capabilities: { tools: {}, resources: {}, prompts: {} },
        },
      }) + '\n',
    );
    return;
  }

  if (req.method === 'tools/list') {
    process.stdout.write(
      JSON.stringify({ jsonrpc: '2.0', id: req.id, result: { tools } }) + '\n',
    );
    return;
  }

  if (req.method === 'resources/list') {
    process.stdout.write(
      JSON.stringify({ jsonrpc: '2.0', id: req.id, result: { resources } }) + '\n',
    );
    return;
  }

  if (req.method === 'prompts/list') {
    process.stdout.write(
      JSON.stringify({ jsonrpc: '2.0', id: req.id, result: { prompts } }) + '\n',
    );
    return;
  }

  process.stdout.write(
    JSON.stringify({
      jsonrpc: '2.0',
      id: req.id,
      error: { code: -32601, message: `Method not found: ${req.method}` },
    }) + '\n',
  );
});
