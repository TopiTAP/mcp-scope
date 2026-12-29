import type { McpPrompt, McpResource, McpTool } from './types.js';

/**
 * Dependency-free token estimate. Counts vary by tokenizer family and host/model framing.
 */
export function estimateTokens(text: string): number {
  if (!text) return 0;

  let tokens = 0;
  // Split into coarse lexical chunks: words/identifiers, numbers, whitespace, non-ASCII, punctuation
  const chunks = text.match(/[A-Za-z]+|[0-9]+|\s+|[^\x00-\x7F]|[^\w\s]/g);
  if (!chunks) return 0;

  for (const chunk of chunks) {
    const first = chunk.charCodeAt(0);

    // Non-ASCII characters (CJK, emoji, accented, hidden unicode) typically cost 1-3 tokens
    if (first > 0x7f) {
      tokens += chunk.length >= 2 ? 2 : 1.5;
      continue;
    }

    // Pure whitespace: short spaces usually merge with next token, newlines/indent cost more
    if (/^\s+$/.test(chunk)) {
      const newlines = (chunk.match(/\n/g) ?? []).length;
      if (newlines > 0) {
        tokens += newlines * 0.75 + Math.floor((chunk.length - newlines) / 4) * 0.5;
      } else if (chunk.length > 2) {
        tokens += Math.ceil(chunk.length / 4) * 0.6;
      }
      continue;
    }

    // Numbers: BPE typically splits into 1-3 digit groups
    if (/^[0-9]+$/.test(chunk)) {
      tokens += Math.ceil(chunk.length / 3);
      continue;
    }

    // ASCII alphabetic words: split camelCase subwords, short words ~= 1 token, long ~= len/4.5
    if (/^[A-Za-z]+$/.test(chunk)) {
      const subwords = chunk.match(/[A-Z]?[a-z]+|[A-Z]+(?![a-z])/g) ?? [chunk];
      for (const sub of subwords) {
        if (sub.length <= 5) {
          tokens += 1;
        } else {
          tokens += Math.ceil(sub.length / 4.4);
        }
      }
      continue;
    }

    // Single punctuation symbol (JSON braces, colons, quotes, commas)
    // In JSON, punctuation frequently merges with adjacent quotes/spaces (~0.55 tokens each)
    tokens += 0.55;
  }

  return Math.max(1, Math.round(tokens));
}

export function estimateJsonTokens(value: unknown): number {
  if (value === undefined || value === null) return 0;
  const serialized = JSON.stringify(value);
  if (!serialized) return 0;
  return estimateTokens(serialized);
}

function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).filter(key => (value as Record<string, unknown>)[key] !== undefined).sort().map(key => `${JSON.stringify(key)}:${canonicalJson((value as Record<string, unknown>)[key])}`).join(',')}}`;
  }
  return JSON.stringify(value) ?? 'null';
}

/**
 * Estimates total tokens injected into an LLM prompt for an MCP tool definition.
 * Includes framing overhead (~14 tokens for tool wrapper JSON keys & structure).
 */
export function estimateToolTokens(tool: McpTool): {
  totalTokens: number;
  descriptionTokens: number;
  schemaTokens: number;
} {
  const TOOL_FRAMING_OVERHEAD = 14;
  const serialized = canonicalJson(tool);
  const descriptionTokens = estimateTokens(tool.description ?? '');
  const schemaTokens = estimateJsonTokens({
    inputSchema: tool.inputSchema,
    ...(tool.outputSchema ? { outputSchema: tool.outputSchema } : {}),
    ...(tool.annotations ? { annotations: tool.annotations } : {}),
    ...(tool._meta ? { _meta: tool._meta } : {}),
  });

  return {
    totalTokens: TOOL_FRAMING_OVERHEAD + estimateTokens(serialized),
    descriptionTokens,
    schemaTokens,
  };
}

export function estimateResourceTokens(resource: McpResource): number {
  return (
    8 +
    estimateTokens(resource.uri ?? '') +
    estimateTokens(resource.name ?? '') +
    estimateTokens(resource.description ?? '')
  );
}

export function estimatePromptTokens(prompt: McpPrompt): number {
  return (
    8 +
    estimateTokens(prompt.name ?? '') +
    estimateTokens(prompt.description ?? '') +
    estimateJsonTokens(prompt.arguments)
  );
}

/**
 * Computes approximate monthly input token cost for tool definitions sent on every turn.
 */
export function estimateMonthlyContextCostUsd(
  tokens: number,
  turnsPerDay = 100,
  pricePerMillionTokens = 3.0,
): number {
  const monthlyTokens = tokens * turnsPerDay * 30;
  return Number(((monthlyTokens / 1_000_000) * pricePerMillionTokens).toFixed(2));
}
