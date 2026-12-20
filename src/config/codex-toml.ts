import type { McpConfigServerEntry } from '../types.js';

function stripInlineComment(line: string): string {
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!;
    if (inDouble) {
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === '#') {
      return line.slice(0, i);
    }
  }
  return line;
}

function unquoteString(raw: string): string {
  const s = raw.trim();
  if (s.startsWith('"') && s.endsWith('"') && s.length >= 2) {
    try {
      return JSON.parse(s) as string;
    } catch {
      return s.slice(1, -1);
    }
  }
  if (s.startsWith("'") && s.endsWith("'") && s.length >= 2) {
    return s.slice(1, -1);
  }
  return s;
}

function splitTopLevel(input: string, delimiter: string): string[] {
  const parts: string[] = [];
  let current = '';
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  let depth = 0;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!;
    if (inDouble) {
      current += ch;
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (inSingle) {
      current += ch;
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      current += ch;
    } else if (ch === "'") {
      inSingle = true;
      current += ch;
    } else if (ch === '[' || ch === '{') {
      depth++;
      current += ch;
    } else if (ch === ']' || ch === '}') {
      depth = Math.max(0, depth - 1);
      current += ch;
    } else if (ch === delimiter && depth === 0) {
      parts.push(current);
      current = '';
    } else {
      current += ch;
    }
  }
  if (current.length > 0) parts.push(current);
  return parts;
}

function parseDottedKey(header: string): string[] {
  return splitTopLevel(header, '.').map((seg) => unquoteString(seg.trim())).filter(Boolean);
}

function parseTomlValue(rawValue: string): unknown {
  const v = rawValue.trim();
  if (v === 'true') return true;
  if (v === 'false') return false;
  if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
    return unquoteString(v);
  }
  if (/^-?\d+(\.\d+)?$/.test(v)) {
    return Number(v);
  }
  if (v.startsWith('[') && v.endsWith(']')) {
    const inner = v.slice(1, -1).trim();
    if (!inner) return [];
    return splitTopLevel(inner, ',')
      .map((item) => item.trim())
      .filter((item) => item.length > 0)
      .map((item) => parseTomlValue(item));
  }
  if (v.startsWith('{') && v.endsWith('}')) {
    const inner = v.slice(1, -1).trim();
    const obj: Record<string, unknown> = {};
    if (!inner) return obj;
    for (const pair of splitTopLevel(inner, ',')) {
      const trimmed = pair.trim();
      if (!trimmed) continue;
      const eqIdx = trimmed.indexOf('=');
      if (eqIdx === -1) continue;
      const key = unquoteString(trimmed.slice(0, eqIdx).trim());
      const val = parseTomlValue(trimmed.slice(eqIdx + 1));
      if (key) obj[key] = val;
    }
    return obj;
  }
  return v;
}

function countBracketBalance(str: string): number {
  let balance = 0;
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  for (let i = 0; i < str.length; i++) {
    const ch = str[i]!;
    if (inDouble) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '"') inDouble = true;
    else if (ch === "'") inSingle = true;
    else if (ch === '[' || ch === '{') balance++;
    else if (ch === ']' || ch === '}') balance--;
  }
  return balance;
}

/**
 * Zero-dependency TOML-subset parser for OpenAI Codex `config.toml`
 * `[mcp_servers.<name>]` tables (and nested `.env` / `.http_headers` tables).
 */
export function parseCodexTomlConfig(rawContent: string): {
  mcpServers: Record<string, McpConfigServerEntry>;
} {
  const mcpServers: Record<string, McpConfigServerEntry> = {};
  const lines = rawContent.split(/\r?\n/);

  let currentServer: string | null = null;
  let currentSubtable: 'env' | 'headers' | null = null;

  for (let i = 0; i < lines.length; i++) {
    let line = stripInlineComment(lines[i]!).trim();
    if (!line) continue;

    // Table header: [mcp_servers.foo] or [mcp_servers."foo".env]
    if (line.startsWith('[') && !line.startsWith('[[')) {
      if (!line.endsWith(']')) {
        throw new Error(`Invalid TOML table header on line ${i + 1}: ${line}`);
      }
      const header = line.slice(1, -1).trim();
      const segments = parseDottedKey(header);
      if (segments[0] === 'mcp_servers' && segments.length >= 2) {
        currentServer = segments[1]!;
        if (!mcpServers[currentServer]) {
          mcpServers[currentServer] = {};
        }
        if (segments.length === 2) {
          currentSubtable = null;
        } else if (segments[2] === 'env') {
          currentSubtable = 'env';
          mcpServers[currentServer]!.env ??= {};
        } else if (segments[2] === 'http_headers' || segments[2] === 'headers') {
          currentSubtable = 'headers';
          mcpServers[currentServer]!.headers ??= {};
        } else {
          // Ignore other nested tables like [mcp_servers.foo.oauth]
          currentServer = null;
          currentSubtable = null;
        }
      } else {
        currentServer = null;
        currentSubtable = null;
      }
      continue;
    }

    if (!currentServer) continue;

    const eqIdx = line.indexOf('=');
    if (eqIdx === -1) continue;

    const key = unquoteString(line.slice(0, eqIdx).trim());
    let rawVal = line.slice(eqIdx + 1).trim();

    // Join continuation lines for multiline arrays / inline tables
    while (countBracketBalance(rawVal) > 0 && i + 1 < lines.length) {
      i++;
      rawVal += ' ' + stripInlineComment(lines[i]!).trim();
    }

    const parsed = parseTomlValue(rawVal);
    const entry = mcpServers[currentServer]!;

    if (currentSubtable === 'env') {
      entry.env ??= {};
      if (typeof parsed === 'string' || typeof parsed === 'number' || typeof parsed === 'boolean') {
        entry.env[key] = String(parsed);
      }
      continue;
    }
    if (currentSubtable === 'headers') {
      entry.headers ??= {};
      if (typeof parsed === 'string' || typeof parsed === 'number' || typeof parsed === 'boolean') {
        entry.headers[key] = String(parsed);
      }
      continue;
    }

    if (key === 'command' && typeof parsed === 'string') {
      entry.command = parsed;
    } else if (key === 'args' && Array.isArray(parsed)) {
      entry.args = parsed.map((item) => String(item));
    } else if (key === 'url' && typeof parsed === 'string') {
      entry.url = parsed;
    } else if (key === 'enabled' && typeof parsed === 'boolean') {
      entry.disabled = !parsed;
    } else if (key === 'disabled' && typeof parsed === 'boolean') {
      entry.disabled = parsed;
    } else if (key === 'env' && parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      entry.env ??= {};
      for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
        entry.env[k] = String(v);
      }
    } else if (
      (key === 'http_headers' || key === 'headers') &&
      parsed &&
      typeof parsed === 'object' &&
      !Array.isArray(parsed)
    ) {
      entry.headers ??= {};
      for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
        entry.headers[k] = String(v);
      }
    }
  }

  return { mcpServers };
}
