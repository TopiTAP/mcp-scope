import { copyFileSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  isHardcodedSecret,
  isLocalhostUrl,
  isUnpinnedNpxPackage,
  unpinnedRunnerPackage,
} from './config/config-auditor.js';
import type { McpConfigServerEntry, OutputFormat } from './types.js';
import { TOOL_VERSION } from './version.js';

export interface FixAction {
  ruleId: 'CFG-001' | 'CFG-002' | 'CFG-005';
  server: string;
  target: string;
  description: string;
  before: string;
  after: string;
}

export interface ExtractedEnvHint {
  server: string;
  envVar: string;
  maskedValue: string;
}

export interface FixConfigOptions {
  dryRun?: boolean;
  backup?: boolean;
  pinVersions?: boolean | Record<string, string>;
  upgradeHttp?: boolean;
  timeoutMs?: number;
}

export interface FixConfigReport {
  toolVersion: string;
  timestamp: string;
  configPath: string;
  dryRun: boolean;
  backupPath?: string;
  modified: boolean;
  actions: FixAction[];
  extractedEnvVars: ExtractedEnvHint[];
  skippedNotes: string[];
}

function maskSecret(value: string): string {
  const trimmed = value.trim();
  if (trimmed.length <= 8) return '****';
  return `${trimmed.slice(0, 4)}...${trimmed.slice(-4)}`;
}

function toEnvVarName(serverName: string, key: string): string {
  if (/^[A-Z][A-Z0-9_]*$/.test(key)) return key;
  const clean = `${serverName}_${key}`
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
  return clean || 'MCP_SECRET';
}

function stripVersionTag(pkgSpec: string): string {
  if (pkgSpec.startsWith('@')) {
    const slashIdx = pkgSpec.indexOf('/');
    if (slashIdx === -1) return pkgSpec;
    const atIdx = pkgSpec.indexOf('@', slashIdx + 1);
    return atIdx === -1 ? pkgSpec : pkgSpec.slice(0, atIdx);
  }
  const atIdx = pkgSpec.indexOf('@');
  return atIdx === -1 ? pkgSpec : pkgSpec.slice(0, atIdx);
}

async function resolveLatestNpmVersion(
  pkgName: string,
  timeoutMs: number,
  overrideMap?: Record<string, string>,
): Promise<string | null> {
  if (overrideMap && overrideMap[pkgName]) {
    return overrideMap[pkgName]!;
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(`https://registry.npmjs.org/${encodeURIComponent(pkgName)}/latest`, {
      signal: controller.signal,
      headers: { Accept: 'application/json' },
    });
    if (!res.ok) return null;
    const data = (await res.json()) as { version?: unknown };
    return typeof data.version === 'string' && data.version.trim() ? data.version.trim() : null;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Safely auto-remediates fixable MCP client config issues (CFG-001 hardcoded secrets,
 * CFG-002 unpinned npx packages, CFG-005 plaintext HTTP URLs) with optional dry-run and backup.
 */
export async function fixMcpConfigFile(
  configPath: string,
  options: FixConfigOptions = {},
): Promise<FixConfigReport> {
  const absPath = resolve(configPath);
  const raw = readFileSync(absPath, 'utf8');
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(raw) as Record<string, unknown>;
  } catch (err) {
    throw new Error(
      `Invalid JSON in MCP config file "${absPath}": ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  const schemaKey = parsed.mcpServers
    ? 'mcpServers'
    : parsed.servers
      ? 'servers'
      : undefined;

  const actions: FixAction[] = [];
  const extractedEnvVars: ExtractedEnvHint[] = [];
  const skippedNotes: string[] = [];

  if (!schemaKey) {
    return {
      toolVersion: TOOL_VERSION,
      timestamp: new Date().toISOString(),
      configPath: absPath,
      dryRun: Boolean(options.dryRun),
      modified: false,
      actions,
      extractedEnvVars,
      skippedNotes: ['No "mcpServers" or "servers" object found in config file.'],
    };
  }

  const servers = parsed[schemaKey] as Record<string, McpConfigServerEntry>;
  const upgradeHttp = options.upgradeHttp !== false;
  const shouldPin = options.pinVersions !== false && options.pinVersions !== undefined;
  const pinMap =
    typeof options.pinVersions === 'object' && options.pinVersions !== null
      ? options.pinVersions
      : undefined;
  const timeoutMs = options.timeoutMs ?? 3000;

  for (const [serverName, entry] of Object.entries(servers)) {
    if (!entry || typeof entry !== 'object') continue;

    // CFG-001: Replace hardcoded secrets in env and headers with ${VAR} placeholders
    if (entry.env && typeof entry.env === 'object') {
      for (const [key, val] of Object.entries(entry.env)) {
        if (typeof val === 'string' && isHardcodedSecret(key, val)) {
          const envVar = toEnvVarName(serverName, key);
          const placeholder = `\${${envVar}}`;
          const masked = maskSecret(val);
          entry.env[key] = placeholder;
          extractedEnvVars.push({ server: serverName, envVar, maskedValue: masked });
          actions.push({
            ruleId: 'CFG-001',
            server: serverName,
            target: `server:${serverName}.env.${key}`,
            description: `Replaced hardcoded secret in env.${key} with ${placeholder}`,
            before: masked,
            after: placeholder,
          });
        }
      }
    }

    if (entry.headers && typeof entry.headers === 'object') {
      for (const [key, val] of Object.entries(entry.headers)) {
        if (typeof val === 'string' && isHardcodedSecret(key, val)) {
          const envVar = toEnvVarName(serverName, key);
          const isBearer = /^Bearer\s+/i.test(val.trim());
          const placeholder = isBearer ? `Bearer \${${envVar}}` : `\${${envVar}}`;
          const masked = maskSecret(val);
          entry.headers[key] = placeholder;
          extractedEnvVars.push({ server: serverName, envVar, maskedValue: masked });
          actions.push({
            ruleId: 'CFG-001',
            server: serverName,
            target: `server:${serverName}.headers.${key}`,
            description: `Replaced hardcoded secret in headers.${key} with ${placeholder}`,
            before: masked,
            after: placeholder,
          });
        }
      }
    }

    // CFG-002: Pin unpinned npx packages when pinVersions is enabled
    if (typeof entry.command === 'string' && Array.isArray(entry.args)) {
      const args = entry.args.map(String);
      const other = unpinnedRunnerPackage(entry.command, args);
      if (other) {
        skippedNotes.push(
          `Skipped ${other.runner} package "${other.name}" in "${serverName}": automatic pinning is npx-only. Pin manually with ${other.example}.`,
        );
      }
      const unpinned = isUnpinnedNpxPackage(entry.command, args);
      if (unpinned) {
        if (shouldPin) {
          const pkgName = stripVersionTag(unpinned);
          const version = await resolveLatestNpmVersion(pkgName, timeoutMs, pinMap);
          if (version) {
            const pinned = `${pkgName}@${version}`;
            const idx = entry.args.findIndex((a) => String(a) === unpinned);
            if (idx !== -1) {
              entry.args[idx] = pinned;
              actions.push({
                ruleId: 'CFG-002',
                server: serverName,
                target: `server:${serverName}.args[${idx}]`,
                description: `Pinned npx package "${unpinned}" to "${pinned}"`,
                before: unpinned,
                after: pinned,
              });
            }
          } else {
            skippedNotes.push(
              `Could not resolve latest version for "${unpinned}" (server "${serverName}"); pin manually.`,
            );
          }
        } else {
          skippedNotes.push(
            `Unpinned npx package "${unpinned}" in "${serverName}" (pass --pin-versions to resolve and pin).`,
          );
        }
      }
    }

    // CFG-005: Upgrade non-localhost http:// to https:// across all remote URL alias fields
    if (upgradeHttp) {
      for (const field of ['url', 'httpUrl', 'serverUrl'] as const) {
        const current = entry[field];
        if (
          typeof current === 'string' &&
          /^http:\/\//i.test(current) &&
          !isLocalhostUrl(current)
        ) {
          const beforeUrl = current;
          const afterUrl = current.replace(/^http:\/\//i, 'https://');
          entry[field] = afterUrl;
          actions.push({
            ruleId: 'CFG-005',
            server: serverName,
            target: `server:${serverName}.${field}`,
            description: `Upgraded remote MCP URL from http:// to https://`,
            before: beforeUrl,
            after: afterUrl,
          });
        }
      }
    }
  }

  const modified = actions.length > 0;
  let backupPath: string | undefined;

  if (modified && !options.dryRun) {
    if (options.backup !== false) {
      backupPath = `${absPath}.bak`;
      copyFileSync(absPath, backupPath);
    }
    writeFileSync(absPath, `${JSON.stringify(parsed, null, 2)}\n`, 'utf8');
  }

  return {
    toolVersion: TOOL_VERSION,
    timestamp: new Date().toISOString(),
    configPath: absPath,
    dryRun: Boolean(options.dryRun),
    backupPath,
    modified,
    actions,
    extractedEnvVars,
    skippedNotes,
  };
}

export function formatFixReport(
  report: FixConfigReport,
  format: OutputFormat,
  useColor = true,
): string {
  if (format === 'json') {
    return JSON.stringify(report, null, 2);
  }

  if (format === 'markdown') {
    const lines: string[] = [];
    lines.push(`## mcp-scope Auto-Fix Report${report.dryRun ? ' (Dry Run)' : ''}`);
    lines.push('');
    lines.push(`- **Config:** \`${report.configPath}\``);
    lines.push(`- **Changes Applied:** ${report.actions.length}`);
    if (report.backupPath) lines.push(`- **Backup:** \`${report.backupPath}\``);
    lines.push('');
    if (report.actions.length === 0) {
      lines.push('No auto-fixable issues found.');
    } else {
      lines.push('| Rule | Server | Change |');
      lines.push('| --- | --- | --- |');
      for (const a of report.actions) {
        lines.push(`| \`${a.ruleId}\` | \`${a.server}\` | ${a.description} |`);
      }
    }
    if (report.extractedEnvVars.length > 0) {
      lines.push('');
      lines.push('### Required Environment Variables');
      for (const hint of report.extractedEnvVars) {
        lines.push(`- \`${hint.envVar}\` (for \`${hint.server}\`, previously \`${hint.maskedValue}\`)`);
      }
    }
    return lines.join('\n');
  }

  const cyan = useColor ? '\x1b[1m\x1b[36m' : '';
  const green = useColor ? '\x1b[32m' : '';
  const yellow = useColor ? '\x1b[33m' : '';
  const dim = useColor ? '\x1b[2m' : '';
  const reset = useColor ? '\x1b[0m' : '';

  const lines: string[] = [];
  lines.push('');
  lines.push(
    `${cyan}mcp-scope${reset} ${dim}v${report.toolVersion}${reset}  |  Auto-Fix${report.dryRun ? ' (Dry Run)' : ''}`,
  );
  lines.push(`${dim}${'-'.repeat(72)}${reset}`);
  lines.push(`  Config   : ${report.configPath}`);
  if (report.backupPath) {
    lines.push(`  Backup   : ${report.backupPath}`);
  }
  lines.push(`  Changes  : ${report.actions.length}`);

  if (report.actions.length === 0) {
    lines.push(`  ${green}No auto-fixable issues found.${reset}`);
  } else {
    lines.push('');
    for (const a of report.actions) {
      lines.push(`  ${green}[FIXED]${reset} ${a.ruleId} (${a.target}): ${a.description}`);
    }
  }

  if (report.extractedEnvVars.length > 0) {
    lines.push('');
    lines.push(`${yellow}Set these environment variables in your shell or .env:${reset}`);
    for (const hint of report.extractedEnvVars) {
      lines.push(`  export ${hint.envVar}="<your-${hint.envVar.toLowerCase()}>"  ${dim}# ${hint.server} (${hint.maskedValue})${reset}`);
    }
  }

  if (report.skippedNotes.length > 0) {
    lines.push('');
    lines.push(`${dim}Notes:${reset}`);
    for (const note of report.skippedNotes) {
      lines.push(`  - ${note}`);
    }
  }

  lines.push('');
  return lines.join('\n');
}
