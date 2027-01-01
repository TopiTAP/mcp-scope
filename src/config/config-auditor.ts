import { existsSync, readFileSync, readdirSync, type Dirent } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import {
  TOOL_VERSION,
  analyzeSnapshot,
  calculateHealthScore,
  countSeverities,
  evaluatePassStatus,
  sortFindings,
} from '../analyzer/index.js';
import { inspectHttpServer, type HttpTransportMode } from '../client/http-client.js';
import { DEFAULT_MAX_MESSAGE_BYTES } from '../client/common.js';
import { inspectStdioServer } from '../client/stdio-client.js';
import { redactSensitiveText } from '../redaction.js';
import { applyRulesetPolicy, resolveEffectiveAuditOptions } from '../ruleset.js';
import type {
  AuditOptions,
  ConfigAuditReport,
  ConfigServerAuditSummary,
  Finding,
  McpConfigServerEntry,
  McpInspectionSnapshot,
  RuleDefinition,
} from '../types.js';

export const CONFIG_RULES: RuleDefinition[] = [
  {
    id: 'CFG-001',
    category: 'config',
    severity: 'critical',
    title: 'Hardcoded secret or API key in MCP config',
    description: 'MCP config arguments, env blocks, and headers should use environment variable references instead of plaintext secrets.',
  },
  {
    id: 'CFG-002',
    category: 'config',
    severity: 'medium',
    title: 'Unpinned runner package in MCP server config',
    description: 'Running npx, uvx or bunx without an explicit version pin risks unexpected supply-chain or schema changes.',
  },
  {
    id: 'CFG-003',
    category: 'config',
    severity: 'high',
    title: 'Shell wrapper used to launch MCP server',
    description: 'Invoking sh/bash/cmd/powershell wrappers in MCP configs widens command-injection attack surface.',
  },
  {
    id: 'CFG-004',
    category: 'config',
    severity: 'medium',
    title: 'Malformed MCP server configuration entry',
    description: 'Server entry must specify either a stdio "command" or remote "url".',
  },
  {
    id: 'CFG-005',
    category: 'config',
    severity: 'medium',
    title: 'Insecure unencrypted HTTP remote MCP server',
    description: 'Non-localhost remote MCP endpoints should use https:// to protect tool calls and credentials in transit.',
  },
];

const KNOWN_SECRET_PREFIXES = [
  /^sk-ant-[a-zA-Z0-9_-]{16,}/,
  /^sk-[a-zA-Z0-9_-]{20,}/,
  /^ghp_[a-zA-Z0-9]{20,}/,
  /^github_pat_[a-zA-Z0-9_]{20,}/,
  /^AIza[0-9A-Za-z_-]{25,}/,
  /^AKIA[0-9A-Z]{16}/,
  /^xox[baprs]-[0-9a-zA-Z-]{12,}/,
  /^Bearer\s+[A-Za-z0-9._-]{20,}/i,
];

const SENSITIVE_ENV_KEY = /(api[_-]?key|token|secret|password|passwd|private[_-]?key|credential|auth)/i;
const ENV_PLACEHOLDER = /^\$\{?[A-Z0-9_]+\}?$|^<[^>]+>$|^YOUR_|^REPLACE_|^CHANGE_ME|^xxx+$/i;
const SHELL_WRAPPERS = new Set(['sh', 'bash', 'zsh', 'cmd', 'cmd.exe', 'powershell', 'powershell.exe', 'pwsh']);

export function isHardcodedSecret(envKey: string, envValue: string): boolean {
  const trimmed = envValue.trim();
  if (!trimmed || ENV_PLACEHOLDER.test(trimmed) || /\$\{[A-Z0-9_]+\}/i.test(trimmed)) return false;

  for (const regex of KNOWN_SECRET_PREFIXES) {
    if (regex.test(trimmed)) return true;
  }

  if (SENSITIVE_ENV_KEY.test(envKey) && trimmed.length >= 16 && !/\s/.test(trimmed)) {
    return true;
  }

  return false;
}

function isSecretArgument(args: string[], index: number): boolean {
  const arg = args[index] ?? '';
  if (isHardcodedSecret('', arg)) return true;

  const split = arg.indexOf('=');
  const inline = arg.startsWith('-') && split > 0;
  const flag = inline ? arg.slice(0, split) : args[index - 1] ?? '';
  const value = inline ? arg.slice(split + 1) : arg;
  // A missing value must not turn the next option or a path into a secret.
  if (!/^-{1,2}[\w-]+$/.test(flag) || value.startsWith('-')) return false;
  if (/(?:file|path|dir|url)$/i.test(flag) || /^(?:[./~\\]|[a-z]:[\\/])/i.test(value)) return false;
  return isHardcodedSecret(flag, value);
}

function isKnownSecretValue(value: string): boolean {
  const trimmed = value.trim().replace(/^["']|["']$/g, '');
  return KNOWN_SECRET_PREFIXES.some((pattern) => pattern.test(trimmed));
}

function scanNestedConfigSecrets(value: unknown, path: string, findings: Finding[], seen: Set<object>): void {
  if (typeof value === 'string') {
    if (isKnownSecretValue(value) || /https?:\/\/[^\s/@:]+:[^\s/@]+@/i.test(value) || /https?:\/\/[^\s?]+\?(?:[^\s#&]*&)*(?:api[_-]?key|access[_-]?token|token|secret|password)=[^\s&#]+/i.test(value)) {
      findings.push({
        ruleId: 'CFG-001', category: 'config', severity: 'critical', target: path,
        message: 'Credential-like value detected in nested configuration data.',
        suggestion: 'Remove the credential and reference a protected environment variable or secret manager.',
      });
    }
    return;
  }
  if (!value || typeof value !== 'object' || seen.has(value)) return;
  seen.add(value);
  if (Array.isArray(value)) {
    value.forEach((child, index) => scanNestedConfigSecrets(child, `${path}[${index}]`, findings, seen));
  } else {
    for (const [key, child] of Object.entries(value)) {
      const childPath = `${path}.${key}`;
      if (typeof child === 'string' && SENSITIVE_ENV_KEY.test(key) && isHardcodedSecret(key, child)) {
        findings.push({
          ruleId: 'CFG-001', category: 'config', severity: 'critical', target: childPath,
          message: 'Hardcoded secret detected in nested configuration data.',
          suggestion: 'Store the value in an OS environment or secret manager and reference it by name.',
        });
      }
      scanNestedConfigSecrets(child, childPath, findings, seen);
    }
  }
}

export function isUnpinnedNpxPackage(command: string, args: string[]): string | null {
  const base = command.replace(/^.*[/\\]/, '').toLowerCase();
  if (base !== 'npx' && base !== 'npx.cmd') return null;

  const packageFlags = new Set(['--package', '-p']);
  const valueFlags = new Set(['-c', '--call', '--prefix', '--userconfig', '--cache', '--loglevel', '--shell', '--node-arg', '--workspace', '-w']);
  let pkgIndex = -1;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--') { pkgIndex = i + 1; break; }
    if (arg.startsWith('--package=') || arg.startsWith('-p=')) { pkgIndex = i; args = [...args]; args[pkgIndex] = arg.slice(arg.indexOf('=') + 1); break; }
    if (packageFlags.has(arg)) { pkgIndex = i + 1; break; }
    if (arg.startsWith('--') && arg.includes('=')) continue;
    if (valueFlags.has(arg)) { i++; continue; }
    if (arg.startsWith('-')) continue;
    pkgIndex = i;
    break;
  }
  const pkgArg = args[pkgIndex];
  // A flag value can be the first positional argument. Never print it as a
  // package name or pass it to the version resolver.
  if (!pkgArg || isSecretArgument(args, pkgIndex)) return null;

  // Scoped package: @scope/pkg@1.2.3 vs @scope/pkg or @scope/pkg@latest
  if (pkgArg.startsWith('@')) {
    const slashIdx = pkgArg.indexOf('/');
    if (slashIdx === -1) return null;
    const afterSlash = pkgArg.slice(slashIdx + 1);
    if (!afterSlash.includes('@') || /@(latest|next|canary)$/i.test(afterSlash)) {
      return pkgArg;
    }
    return null;
  }

  // Unscoped package: pkg@1.2.3 vs pkg or pkg@latest
  if (!pkgArg.includes('@') || /@(latest|next|canary)$/i.test(pkgArg)) {
    return pkgArg;
  }
  return null;
}

function runnerSpec(runner: 'uvx' | 'bunx', args: string[]): string | undefined {
  const selectors = runner === 'uvx' ? ['--from'] : ['--package', '-p'];
  const takesValue = runner === 'uvx'
    ? ['--python', '-p', '--with', '--with-requirements', '--index', '--index-url',
       '--extra-index-url', '--default-index', '--directory', '--cache-dir', '--config-file']
    : ['--cwd', '--config', '--registry'];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--') return args[i + 1];
    if (!arg.startsWith('-')) return arg; // Later flags belong to the server.
    if (selectors.includes(arg)) return args[i + 1];
    if (selectors.some((flag) => arg.startsWith(flag + '='))) return arg.slice(arg.indexOf('=') + 1);
    if (takesValue.includes(arg)) i++;
  }
  return undefined;
}

export function unpinnedRunnerPackage(command: string, args: string[]) {
  const runner = command.replace(/^.*[/\\]/, '').toLowerCase().replace(/\.(cmd|exe)$/, '');
  if (runner !== 'uvx' && runner !== 'bunx') return null;
  const spec = runnerSpec(runner, args)?.trim();
  if (!spec) return null;

  // Only report registry package names. Paths and direct URLs can contain credentials.
  if (runner === 'uvx') {
    const match = /^([\w.-]+(?:\[[\w.,-]+\])?)\s*(?:(@|[=<>!~]+)\s*([\w.*+!,<>=~-]+))?$/.exec(spec);
    if (!match || spec.startsWith('.')) return null;
    const [, name = '', op, version] = match;
    if ((op === '@' || op === '==') && version && /^v?(?:\d+!)?\d+(?:\.\d+)*(?:[.-]?(?:a|b|rc|post|dev|alpha|beta|pre|preview)\d*){0,3}(?:\+[\w.-]+)?$/i.test(version)) {
      return null;
    }
    return { runner, name, example: '--from ' + name + '==1.0.0' };
  }

  const match = /^((?:@[\w.-]+\/)?[\w.-]+)(?:@([^/:]+))?$/.exec(spec);
  if (!match || spec.startsWith('.')) return null;
  const [, name = '', version] = match;
  if (version && /^v?\d+\.\d+\.\d+(?:-[\w.-]+)?(?:\+[\w.-]+)?$/.test(version)) return null;
  return { runner, name, example: name + '@1.0.0' };
}

export function isLocalhostUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    return (
      parsed.hostname.toLowerCase().replace(/\.$/, '') === 'localhost' ||
      /^127(?:\.\d{1,3}){3}$/.test(parsed.hostname) ||
      parsed.hostname === '[::1]'
    );
  } catch {
    return false;
  }
}

function entryUrl(entry: McpConfigServerEntry): string | undefined {
  for (const candidate of [entry.url, entry.httpUrl, entry.serverUrl]) {
    if (typeof candidate === 'string' && candidate.trim().length > 0) {
      return candidate;
    }
  }
  return undefined;
}

const CLINE_MCP_SETTINGS = ['.cline', 'data', 'settings', 'cline_mcp_settings.json'];

export function discoverMcpConfigPaths(cwd = process.cwd(), homeDir = homedir()): string[] {
  const candidates = [
    join(cwd, '.mcp.json'),
    join(cwd, '.vscode', 'mcp.json'),
    join(cwd, '.cursor', 'mcp.json'),
    join(homeDir, '.cursor', 'mcp.json'),
    join(homeDir, '.claude.json'),
    join(homeDir, '.codeium', 'windsurf', 'mcp_config.json'),
    join(cwd, '.gemini', 'settings.json'),
    join(homeDir, '.gemini', 'settings.json'),
  ];

  if (process.platform === 'win32' && process.env.APPDATA) {
    candidates.push(join(process.env.APPDATA, 'Claude', 'claude_desktop_config.json'));
  } else if (process.platform === 'darwin') {
    candidates.push(
      join(homeDir, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json'),
    );
  } else {
    candidates.push(join(homeDir, '.config', 'Claude', 'claude_desktop_config.json'));
  }

  // audit-config uses the first match. Keep all existing clients ahead of Cline.
  const paths = [...candidates.filter((p) => existsSync(p)), ...discoverContinueJsonConfigs(cwd)];
  const cline = join(homeDir, ...CLINE_MCP_SETTINGS);
  if (existsSync(cline)) paths.push(cline);
  return paths;
}

/**
 * Continue picks up the JSON MCP configs (Claude Desktop, Cursor and Cline format) that are
 * copied into the workspace's `.continue/mcpServers/` folder. Its YAML block files there are
 * not JSON, so they are left out.
 */
function discoverContinueJsonConfigs(cwd: string): string[] {
  const dir = join(cwd, '.continue', 'mcpServers');
  let entries: Dirent[];
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return [];
  }
  return entries
    .filter((entry) => entry.isFile() && entry.name.toLowerCase().endsWith('.json'))
    .map((entry) => entry.name)
    .sort()
    .map((name) => join(dir, name));
}

export function identifyMcpConfigClient(
  configPath: string,
  cwd = process.cwd(),
  homeDir = homedir(),
): string {
  const abs = resolve(configPath);
  if (abs === resolve(cwd, '.mcp.json')) return 'Claude Code (project .mcp.json)';
  if (abs === resolve(cwd, '.vscode', 'mcp.json')) return 'VS Code (.vscode/mcp.json)';
  if (abs === resolve(cwd, '.cursor', 'mcp.json')) return 'Cursor (project .cursor/mcp.json)';
  if (abs === resolve(homeDir, '.cursor', 'mcp.json')) return 'Cursor (global ~/.cursor/mcp.json)';
  if (abs === resolve(homeDir, '.claude.json')) return 'Claude Code (~/.claude.json)';
  if (abs === resolve(homeDir, '.codeium', 'windsurf', 'mcp_config.json')) {
    return 'Windsurf (~/.codeium/windsurf/mcp_config.json)';
  }
  if (abs === resolve(cwd, '.gemini', 'settings.json')) {
    return 'Gemini CLI (project .gemini/settings.json)';
  }
  if (abs === resolve(homeDir, '.gemini', 'settings.json')) {
    return 'Gemini CLI (~/.gemini/settings.json)';
  }
  if (abs === resolve(homeDir, ...CLINE_MCP_SETTINGS)) {
    return 'Cline (~/.cline/data/settings/cline_mcp_settings.json)';
  }
  if (dirname(abs) === resolve(cwd, '.continue', 'mcpServers')) {
    return `Continue (.continue/mcpServers/${basename(abs)})`;
  }
  if (abs.toLowerCase().endsWith('claude_desktop_config.json')) return 'Claude Desktop';
  return 'MCP Config';
}

export interface AuditConfigOptions extends AuditOptions {
  live?: boolean;
  allowExecution?: boolean;
  timeoutMs?: number;
  maxMessageBytes?: number;
  allowUnsafeDestinations?: boolean;
  allowRedirects?: boolean;
  blockPrivateDestinations?: boolean;
}

export async function auditConfigFile(
  configPath: string,
  options: AuditConfigOptions = {},
): Promise<ConfigAuditReport> {
  const effectiveOptions = resolveEffectiveAuditOptions(options) as AuditConfigOptions;
  const absolutePath = resolve(configPath);
  const rawContent = readFileSync(absolutePath, 'utf8');
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(rawContent) as Record<string, unknown>;
  } catch (err) {
    throw new Error(
      `Invalid JSON in MCP config file "${absolutePath}": ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  const findings: Finding[] = [];
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Invalid MCP config shape in "${absolutePath}": root must be an object.`);
  }

  // Support both Claude/Cursor ("mcpServers") and VS Code ("servers") schemas
  const rawServers: Record<string, McpConfigServerEntry> = {};
  for (const key of ['mcpServers', 'servers']) {
    const value = parsed[key];
    if (value === undefined) continue;
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      findings.push({ ruleId: 'CFG-004', category: 'config', severity: 'medium', target: `$.${key}`, message: `"${key}" must be an object mapping server names to entries.`, suggestion: 'Use an object whose values are server configuration objects.' });
      continue;
    }
    Object.assign(rawServers, value as Record<string, McpConfigServerEntry>);
  }

  for (const [key, value] of Object.entries(parsed)) {
    if (key === 'mcpServers' || key === 'servers') {
      if (value && typeof value === 'object' && !Array.isArray(value)) {
        for (const [name, entry] of Object.entries(value)) {
          if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
            findings.push({ ruleId: 'CFG-004', category: 'config', severity: 'medium', target: `$.${key}.${name}`, message: `Server "${name}" must be an object.`, suggestion: 'Replace this value with a server configuration object.' });
            continue;
          }
          const e = entry as Record<string, unknown>;
          if (e.command !== undefined && (typeof e.command !== 'string' || !e.command.trim())) findings.push({ ruleId: 'CFG-004', category: 'config', severity: 'medium', target: `$.${key}.${name}.command`, message: 'command must be a non-empty string.', suggestion: 'Use a non-empty executable name.' });
          if (e.args !== undefined && (!Array.isArray(e.args) || e.args.some((arg) => typeof arg !== 'string'))) findings.push({ ruleId: 'CFG-004', category: 'config', severity: 'medium', target: `$.${key}.${name}.args`, message: 'args must be an array of strings.', suggestion: 'Remove non-string arguments and provide an array of strings.' });
          for (const field of ['env', 'headers']) {
            const block = e[field];
            if (block !== undefined && (!block || typeof block !== 'object' || Array.isArray(block) || Object.values(block as object).some((v) => typeof v !== 'string'))) findings.push({ ruleId: 'CFG-004', category: 'config', severity: 'medium', target: `$.${key}.${name}.${field}`, message: `${field} must be an object with string values.`, suggestion: 'Use a string-to-string object.' });
          }
          for (const field of ['url', 'httpUrl', 'serverUrl']) {
            if (e[field] !== undefined && (typeof e[field] !== 'string' || !/^https?:\/\//i.test(e[field] as string) || !URL.canParse(e[field] as string))) findings.push({ ruleId: 'CFG-004', category: 'config', severity: 'medium', target: `$.${key}.${name}.${field}`, message: `${field} must be a valid HTTP or HTTPS URL.`, suggestion: 'Provide an absolute http:// or https:// URL.' });
          }
          const rest = Object.fromEntries(Object.entries(entry).filter(([field]) => !['env', 'headers', 'args'].includes(field)));
          scanNestedConfigSecrets(rest, `$.${key}.${name}`, findings, new Set());
        }
      }
      continue;
    }
    scanNestedConfigSecrets(value, `$.${key}`, findings, new Set());
  }
  const servers: ConfigServerAuditSummary[] = [];
  let totalLiveTokens = 0;

  for (const [serverName, entry] of Object.entries(rawServers)) {
    if (!entry || typeof entry !== 'object') {
      findings.push({
        ruleId: 'CFG-004',
        category: 'config',
        severity: 'medium',
        target: `server:${serverName}`,
        message: `Server "${serverName}" has a non-object configuration entry.`,
        suggestion: 'Configure a valid object with either "command" (stdio) or "url" (HTTP/SSE).',
      });
      continue;
    }

    const disabled = Boolean(entry.disabled);
    const hasCommand = typeof entry.command === 'string' && entry.command.trim().length > 0;
    const remoteUrl = entryUrl(entry);
    const hasUrl = remoteUrl !== undefined;
    const transport: ConfigServerAuditSummary['transport'] = hasCommand
      ? 'stdio'
      : hasUrl
        ? 'http'
        : 'unknown';

    if (transport === 'unknown') {
      findings.push({
        ruleId: 'CFG-004',
        category: 'config',
        severity: 'medium',
        target: `server:${serverName}`,
        message: `Server "${serverName}" defines neither "command" nor "url".`,
        suggestion: 'Add a stdio "command" or remote "url" to this MCP server entry.',
      });
    }

    // CFG-001: Hardcoded secrets in env or headers
    for (const [blockName, block] of [
      ['env', entry.env],
      ['headers', entry.headers],
    ] as const) {
      if (block && typeof block === 'object') {
        for (const [key, val] of Object.entries(block)) {
          if (typeof val === 'string' && isHardcodedSecret(key, val)) {
            findings.push({
              ruleId: 'CFG-001',
              category: 'config',
              severity: 'critical',
              target: `server:${serverName}.${blockName}.${key}`,
              message: `Hardcoded secret detected in ${blockName}.${key} for server "${serverName}".`,
              suggestion: `Store "${key}" in your OS environment or secret manager and reference "\${${key}}" instead.`,
            });
          }
        }
      }
    }

    if (hasCommand && entry.command) {
      const args = Array.isArray(entry.args) && entry.args.every((arg) => typeof arg === 'string') ? entry.args as string[] : [];

      for (const index of args.keys()) {
        if (!isSecretArgument(args, index)) continue;
        findings.push({
          ruleId: 'CFG-001',
          category: 'config',
          severity: 'critical',
          target: `server:${serverName}.args[${index}]`,
          message: `Hardcoded secret detected in argument ${index} for server "${serverName}".`,
          suggestion: 'Remove the secret from command arguments and use a secret manager or environment variable instead.',
        });
      }

      // CFG-002: Unpinned npx package
      const unpinned = isUnpinnedNpxPackage(entry.command, args);
      if (unpinned) {
        findings.push({
          ruleId: 'CFG-002',
          category: 'config',
          severity: 'medium',
          target: `server:${serverName}`,
          message: `Unpinned npx package "${unpinned}" in server "${serverName}".`,
          suggestion: `Pin an explicit semver version (e.g., "${unpinned.replace(/@(latest|next|canary)$/i, '')}@1.0.0") to prevent unexpected tool changes.`,
        });
      }
      const runnerPin = unpinnedRunnerPackage(entry.command, args);
      if (runnerPin) {
        findings.push({
          ruleId: 'CFG-002',
          category: 'config',
          severity: 'medium',
          target: `server:${serverName}`,
          message: `Unpinned ${runnerPin.runner} package "${runnerPin.name}" in server "${serverName}".`,
          suggestion: `Pin an exact version with ${runnerPin.runner} (e.g., "${runnerPin.example}").`,
        });
      }

      // CFG-003: Shell wrappers
      const baseCmd = entry.command.replace(/^.*[/\\]/, '').toLowerCase();
      if (SHELL_WRAPPERS.has(baseCmd)) {
        findings.push({
          ruleId: 'CFG-003',
          category: 'config',
          severity: 'high',
          target: `server:${serverName}`,
          message: `Server "${serverName}" launches via shell wrapper "${entry.command}".`,
          suggestion: 'Invoke the executable directly (e.g., "node", "python", or the binary path) without a shell wrapper.',
        });
      }
    }

    // CFG-005: Plaintext HTTP URL
    if (remoteUrl && /^http:\/\//i.test(remoteUrl) && !isLocalhostUrl(remoteUrl)) {
      findings.push({
        ruleId: 'CFG-005',
        category: 'config',
        severity: 'medium',
        target: `server:${serverName}`,
        message: `Remote server "${serverName}" uses unencrypted HTTP (${remoteUrl}).`,
        suggestion: 'Use https:// for non-localhost remote MCP endpoints.',
      });
    }

    const summary: ConfigServerAuditSummary = {
      name: serverName,
      transport,
      command: entry.command,
      url: remoteUrl,
      disabled,
    };

    // HTTP probes contact remote services. Stdio probes execute configured code.
    if (options.live && !disabled && (transport === 'stdio' || transport === 'http')) {
      if (transport === 'stdio' && !options.allowExecution) {
        summary.liveSkipped = 'stdio execution requires explicit allowExecution';
        servers.push(summary);
        continue;
      }
      try {
        let snapshot: McpInspectionSnapshot | undefined;
        if (transport === 'stdio' && entry.command) {
          snapshot = await inspectStdioServer({
            command: entry.command,
            args: Array.isArray(entry.args) && entry.args.every((arg) => typeof arg === 'string') ? entry.args as string[] : [],
            env: entry.env,
            timeoutMs: options.timeoutMs,
            maxMessageBytes: options.maxMessageBytes ?? DEFAULT_MAX_MESSAGE_BYTES,
            maxPages: effectiveOptions.maxPages,
            maxItems: effectiveOptions.maxItems,
          });
        } else if (transport === 'http' && remoteUrl) {
          const mode: HttpTransportMode =
            entry.type === 'sse'
              ? 'sse'
              : entry.type === 'streamable-http'
                ? 'streamable-http'
                : 'auto';
          snapshot = await inspectHttpServer({
            url: remoteUrl,
            headers: entry.headers,
            transport: mode,
            timeoutMs: options.timeoutMs,
            maxMessageBytes: options.maxMessageBytes ?? DEFAULT_MAX_MESSAGE_BYTES,
            maxPages: effectiveOptions.maxPages,
            maxItems: effectiveOptions.maxItems,
            allowUnsafeDestinations: options.allowUnsafeDestinations,
            allowRedirects: options.allowRedirects,
            blockPrivateDestinations: options.blockPrivateDestinations,
          });
        }

        if (snapshot) {
          const report = analyzeSnapshot(snapshot, effectiveOptions);
          summary.liveReport = report;
          totalLiveTokens += report.tokens.totalTokens;

          for (const f of report.findings) {
            findings.push({
              ...f,
              target: `${serverName} -> ${f.target}`,
            });
          }
        }
      } catch (err) {
        summary.liveError = redactSensitiveText(err instanceof Error ? err.message : String(err));
      }
    }

    servers.push(summary);
  }

  const budgetExceeded =
    effectiveOptions.live === true &&
    effectiveOptions.maxTokens !== undefined &&
    totalLiveTokens > effectiveOptions.maxTokens;

  if (budgetExceeded && effectiveOptions.maxTokens !== undefined) {
    findings.push({
      ruleId: 'TOK-001',
      category: 'tokens',
      severity: 'high',
      target: 'config',
      message: `Combined context footprint across all MCP servers (~${totalLiveTokens} tokens) exceeds budget of ${effectiveOptions.maxTokens} tokens.`,
      suggestion: 'Disable unused MCP servers or trim high-token tool definitions.',
      details: { totalLiveTokens, maxTokens: effectiveOptions.maxTokens },
    });
  }

  const sorted = sortFindings(applyRulesetPolicy(findings, effectiveOptions.ruleset));
  const severityCounts = countSeverities(sorted);
  const { score, grade } = calculateHealthScore(severityCounts);
  const { passed, failureReasons } = evaluatePassStatus(sorted, effectiveOptions, budgetExceeded);

  return {
    toolVersion: TOOL_VERSION,
    timestamp: new Date().toISOString(),
    configPath: absolutePath,
    servers,
    totalLiveTokens,
    findings: sorted,
    severityCounts,
    score,
    grade,
    passed,
    failureReasons,
  };
}
