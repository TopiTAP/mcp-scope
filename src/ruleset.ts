import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import type {
  AuditOptions,
  CustomRuleDefinition,
  CustomRuleField,
  Finding,
  McpScopeRulesetConfig,
  McpTool,
  RuleCategory,
  RuleDefinition,
  RuleOverrideValue,
  Severity,
} from './types.js';

const VALID_SEVERITIES = new Set<Severity>(['critical', 'high', 'medium', 'low', 'info']);
const VALID_CATEGORIES = new Set<RuleCategory>(['security', 'schema', 'tokens', 'config']);
const VALID_FIELDS = new Set<CustomRuleField>(['name', 'description', 'schema', 'all']);

export const DEFAULT_RULESET_FILENAMES = ['mcp-scope.config.json', '.mcp-scoperc.json'];

export function discoverRulesetConfigPath(cwd = process.cwd()): string | undefined {
  for (const filename of DEFAULT_RULESET_FILENAMES) {
    const candidate = join(cwd, filename);
    if (existsSync(candidate)) {
      return candidate;
    }
  }
  return undefined;
}

function validateCustomRule(raw: unknown, index: number): CustomRuleDefinition {
  if (!raw || typeof raw !== 'object') {
    throw new Error(`customRules[${index}] must be an object.`);
  }
  const obj = raw as Record<string, unknown>;
  const id = typeof obj.id === 'string' ? obj.id.trim() : '';
  const title = typeof obj.title === 'string' ? obj.title.trim() : '';
  const severity = obj.severity as Severity;
  const pattern = typeof obj.pattern === 'string' ? obj.pattern : '';

  if (!id) throw new Error(`customRules[${index}].id must be a non-empty string.`);
  if (!title) throw new Error(`customRules[${index}].title must be a non-empty string.`);
  if (!VALID_SEVERITIES.has(severity)) {
    throw new Error(`customRules[${index}].severity "${String(obj.severity)}" is invalid.`);
  }
  if (!pattern) throw new Error(`customRules[${index}].pattern must be a non-empty regex string.`);

  const flags = typeof obj.flags === 'string' ? obj.flags : 'i';
  try {
    new RegExp(pattern, flags);
  } catch (err) {
    throw new Error(
      `customRules[${index}].pattern is not a valid RegExp: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  let category: RuleCategory = 'security';
  if (obj.category !== undefined) {
    if (!VALID_CATEGORIES.has(obj.category as RuleCategory)) {
      throw new Error(`customRules[${index}].category "${String(obj.category)}" is invalid.`);
    }
    category = obj.category as RuleCategory;
  }

  let mode: 'forbid' | 'require' = 'forbid';
  if (obj.mode !== undefined) {
    if (obj.mode !== 'forbid' && obj.mode !== 'require') {
      throw new Error(`customRules[${index}].mode must be "forbid" or "require".`);
    }
    mode = obj.mode;
  }

  let fields: CustomRuleField[] = ['name', 'description'];
  if (obj.fields !== undefined) {
    if (!Array.isArray(obj.fields) || obj.fields.length === 0) {
      throw new Error(`customRules[${index}].fields must be a non-empty array.`);
    }
    for (const f of obj.fields) {
      if (!VALID_FIELDS.has(f as CustomRuleField)) {
        throw new Error(`customRules[${index}].fields contains invalid field "${String(f)}".`);
      }
    }
    fields = obj.fields as CustomRuleField[];
  }

  return {
    id,
    title,
    description: typeof obj.description === 'string' ? obj.description : undefined,
    severity,
    category,
    pattern,
    flags,
    mode,
    fields,
    suggestion: typeof obj.suggestion === 'string' ? obj.suggestion : undefined,
  };
}

export function loadRulesetConfig(configPath: string): McpScopeRulesetConfig {
  const absolutePath = resolve(configPath);
  const raw = readFileSync(absolutePath, 'utf8');
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(
      `Invalid JSON in ruleset config "${absolutePath}": ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Ruleset config "${absolutePath}" must be a JSON object.`);
  }

  const obj = parsed as Record<string, unknown>;
  const config: McpScopeRulesetConfig = {};

  for (const numKey of ['maxTokens', 'maxToolTokens', 'maxToolsCount'] as const) {
    if (obj[numKey] !== undefined) {
      if (typeof obj[numKey] !== 'number' || !Number.isInteger(obj[numKey]) || (obj[numKey] as number) < 0) {
        throw new Error(`"${numKey}" in "${absolutePath}" must be a non-negative integer.`);
      }
      config[numKey] = obj[numKey] as number;
    }
  }

  if (obj.failOn !== undefined) {
    if (!VALID_SEVERITIES.has(obj.failOn as Severity)) {
      throw new Error(`Invalid "failOn" value "${String(obj.failOn)}" in "${absolutePath}".`);
    }
    config.failOn = obj.failOn as Severity;
  }

  if (obj.rules !== undefined) {
    if (!obj.rules || typeof obj.rules !== 'object' || Array.isArray(obj.rules)) {
      throw new Error(`"rules" in "${absolutePath}" must be an object mapping rule IDs.`);
    }
    config.rules = obj.rules as Record<string, RuleOverrideValue>;
  }

  if (obj.ignore !== undefined) {
    if (!obj.ignore || typeof obj.ignore !== 'object' || Array.isArray(obj.ignore)) {
      throw new Error(`"ignore" in "${absolutePath}" must be an object.`);
    }
    const ig = obj.ignore as Record<string, unknown>;
    config.ignore = {
      rules: Array.isArray(ig.rules) ? ig.rules.map(String) : undefined,
      tools: Array.isArray(ig.tools) ? ig.tools.map(String) : undefined,
      targets: Array.isArray(ig.targets) ? ig.targets.map(String) : undefined,
    };
  }

  if (obj.customRules !== undefined) {
    if (!Array.isArray(obj.customRules)) {
      throw new Error(`"customRules" in "${absolutePath}" must be an array.`);
    }
    config.customRules = obj.customRules.map((item, idx) => validateCustomRule(item, idx));
  }

  return config;
}

export function resolveEffectiveAuditOptions(
  options: AuditOptions = {},
  ruleset?: McpScopeRulesetConfig,
): AuditOptions {
  const effectiveRuleset = options.ruleset ?? ruleset;
  if (!effectiveRuleset) return options;

  return {
    ...options,
    ruleset: effectiveRuleset,
    maxTokens: options.maxTokens ?? effectiveRuleset.maxTokens,
    maxToolTokens: options.maxToolTokens ?? effectiveRuleset.maxToolTokens,
    maxToolsCount: options.maxToolsCount ?? effectiveRuleset.maxToolsCount,
    failOn: options.failOn ?? effectiveRuleset.failOn,
  };
}

function globMatches(pattern: string, value: string): boolean {
  if (pattern === value) return true;
  if (!pattern.includes('*')) return false;
  const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
  return new RegExp(`^${escaped}$`).test(value);
}

function isRuleEnabled(ruleId: string, ruleset?: McpScopeRulesetConfig): boolean {
  if (!ruleset) return true;
  if (ruleset.ignore?.rules?.some((r) => globMatches(r, ruleId))) return false;
  const override = ruleset.rules?.[ruleId];
  if (override === false || override === 'off') return false;
  if (override && typeof override === 'object' && override.enabled === false) return false;
  return true;
}

function resolveRuleSeverity(
  ruleId: string,
  defaultSeverity: Severity,
  ruleset?: McpScopeRulesetConfig,
): Severity {
  const override = ruleset?.rules?.[ruleId];
  if (typeof override === 'string' && override !== 'off' && VALID_SEVERITIES.has(override)) {
    return override;
  }
  if (override && typeof override === 'object' && override.severity && VALID_SEVERITIES.has(override.severity)) {
    return override.severity;
  }
  return defaultSeverity;
}

function isTargetIgnored(target: string, ruleset?: McpScopeRulesetConfig): boolean {
  if (!ruleset?.ignore) return false;

  if (ruleset.ignore.targets?.some((pat) => globMatches(pat, target))) {
    return true;
  }

  if (ruleset.ignore.tools && ruleset.ignore.tools.length > 0) {
    // Match "tool:<name>" or "<server> -> tool:<name>[.prop]"
    const toolMatch = /(?:^|\s->\s)tool:([^.]+)/.exec(target);
    if (toolMatch?.[1]) {
      const toolName = toolMatch[1];
      if (ruleset.ignore.tools.some((pat) => globMatches(pat, toolName))) {
        return true;
      }
    }
  }

  return false;
}

export function evaluateCustomRules(
  tools: McpTool[],
  customRules: CustomRuleDefinition[] = [],
  ruleset?: McpScopeRulesetConfig,
): Finding[] {
  const findings: Finding[] = [];

  for (const rule of customRules) {
    if (!isRuleEnabled(rule.id, ruleset)) continue;

    // Strip sticky/global flags before repeated .test() calls
    const safeFlags = (rule.flags ?? 'i').replace(/[gy]/g, '');
    const regex = new RegExp(rule.pattern, safeFlags);
    const fields = rule.fields ?? ['name', 'description'];
    const mode = rule.mode ?? 'forbid';
    const severity = resolveRuleSeverity(rule.id, rule.severity, ruleset);
    const category = rule.category ?? 'security';

    for (const tool of tools) {
      const parts: string[] = [];
      if (fields.includes('all') || fields.includes('name')) {
        parts.push(tool.name ?? '');
      }
      if (fields.includes('all') || fields.includes('description')) {
        parts.push(tool.description ?? '');
      }
      if (fields.includes('all') || fields.includes('schema')) {
        parts.push(JSON.stringify(tool.inputSchema ?? {}));
      }
      const haystack = parts.join('\n');
      const matched = regex.test(haystack);

      if ((mode === 'forbid' && matched) || (mode === 'require' && !matched)) {
        const target = `tool:${tool.name || '<unnamed>'}`;
        findings.push({
          ruleId: rule.id,
          category,
          severity,
          target,
          message:
            mode === 'forbid'
              ? `${rule.title}: matched pattern /${rule.pattern}/ on tool "${tool.name}".`
              : `${rule.title}: missing required pattern /${rule.pattern}/ on tool "${tool.name}".`,
          suggestion:
            rule.suggestion ??
            rule.description ??
            `Update tool "${tool.name}" to satisfy custom rule ${rule.id}.`,
        });
      }
    }
  }

  return findings;
}

export function applyRulesetPolicy(
  findings: Finding[],
  ruleset?: McpScopeRulesetConfig,
): Finding[] {
  if (!ruleset) return findings;

  const filtered: Finding[] = [];
  for (const finding of findings) {
    if (!isRuleEnabled(finding.ruleId, ruleset)) continue;
    if (isTargetIgnored(finding.target, ruleset)) continue;

    const effectiveSeverity = resolveRuleSeverity(finding.ruleId, finding.severity, ruleset);
    filtered.push(
      effectiveSeverity === finding.severity
        ? finding
        : { ...finding, severity: effectiveSeverity },
    );
  }
  return filtered;
}

export function toCustomRuleDefinitions(customRules: CustomRuleDefinition[] = []): RuleDefinition[] {
  return customRules.map((r) => ({
    id: r.id,
    category: r.category ?? 'security',
    severity: r.severity,
    title: r.title,
    description: r.description ?? `Custom rule (${r.mode ?? 'forbid'} /${r.pattern}/).`,
  }));
}

export function createStarterRulesetJson(): string {
  const starter: McpScopeRulesetConfig = {
    maxTokens: 4000,
    maxToolTokens: 500,
    failOn: 'high',
    rules: {
      'SCHEMA-008': 'low',
      'TOK-003': true,
    },
    ignore: {
      rules: [],
      tools: [],
      targets: [],
    },
    customRules: [
      {
        id: 'ORG-001',
        title: 'Disallow internal hostnames or TODO notes in tool metadata',
        severity: 'medium',
        category: 'security',
        pattern: '(\\.internal\\b|localhost:\\d+|TODO|FIXME)',
        flags: 'i',
        mode: 'forbid',
        fields: ['description', 'schema'],
        suggestion: 'Remove internal hostnames and draft TODO notes before publishing MCP tools.',
      },
    ],
  };

  return `${JSON.stringify(starter, null, 2)}\n`;
}
