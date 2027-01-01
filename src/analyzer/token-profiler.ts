import {
  estimatePromptTokens,
  estimateResourceTokens,
  estimateToolTokens,
} from '../tokens.js';
import type {
  AuditOptions,
  Finding,
  McpPrompt,
  McpResource,
  McpTool,
  RuleDefinition,
  TokenProfile,
  ToolTokenBreakdown,
} from '../types.js';

export const TOKEN_RULES: RuleDefinition[] = [
  {
    id: 'TOK-001',
    category: 'tokens',
    severity: 'high',
    title: 'Server context token budget exceeded',
    description: 'Total token cost of exposed MCP tools/resources/prompts exceeds the configured --max-tokens budget.',
  },
  {
    id: 'TOK-002',
    category: 'tokens',
    severity: 'medium',
    title: 'Bloated individual tool definition',
    description: 'A single tool consumes excessive context tokens (default > 500 tokens), inflating every LLM turn.',
  },
  {
    id: 'TOK-003',
    category: 'tokens',
    severity: 'low',
    title: 'Overly verbose tool description',
    description: 'Tool descriptions over 1,200 characters add heavy prompt overhead and dilute LLM attention.',
  },
  {
    id: 'TOK-004',
    category: 'tokens',
    severity: 'medium',
    title: 'Excessive tool count on a single server',
    description: 'Exposing more than 40 tools from one MCP server increases context bloat and tool-selection errors.',
  },
];

const DEFAULT_MAX_TOOL_TOKENS = 500;
const DEFAULT_MAX_TOOLS_COUNT = 40;
const MAX_DESCRIPTION_CHARS = 1200;

export function profileTokens(
  tools: McpTool[],
  resources: McpResource[] = [],
  prompts: McpPrompt[] = [],
  options: AuditOptions = {},
): { profile: TokenProfile; findings: Finding[] } {
  const findings: Finding[] = [];
  const maxToolTokens = options.maxToolTokens ?? DEFAULT_MAX_TOOL_TOKENS;
  const maxToolsCount = options.maxToolsCount ?? DEFAULT_MAX_TOOLS_COUNT;
  const calibrationFactor = options.tokenCalibrationFactor ?? 1;
  if (!Number.isFinite(calibrationFactor) || calibrationFactor <= 0 || calibrationFactor > 100) throw new Error('tokenCalibrationFactor must be greater than 0 and at most 100');

  const rawBreakdowns: Array<Omit<ToolTokenBreakdown, 'sharePercent'>> = [];
  let toolsTokens = 0;

  for (const tool of tools) {
    const estimate = estimateToolTokens(tool);
    const totalTokens = Math.max(1, Math.round(estimate.totalTokens * calibrationFactor));
    const descriptionTokens = Math.round(estimate.descriptionTokens * calibrationFactor);
    const schemaTokens = Math.round(estimate.schemaTokens * calibrationFactor);
    toolsTokens += totalTokens;

    const paramCount =
      tool.inputSchema?.properties && typeof tool.inputSchema.properties === 'object'
        ? Object.keys(tool.inputSchema.properties).length
        : 0;

    rawBreakdowns.push({
      name: tool.name || '<unnamed>',
      totalTokens,
      descriptionTokens,
      schemaTokens,
      parameterCount: paramCount,
    });

    const target = `tool:${tool.name || '<unnamed>'}`;

    if (totalTokens > maxToolTokens) {
      findings.push({
        ruleId: 'TOK-002',
        category: 'tokens',
        severity: 'medium',
        target,
        message: `Tool "${tool.name}" consumes ~${totalTokens} tokens (threshold: ${maxToolTokens}).`,
        suggestion: 'Shorten verbose descriptions, remove redundant examples, or simplify large nested schemas.',
        details: { totalTokens, descriptionTokens, schemaTokens, threshold: maxToolTokens },
      });
    }

    if (typeof tool.description === 'string' && tool.description.length > MAX_DESCRIPTION_CHARS) {
      findings.push({
        ruleId: 'TOK-003',
        category: 'tokens',
        severity: 'low',
        target,
        message: `Tool "${tool.name}" description is ${tool.description.length} characters (~${descriptionTokens} tokens).`,
        suggestion: `Keep tool descriptions concise (under ${MAX_DESCRIPTION_CHARS} chars) and move long docs to resources.`,
        details: { chars: tool.description.length, descriptionTokens },
      });
    }
  }

  let resourcesTokens = 0;
  for (const resource of resources) {
    resourcesTokens += Math.round(estimateResourceTokens(resource) * calibrationFactor);
  }

  let promptsTokens = 0;
  for (const prompt of prompts) {
    promptsTokens += Math.round(estimatePromptTokens(prompt) * calibrationFactor);
  }

  const totalTokens = toolsTokens + resourcesTokens + promptsTokens;
  const toolBreakdowns: ToolTokenBreakdown[] = rawBreakdowns
    .map((item) => ({
      ...item,
      sharePercent: totalTokens > 0 ? Number(((item.totalTokens / totalTokens) * 100).toFixed(1)) : 0,
    }))
    .sort((a, b) => b.totalTokens - a.totalTokens);

  if (tools.length > maxToolsCount) {
    findings.push({
      ruleId: 'TOK-004',
      category: 'tokens',
      severity: 'medium',
      target: 'server',
      message: `Server exposes ${tools.length} tools (recommended <= ${maxToolsCount}), consuming ~${toolsTokens} tokens.`,
      suggestion: 'Consolidate overlapping tools or split large servers into focused domain-specific servers.',
      details: { toolCount: tools.length, threshold: maxToolsCount, toolsTokens },
    });
  }

  const budgetExceeded =
    options.maxTokens !== undefined && totalTokens > options.maxTokens;

  if (budgetExceeded && options.maxTokens !== undefined) {
    findings.push({
      ruleId: 'TOK-001',
      category: 'tokens',
      severity: 'high',
      target: 'server',
      message: `Total context footprint (~${totalTokens} tokens) exceeds budget of ${options.maxTokens} tokens.`,
      suggestion: 'Reduce tool count or trim top token-heavy tool schemas and descriptions.',
      details: { totalTokens, maxTokens: options.maxTokens, overBy: totalTokens - options.maxTokens },
    });
  }

  const profile: TokenProfile = {
    totalTokens,
    toolsTokens,
    resourcesTokens,
    promptsTokens,
    averageTokensPerTool: tools.length > 0 ? Math.round(toolsTokens / tools.length) : 0,
    maxTokensBudget: options.maxTokens,
    budgetExceeded,
    tools: toolBreakdowns,
    calibrationFactor,
    estimateNote: 'Heuristic estimate from canonical serialized tool definitions; tokenizer family and host/model framing vary. Calibration factor is user-supplied.',
  };

  return { profile, findings };
}
