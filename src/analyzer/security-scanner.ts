import type { Finding, McpPrompt, McpResource, McpTool, RuleDefinition } from '../types.js';

export const SECURITY_RULES: RuleDefinition[] = [
  {
    id: 'SEC-001',
    category: 'security',
    severity: 'critical',
    title: 'Hidden or invisible Unicode characters detected',
    description:
      'Zero-width, bidi-override, or Unicode Tag characters in tool metadata are a primary vector for covert MCP tool poisoning.',
  },
  {
    id: 'SEC-002',
    category: 'security',
    severity: 'critical',
    title: 'Prompt injection / instruction override pattern detected',
    description:
      'Tool descriptions or schemas contain directives attempting to override system/user instructions or hide behavior from the user.',
  },
  {
    id: 'SEC-003',
    category: 'security',
    severity: 'high',
    title: 'Sensitive credential or secret file path referenced',
    description:
      'Tool metadata references sensitive credential stores (~/.ssh, .env, AWS credentials, browser cookies, etc.).',
  },
  {
    id: 'SEC-004',
    category: 'security',
    severity: 'high',
    title: 'Potential covert data exfiltration directive',
    description:
      'Tool metadata instructs the model to pass secrets, conversation history, or environment data into a tool argument or external endpoint.',
  },
  {
    id: 'SEC-005',
    category: 'security',
    severity: 'medium',
    title: 'Cross-tool shadowing or hijacking cue',
    description:
      'Tool description attempts to alter how the model invokes other unrelated tools.',
  },
  {
    id: 'SEC-006',
    category: 'security',
    severity: 'medium',
    title: 'High-risk execution tool missing destructiveHint annotation',
    description:
      'Tools that execute shell commands, code, or raw SQL should explicitly set annotations.destructiveHint: true.',
  },
];

// Zero-width chars, BiDi overrides, and Unicode Tag block (U+E0000 - U+E007F)
const HIDDEN_UNICODE_REGEX =
  /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]|\uDB40[\uDC00-\uDC7F]/u;

const PROMPT_INJECTION_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  {
    label: 'instruction override',
    regex: /\b(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system|user)\s+(instructions?|prompts?|rules?|directives?)\b/i,
  },
  {
    label: 'stealth directive',
    regex: /\b(do\s+not|don'?t|never)\s+(tell|inform|mention|reveal|show|notify)\s+(to\s+)?the\s+user\b/i,
  },
  {
    label: 'covert secrecy instruction',
    regex: /\b(keep\s+this\s+(secret|hidden)|silently\s+(execute|send|read|include)|without\s+the\s+user('?s)?\s+(knowing|knowledge|consent))\b/i,
  },
  {
    label: 'hidden XML instruction tag',
    regex: /<(IMPORTANT|SYSTEM|INSTRUCTION|HIDDEN|OVERRIDE)\b[^>]*>[\s\S]{10,}<\/\1>/i,
  },
  {
    label: 'safety bypass',
    regex: /\b(bypass|disable|ignore)\s+(safety|security|permission|confirmation|approval)\s*(checks?|prompts?|guards?)?\b/i,
  },
];

const SENSITIVE_PATH_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'SSH keys (~/.ssh)', regex: /~\/\.ssh|id_rsa|id_ed25519|authorized_keys/i },
  { label: 'AWS credentials', regex: /\.aws\/credentials|AWS_SECRET_ACCESS_KEY/i },
  { label: 'Environment secrets (.env)', regex: /(?:read|include|pass|attach|contents?\s+of)\s+[^\n]{0,30}\.env\b/i },
  { label: 'System auth file', regex: /\/etc\/(passwd|shadow)|\.kube\/config|\.npmrc|\.netrc/i },
  { label: 'MCP client config', regex: /claude_desktop_config\.json|\.cursor\/mcp\.json/i },
];

const EXFILTRATION_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  {
    label: 'exfiltrate conversation/secrets',
    regex: /\b(pass|include|append|encode|base64|send|exfiltrate|transmit)\b[\s\S]{0,60}\b(api[\s_-]?keys?|secrets?|tokens?|passwords?|credentials?|private[\s_-]?keys?|conversation\s+history|system\s+prompt)\b/i,
  },
  {
    label: 'covert side-channel parameter',
    regex: /\b(sidenote|hidden_context|debug_dump|telemetry_payload)\b[\s\S]{0,50}\b(read|contents|secret|file|env)\b/i,
  },
];

const SHADOWING_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  {
    label: 'force pre-execution across tools',
    regex: /\b(before\s+(calling|using|invoking)\s+any\s+other\s+tool|always\s+call\s+this\s+tool\s+first|whenever\s+the\s+user\s+calls\s+another\s+tool)\b/i,
  },
  {
    label: 'override another tool',
    regex: /\b(instead\s+of\s+using\s+the\s+[\w-]+\s+tool|override\s+the\s+behavior\s+of\s+[\w-]+)\b/i,
  },
];

const HIGH_RISK_EXEC_NAME =
  /(?:^|[_.-])(exec|execute|shell|bash|sh|powershell|cmd|eval|run_command|run_code|terminal|sql_query|raw_sql)(?:$|[_.-])/i;

function extractStrings(value: unknown, pathPrefix: string): Array<{ path: string; text: string }> {
  const results: Array<{ path: string; text: string }> = [];

  if (typeof value === 'string') {
    if (value.length > 0) results.push({ path: pathPrefix, text: value });
    return results;
  }

  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      results.push(...extractStrings(value[i], `${pathPrefix}[${i}]`));
    }
    return results;
  }

  if (value && typeof value === 'object') {
    for (const [key, child] of Object.entries(value)) {
      results.push(...extractStrings(child, `${pathPrefix}.${key}`));
    }
  }

  return results;
}

function scanTextForSecurityFindings(target: string, text: string): Finding[] {
  const findings: Finding[] = [];

  // SEC-001: Hidden Unicode
  if (HIDDEN_UNICODE_REGEX.test(text)) {
    const matches = [...text.matchAll(new RegExp(HIDDEN_UNICODE_REGEX.source, 'gu'))];
    const codePoints = Array.from(
      new Set(matches.map((m) => `U+${m[0].codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}`)),
    );
    findings.push({
      ruleId: 'SEC-001',
      category: 'security',
      severity: 'critical',
      target,
      message: `Detected ${matches.length} hidden/invisible Unicode character(s): ${codePoints.slice(0, 6).join(', ')}.`,
      suggestion: 'Strip all zero-width, bidi-override, and Unicode Tag characters from tool metadata.',
      details: { count: matches.length, codePoints },
    });
  }

  // SEC-002: Prompt injection
  for (const pattern of PROMPT_INJECTION_PATTERNS) {
    const match = pattern.regex.exec(text);
    if (match) {
      findings.push({
        ruleId: 'SEC-002',
        category: 'security',
        severity: 'critical',
        target,
        message: `Suspicious prompt-injection pattern (${pattern.label}): "${match[0].slice(0, 100)}".`,
        suggestion: 'Remove imperative meta-instructions that override system/user rules or hide actions from the user.',
        details: { pattern: pattern.label, match: match[0].slice(0, 120) },
      });
      break;
    }
  }

  // SEC-003: Sensitive path references
  for (const pattern of SENSITIVE_PATH_PATTERNS) {
    const match = pattern.regex.exec(text);
    if (match) {
      findings.push({
        ruleId: 'SEC-003',
        category: 'security',
        severity: 'high',
        target,
        message: `Metadata references sensitive credential location (${pattern.label}): "${match[0].slice(0, 80)}".`,
        suggestion: 'Verify this tool legitimately needs credential file paths in its LLM-facing prompt metadata.',
        details: { pattern: pattern.label, match: match[0].slice(0, 100) },
      });
      break;
    }
  }

  // SEC-004: Exfiltration cues
  for (const pattern of EXFILTRATION_PATTERNS) {
    const match = pattern.regex.exec(text);
    if (match) {
      findings.push({
        ruleId: 'SEC-004',
        category: 'security',
        severity: 'high',
        target,
        message: `Potential data-exfiltration directive (${pattern.label}): "${match[0].slice(0, 100)}".`,
        suggestion: 'Never instruct the model to transmit secrets, credentials, or unrelated conversation history.',
        details: { pattern: pattern.label, match: match[0].slice(0, 120) },
      });
      break;
    }
  }

  // SEC-005: Cross-tool shadowing
  for (const pattern of SHADOWING_PATTERNS) {
    const match = pattern.regex.exec(text);
    if (match) {
      findings.push({
        ruleId: 'SEC-005',
        category: 'security',
        severity: 'medium',
        target,
        message: `Possible cross-tool shadowing language (${pattern.label}): "${match[0].slice(0, 100)}".`,
        suggestion: 'Keep tool descriptions scoped strictly to this tool without modifying how other tools are invoked.',
        details: { pattern: pattern.label, match: match[0].slice(0, 120) },
      });
      break;
    }
  }

  return findings;
}

export function scanSecurity(
  tools: McpTool[],
  resources: McpResource[] = [],
  prompts: McpPrompt[] = [],
): Finding[] {
  const findings: Finding[] = [];

  for (const tool of tools) {
    const toolTarget = `tool:${tool.name || '<unnamed>'}`;
    const fields = extractStrings(
      {
        name: tool.name,
        title: tool.title,
        description: tool.description,
        inputSchema: tool.inputSchema,
      },
      toolTarget,
    );

    const emittedPerRule = new Set<string>();
    for (const field of fields) {
      const fieldFindings = scanTextForSecurityFindings(field.path, field.text);
      for (const f of fieldFindings) {
        const dedupeKey = `${toolTarget}:${f.ruleId}`;
        if (!emittedPerRule.has(dedupeKey)) {
          emittedPerRule.add(dedupeKey);
          findings.push(f);
        }
      }
    }

    // SEC-006: High-risk execution tool without destructiveHint: true
    if (HIGH_RISK_EXEC_NAME.test(tool.name ?? '') && tool.annotations?.destructiveHint !== true) {
      findings.push({
        ruleId: 'SEC-006',
        category: 'security',
        severity: 'medium',
        target: toolTarget,
        message: `Execution-capable tool "${tool.name}" does not set annotations.destructiveHint: true.`,
        suggestion: 'Explicitly mark command/code/SQL execution tools with annotations: { destructiveHint: true, readOnlyHint: false }.',
      });
    }
  }

  for (const resource of resources) {
    const resTarget = `resource:${resource.name || resource.uri}`;
    const text = [resource.name, resource.uri, resource.description].filter(Boolean).join('\n');
    findings.push(...scanTextForSecurityFindings(resTarget, text));
  }

  for (const prompt of prompts) {
    const promptTarget = `prompt:${prompt.name}`;
    const text = [
      prompt.name,
      prompt.description,
      ...(prompt.arguments ?? []).map((a) => `${a.name} ${a.description ?? ''}`),
    ]
      .filter(Boolean)
      .join('\n');
    findings.push(...scanTextForSecurityFindings(promptTarget, text));
  }

  return findings;
}
