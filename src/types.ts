export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type RuleCategory = 'security' | 'schema' | 'tokens' | 'config';

export interface RuleDefinition {
  id: string;
  category: RuleCategory;
  severity: Severity;
  title: string;
  description: string;
}

export interface Finding {
  ruleId: string;
  category: RuleCategory;
  severity: Severity;
  target: string;
  message: string;
  suggestion?: string;
  details?: Record<string, unknown>;
}

export interface JsonSchemaProperty {
  type?: string | string[];
  description?: string;
  enum?: unknown[];
  const?: unknown;
  default?: unknown;
  items?: JsonSchemaProperty;
  properties?: Record<string, JsonSchemaProperty>;
  required?: string[];
  additionalProperties?: boolean | JsonSchemaProperty;
  anyOf?: JsonSchemaProperty[];
  oneOf?: JsonSchemaProperty[];
  allOf?: JsonSchemaProperty[];
  $ref?: string;
  [key: string]: unknown;
}

export interface McpToolAnnotations {
  title?: string;
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
  [key: string]: unknown;
}

export interface McpTool {
  name: string;
  title?: string;
  description?: string;
  inputSchema?: JsonSchemaProperty;
  outputSchema?: JsonSchemaProperty;
  annotations?: McpToolAnnotations;
  [key: string]: unknown;
}

export interface McpResource {
  uri: string;
  name: string;
  description?: string;
  mimeType?: string;
  [key: string]: unknown;
}

export interface McpPromptArgument {
  name: string;
  description?: string;
  required?: boolean;
}

export interface McpPrompt {
  name: string;
  description?: string;
  arguments?: McpPromptArgument[];
  [key: string]: unknown;
}

export interface McpServerInfo {
  name: string;
  version?: string;
  protocolVersion?: string;
  [key: string]: unknown;
}

export type McpTransport = 'stdio' | 'streamable-http' | 'sse' | 'manifest' | 'config';

export interface McpInspectionSnapshot {
  source: string;
  transport: McpTransport;
  serverInfo?: McpServerInfo;
  capabilities?: Record<string, unknown>;
  instructions?: string;
  tools: McpTool[];
  resources: McpResource[];
  prompts: McpPrompt[];
  incompleteReasons?: string[];
  stderr?: string;
  durationMs: number;
}

export interface ToolTokenBreakdown {
  name: string;
  totalTokens: number;
  descriptionTokens: number;
  schemaTokens: number;
  parameterCount: number;
  sharePercent: number;
}

export interface TokenProfile {
  totalTokens: number;
  toolsTokens: number;
  resourcesTokens: number;
  promptsTokens: number;
  averageTokensPerTool: number;
  maxTokensBudget?: number;
  budgetExceeded: boolean;
  tools: ToolTokenBreakdown[];
  calibrationFactor: number;
  estimateNote: string;
}

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export type HealthGrade = 'A' | 'B' | 'C' | 'D' | 'F';

export interface AuditReport {
  toolVersion: string;
  timestamp: string;
  source: string;
  transport: McpTransport;
  serverInfo?: McpServerInfo;
  durationMs: number;
  counts: {
    tools: number;
    resources: number;
    prompts: number;
  };
  coverage?: {
    assessed: string[];
    notAssessed: string[];
    contentFetched: false;
    findingClassification: 'heuristic';
    incompleteReasons?: string[];
  };
  tokens: TokenProfile;
  findings: Finding[];
  severityCounts: SeverityCounts;
  score: number;
  grade: HealthGrade;
  passed: boolean;
  failureReasons: string[];
  customRules?: RuleDefinition[];
}

export type RuleOverrideValue =
  | boolean
  | 'off'
  | Severity
  | {
      enabled?: boolean;
      severity?: Severity;
    };

export type CustomRuleField = 'name' | 'description' | 'schema' | 'all';

export interface CustomRuleDefinition {
  id: string;
  title: string;
  description?: string;
  severity: Severity;
  category?: RuleCategory;
  pattern: string;
  flags?: string;
  mode?: 'forbid' | 'require';
  fields?: CustomRuleField[];
  suggestion?: string;
}

export interface RulesetIgnoreConfig {
  rules?: string[];
  tools?: string[];
  targets?: string[];
}

export interface McpScopeRulesetConfig {
  maxTokens?: number;
  maxToolTokens?: number;
  maxToolsCount?: number;
  failOn?: Severity;
  rules?: Record<string, RuleOverrideValue>;
  ignore?: RulesetIgnoreConfig;
  customRules?: CustomRuleDefinition[];
}

export interface AuditOptions {
  maxTokens?: number;
  failOn?: Severity;
  maxToolTokens?: number;
  maxToolsCount?: number;
  ruleset?: McpScopeRulesetConfig;
  rulesetPath?: string;
  maxPages?: number;
  maxItems?: number;
  tokenCalibrationFactor?: number;
}

export interface McpConfigServerEntry {
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  url?: string;
  headers?: Record<string, string>;
  type?: string;
  disabled?: boolean;
  [key: string]: unknown;
}

export interface ConfigServerAuditSummary {
  name: string;
  transport: 'stdio' | 'http' | 'unknown';
  command?: string;
  url?: string;
  disabled: boolean;
  liveReport?: AuditReport;
  liveError?: string;
  liveSkipped?: string;
}

export interface ConfigAuditReport {
  toolVersion: string;
  timestamp: string;
  configPath: string;
  servers: ConfigServerAuditSummary[];
  totalLiveTokens: number;
  findings: Finding[];
  severityCounts: SeverityCounts;
  score: number;
  grade: HealthGrade;
  passed: boolean;
  failureReasons: string[];
  customRules?: RuleDefinition[];
}

export type OutputFormat = 'terminal' | 'json' | 'markdown' | 'sarif' | 'html';

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};
