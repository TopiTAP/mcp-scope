import {
  SEVERITY_ORDER,
  type AuditOptions,
  type AuditReport,
  type Finding,
  type HealthGrade,
  type McpInspectionSnapshot,
  type RuleDefinition,
  type Severity,
  type SeverityCounts,
} from '../types.js';
import {
  applyRulesetPolicy,
  evaluateCustomRules,
  resolveEffectiveAuditOptions,
  toCustomRuleDefinitions,
} from '../ruleset.js';
import { TOOL_VERSION } from '../version.js';
import { SCHEMA_RULES, lintToolSchemas } from './schema-linter.js';
import { SECURITY_RULES, scanSecurity } from './security-scanner.js';
import { TOKEN_RULES, profileTokens } from './token-profiler.js';

export { TOOL_VERSION };

export const CORE_RULES: RuleDefinition[] = [
  ...SECURITY_RULES,
  ...SCHEMA_RULES,
  ...TOKEN_RULES,
];

export function countSeverities(findings: Finding[]): SeverityCounts {
  const counts: SeverityCounts = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  for (const finding of findings) {
    counts[finding.severity]++;
  }
  return counts;
}

export function calculateHealthScore(counts: SeverityCounts): { score: number; grade: HealthGrade } {
  const penalty =
    counts.critical * 30 +
    counts.high * 15 +
    counts.medium * 6 +
    counts.low * 2;
  const score = Math.max(0, Math.min(100, 100 - penalty));

  let grade: HealthGrade;
  if (score >= 90) grade = 'A';
  else if (score >= 80) grade = 'B';
  else if (score >= 65) grade = 'C';
  else if (score >= 50) grade = 'D';
  else grade = 'F';

  return { score, grade };
}

export function evaluatePassStatus(
  findings: Finding[],
  options: AuditOptions,
  budgetExceeded: boolean,
): { passed: boolean; failureReasons: string[] } {
  const failureReasons: string[] = [];

  if (budgetExceeded && options.maxTokens !== undefined) {
    failureReasons.push(`Token budget of ${options.maxTokens} exceeded`);
  }

  if (options.failOn) {
    const threshold = SEVERITY_ORDER[options.failOn];
    const offending = findings.filter((f) => SEVERITY_ORDER[f.severity] >= threshold);
    if (offending.length > 0) {
      failureReasons.push(
        `Found ${offending.length} finding(s) with severity >= ${options.failOn}`,
      );
    }
  }

  return {
    passed: failureReasons.length === 0,
    failureReasons,
  };
}

export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => {
    const diff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
    if (diff !== 0) return diff;
    return a.ruleId.localeCompare(b.ruleId) || a.target.localeCompare(b.target);
  });
}

export function analyzeSnapshot(
  snapshot: McpInspectionSnapshot,
  options: AuditOptions = {},
): AuditReport {
  const effectiveOptions = resolveEffectiveAuditOptions(options);
  const ruleset = effectiveOptions.ruleset;

  const { profile, findings: tokenFindings } = profileTokens(
    snapshot.tools,
    snapshot.resources,
    snapshot.prompts,
    effectiveOptions,
  );
  const schemaFindings = lintToolSchemas(snapshot.tools);
  const securityFindings = scanSecurity(
    snapshot.tools,
    snapshot.resources,
    snapshot.prompts,
  );
  const customFindings = evaluateCustomRules(
    snapshot.tools,
    ruleset?.customRules ?? [],
    ruleset,
  );

  const rawFindings = [
    ...securityFindings,
    ...schemaFindings,
    ...tokenFindings,
    ...customFindings,
  ];
  const findings = sortFindings(applyRulesetPolicy(rawFindings, ruleset));
  const severityCounts = countSeverities(findings);
  const { score, grade } = calculateHealthScore(severityCounts);
  const { passed, failureReasons } = evaluatePassStatus(
    findings,
    effectiveOptions,
    profile.budgetExceeded,
  );

  const customRuleDefs =
    ruleset?.customRules && ruleset.customRules.length > 0
      ? toCustomRuleDefinitions(ruleset.customRules)
      : undefined;

  return {
    toolVersion: TOOL_VERSION,
    timestamp: new Date().toISOString(),
    source: snapshot.source,
    transport: snapshot.transport,
    serverInfo: snapshot.serverInfo,
    durationMs: snapshot.durationMs,
    counts: {
      tools: snapshot.tools.length,
      resources: snapshot.resources.length,
      prompts: snapshot.prompts.length,
    },
    coverage: {
      assessed: ['tool definitions (all fields)', 'input and output schemas', 'tool annotations and metadata', 'resource definitions (all fields)', 'prompt definitions, arguments, and metadata', 'configuration (when using config audit)'],
      notAssessed: ['complete JSON Schema validation (references and conditional schemas)', 'resource or prompt contents', 'server source code', 'runtime behavior', 'external service state'],
      ...(snapshot.incompleteReasons?.length ? { incompleteReasons: snapshot.incompleteReasons } : {}),
      contentFetched: false,
      findingClassification: 'heuristic',
    },
    tokens: profile,
    findings,
    severityCounts,
    score,
    grade,
    passed,
    failureReasons,
    ...(customRuleDefs ? { customRules: customRuleDefs } : {}),
  };
}

export function severityMeetsThreshold(severity: Severity, threshold: Severity): boolean {
  return SEVERITY_ORDER[severity] >= SEVERITY_ORDER[threshold];
}
