import { CORE_RULES, TOOL_VERSION } from '../analyzer/index.js';
import { CONFIG_RULES } from '../config/config-auditor.js';
import type { AuditReport, ConfigAuditReport, Finding, RuleDefinition, Severity } from '../types.js';

function mapSarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

function buildSarifLog(
  findings: Finding[],
  artifactUri: string,
  extraRules: RuleDefinition[] = [],
  coverage?: unknown,
): string {
  const allRules = [...CORE_RULES, ...CONFIG_RULES, ...extraRules];
  const ruleMap = new Map(allRules.map((r) => [r.id, r]));

  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        ...(coverage ? { properties: { coverage } } : {}),
        tool: {
          driver: {
            name: 'mcp-scope',
            version: TOOL_VERSION,
            informationUri: 'https://github.com/TopiTAP/mcp-scope',
            rules: allRules.map((r) => ({
              id: r.id,
              name: r.title,
              shortDescription: { text: r.title },
              fullDescription: { text: r.description },
              defaultConfiguration: {
                level: mapSarifLevel(r.severity),
              },
              properties: {
                category: r.category,
                severity: r.severity,
                tags: ['mcp', r.category],
              },
            })),
          },
        },
        results: findings.map((f) => {
          const rule = ruleMap.get(f.ruleId);
          return {
            ruleId: f.ruleId,
            level: mapSarifLevel(f.severity),
            message: {
              text: `${f.target}: ${f.message}${f.suggestion ? ` (${f.suggestion})` : ''}`,
            },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: {
                    uri: artifactUri,
                  },
                },
                logicalLocations: [
                  {
                    fullyQualifiedName: f.target,
                    kind: f.category,
                  },
                ],
              },
            ],
            properties: {
              severity: f.severity,
              category: f.category,
              ruleTitle: rule?.title,
            },
          };
        }),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}

export function formatSarifAuditReport(report: AuditReport): string {
  return buildSarifLog(report.findings, report.source, report.customRules ?? [], report.coverage ?? {
    assessed: ['tool, resource, and prompt metadata'], notAssessed: ['runtime behavior and retrieved content'], findingClassification: 'heuristic',
  });
}

export function formatSarifConfigReport(report: ConfigAuditReport): string {
  return buildSarifLog(report.findings, report.configPath);
}
