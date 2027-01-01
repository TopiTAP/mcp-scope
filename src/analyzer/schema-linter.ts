import type { Finding, JsonSchemaProperty, McpTool, RuleDefinition } from '../types.js';

export const SCHEMA_RULES: RuleDefinition[] = [
  {
    id: 'SCHEMA-012', category: 'schema', severity: 'info',
    title: 'Schema construct not fully validated',
    description: 'The dependency-free structural linter does not resolve references or evaluate conditional schemas.',
  },
  {
    id: 'SCHEMA-001',
    category: 'schema',
    severity: 'high',
    title: 'Invalid MCP tool name',
    description: 'Tool names should be 1-64 characters matching ^[a-zA-Z0-9_.-]+$ for cross-client compatibility.',
  },
  {
    id: 'SCHEMA-002',
    category: 'schema',
    severity: 'medium',
    title: 'Missing or empty tool description',
    description: 'Every tool should provide a concise, clear description so LLMs know when to invoke it.',
  },
  {
    id: 'SCHEMA-003',
    category: 'schema',
    severity: 'high',
    title: 'Missing or invalid inputSchema',
    description: 'MCP tools must define an inputSchema with root type "object".',
  },
  {
    id: 'SCHEMA-004',
    category: 'schema',
    severity: 'high',
    title: 'Required field missing from schema properties',
    description: 'Every key in inputSchema.required must be declared inside inputSchema.properties.',
  },
  {
    id: 'SCHEMA-005',
    category: 'schema',
    severity: 'medium',
    title: 'Parameter missing description',
    description: 'Undocumented parameters reduce LLM argument accuracy and increase retry loops.',
  },
  {
    id: 'SCHEMA-006',
    category: 'schema',
    severity: 'medium',
    title: 'Parameter missing explicit type',
    description: 'Every parameter should declare a JSON Schema type, enum, const, $ref, or composition keyword.',
  },
  {
    id: 'SCHEMA-007',
    category: 'schema',
    severity: 'low',
    title: 'Deeply nested inputSchema',
    description: 'Schemas nested deeper than 4 levels degrade structured tool-call accuracy.',
  },
  {
    id: 'SCHEMA-008',
    category: 'schema',
    severity: 'low',
    title: 'Missing MCP safety annotations',
    description: 'Tools should declare readOnlyHint / destructiveHint annotations so clients can gate risky calls.',
  },
  {
    id: 'SCHEMA-009',
    category: 'schema',
    severity: 'high',
    title: 'Contradictory MCP tool annotations',
    description: 'A tool cannot simultaneously declare readOnlyHint: true and destructiveHint: true.',
  },
  {
    id: 'SCHEMA-010',
    category: 'schema',
    severity: 'high',
    title: 'Duplicate tool name',
    description: 'Two or more tools share the exact same name on the same MCP server.',
  },
  {
    id: 'SCHEMA-011',
    category: 'schema',
    severity: 'medium',
    title: 'Inconsistent parameter enum or default',
    description: 'An enum should contain distinct choices and include the default when one is provided.',
  },
];

const VALID_TOOL_NAME = /^[a-zA-Z0-9_.-]{1,64}$/;
const MUTATING_NAME_HINT = /(?:^|[_.-])(delete|remove|drop|destroy|kill|exec|run|write|create|update|patch|put|post|send|deploy|reset|truncate|revoke|publish)(?:$|[_.-])/i;
const READONLY_NAME_HINT = /(?:^|[_.-])(get|list|read|search|find|fetch|describe|inspect|show|check|status|count|query)(?:$|[_.-])/i;

const MAX_SCHEMA_NODES = 20_000;
const MAX_SCHEMA_DEPTH = 256;
const CONDITIONAL_KEYS = ['if', 'then', 'else', 'dependentSchemas'] as const;
const SCHEMA_CHILD_KEYS = ['properties', 'patternProperties', '$defs', 'definitions'] as const;

function inspectSchema(schema: JsonSchemaProperty): { maxDepth: number; nodes: number; unsupported: string[]; truncated: boolean } {
  const stack: Array<{ schema: unknown; depth: number; path: string }> = [{ schema, depth: 0, path: '$' }];
  const seen = new WeakSet<object>();
  const unsupported = new Set<string>();
  let maxDepth = 0;
  let nodes = 0;
  while (stack.length) {
    const item = stack.pop()!;
    if (!item.schema || typeof item.schema !== 'object' || Array.isArray(item.schema)) continue;
    if (seen.has(item.schema)) { unsupported.add('cyclic in-memory schema object'); continue; }
    seen.add(item.schema);
    nodes++;
    maxDepth = Math.max(maxDepth, item.depth);
    if (nodes > MAX_SCHEMA_NODES || item.depth > MAX_SCHEMA_DEPTH) return { maxDepth, nodes, unsupported: [...unsupported], truncated: true };
    const record = item.schema as Record<string, unknown>;
    for (const key of CONDITIONAL_KEYS) if (Object.hasOwn(record, key)) unsupported.add(key);
    if (Object.hasOwn(record, '$ref') || Object.hasOwn(record, '$dynamicRef') || Object.hasOwn(record, '$recursiveRef')) unsupported.add('references');
    for (const key of SCHEMA_CHILD_KEYS) {
      const value = record[key];
      if (value && typeof value === 'object' && !Array.isArray(value)) {
        for (const [name, child] of Object.entries(value)) stack.push({ schema: child, depth: item.depth + 1, path: `${item.path}.${key}.${name}` });
      }
    }
    for (const key of ['items', 'additionalProperties', 'unevaluatedProperties', 'contains', 'not', 'propertyNames'] as const) {
      const child = record[key];
      if (child && typeof child === 'object') stack.push({ schema: child, depth: item.depth + 1, path: `${item.path}.${key}` });
    }
    for (const key of ['anyOf', 'oneOf', 'allOf', 'prefixItems'] as const) {
      const children = record[key];
      if (Array.isArray(children)) for (const child of children) stack.push({ schema: child, depth: item.depth + 1, path: `${item.path}.${key}` });
    }
  }
  return { maxDepth, nodes, unsupported: [...unsupported], truncated: false };
}

function hasTypeConstraint(prop: JsonSchemaProperty): boolean {
  return Boolean(
    prop.type !== undefined ||
      prop.enum !== undefined ||
      prop.const !== undefined ||
      prop.$ref !== undefined ||
      prop.anyOf !== undefined ||
      prop.oneOf !== undefined ||
      prop.allOf !== undefined,
  );
}

// JSON object member order is insignificant, but array order matters.
function enumKey(value: unknown): string {
  return JSON.stringify(value, (_, item) => {
    if (item === null || typeof item !== 'object' || Array.isArray(item)) return item;
    return Object.fromEntries(Object.keys(item).sort().map(key => [key, item[key]]));
  });
}

export function lintToolSchemas(tools: McpTool[]): Finding[] {
  const findings: Finding[] = [];
  const seenNames = new Set<string>();

  for (const tool of tools) {
    const name = typeof tool.name === 'string' ? tool.name : '';
    const target = `tool:${name || '<unnamed>'}`;

    // SCHEMA-010: Duplicate tool name
    if (name) {
      if (seenNames.has(name)) {
        findings.push({
          ruleId: 'SCHEMA-010',
          category: 'schema',
          severity: 'high',
          target,
          message: `Duplicate tool name "${name}" registered multiple times.`,
          suggestion: 'Ensure every tool exposed by the server has a unique name.',
        });
      }
      seenNames.add(name);
    }

    // SCHEMA-001: Valid tool name
    if (!VALID_TOOL_NAME.test(name)) {
      findings.push({
        ruleId: 'SCHEMA-001',
        category: 'schema',
        severity: 'high',
        target,
        message: `Tool name "${name}" is invalid or exceeds 64 characters.`,
        suggestion: 'Use 1-64 characters matching ^[a-zA-Z0-9_.-]+$ (e.g., "list_issues").',
      });
    }

    // SCHEMA-002: Missing or empty description
    const description = typeof tool.description === 'string' ? tool.description.trim() : '';
    if (description.length === 0) {
      findings.push({
        ruleId: 'SCHEMA-002',
        category: 'schema',
        severity: 'medium',
        target,
        message: `Tool "${name}" has no description.`,
        suggestion: 'Add a clear 1-2 sentence description explaining what the tool does and when to use it.',
      });
    }

    // SCHEMA-003: inputSchema validity
    const schema = tool.inputSchema;
    if (!schema || typeof schema !== 'object' || schema.type !== 'object') {
      findings.push({
        ruleId: 'SCHEMA-003',
        category: 'schema',
        severity: 'high',
        target,
        message: `Tool "${name}" has a missing or non-object inputSchema (got type=${String(schema?.type ?? 'undefined')}).`,
        suggestion: 'Define inputSchema as { "type": "object", "properties": { ... } }.',
      });
    } else {
      const properties =
        schema.properties && typeof schema.properties === 'object' ? schema.properties : {};
      const propertyNames = new Set(Object.keys(properties));

      // SCHEMA-004: required fields exist in properties
      if (Array.isArray(schema.required)) {
        for (const reqField of schema.required) {
          if (typeof reqField === 'string' && !propertyNames.has(reqField)) {
            findings.push({
              ruleId: 'SCHEMA-004',
              category: 'schema',
              severity: 'high',
              target: `${target}.${reqField}`,
              message: `Required parameter "${reqField}" is not defined in inputSchema.properties.`,
              suggestion: `Add "${reqField}" to inputSchema.properties or remove it from inputSchema.required.`,
            });
          }
        }
      }

      // SCHEMA-005 & SCHEMA-006: Parameter description and explicit type
      const missingDescriptions: string[] = [];
      const missingTypes: string[] = [];

      for (const [paramName, paramDef] of Object.entries(properties)) {
        if (!paramDef || typeof paramDef !== 'object') continue;
        if (!paramDef.description || String(paramDef.description).trim().length === 0) {
          missingDescriptions.push(paramName);
        }
        if (!hasTypeConstraint(paramDef)) {
          missingTypes.push(paramName);
        }

        // SCHEMA-011: Check each top-level enum independently.
        if (Array.isArray(paramDef.enum)) {
          const choices = new Set(paramDef.enum.map(enumKey));
          const report = (message: string, suggestion: string) => {
            findings.push({
              ruleId: 'SCHEMA-011',
              category: 'schema',
              severity: 'medium',
              target: `${target}.${paramName}`,
              message,
              suggestion,
            });
          };

          if (choices.size === 0) {
            report('Parameter enum is empty.', 'Provide at least one choice or remove the enum.');
          } else if (choices.size < paramDef.enum.length) {
            report('Parameter enum contains duplicate values.', 'List each allowed value only once.');
          }
          if (paramDef.default !== undefined && !choices.has(enumKey(paramDef.default))) {
            report('Parameter default is outside its enum.', 'Use an allowed value or remove the default.');
          }
        }
      }

      if (missingDescriptions.length > 0) {
        findings.push({
          ruleId: 'SCHEMA-005',
          category: 'schema',
          severity: 'medium',
          target,
          message: `${missingDescriptions.length} parameter(s) missing descriptions: ${missingDescriptions.slice(0, 5).join(', ')}${missingDescriptions.length > 5 ? '...' : ''}.`,
          suggestion: 'Document each parameter with a concise description and format expectations.',
          details: { parameters: missingDescriptions },
        });
      }

      if (missingTypes.length > 0) {
        findings.push({
          ruleId: 'SCHEMA-006',
          category: 'schema',
          severity: 'medium',
          target,
          message: `${missingTypes.length} parameter(s) lack an explicit JSON Schema type: ${missingTypes.slice(0, 5).join(', ')}${missingTypes.length > 5 ? '...' : ''}.`,
          suggestion: 'Add an explicit "type", "enum", or schema composition keyword to each parameter.',
          details: { parameters: missingTypes },
        });
      }

      // SCHEMA-007: Deep nesting
      const inspected = inspectSchema(schema);
      const maxDepth = inspected.maxDepth;
      if (maxDepth > 4) {
        findings.push({
          ruleId: 'SCHEMA-007',
          category: 'schema',
          severity: 'low',
          target,
          message: `inputSchema nesting depth is ${maxDepth} (recommended <= 4).`,
          suggestion: 'Flatten deeply nested parameter objects to improve LLM tool-calling reliability.',
          details: { depth: maxDepth },
        });
      }
      if (inspected.unsupported.length || inspected.truncated) findings.push({
        ruleId: 'SCHEMA-012', category: 'schema', severity: 'info', target,
        message: inspected.truncated
          ? `Schema inspection stopped at the resource bound (${MAX_SCHEMA_NODES} nodes / ${MAX_SCHEMA_DEPTH} levels); remaining constructs were not validated.`
          : `Schema constructs not validated: ${inspected.unsupported.join(', ')}.`,
        suggestion: 'Review these constructs with a full JSON Schema validator for the schema dialect required by the server.',
        details: { constructs: inspected.unsupported, nodes: Math.min(inspected.nodes, MAX_SCHEMA_NODES), truncated: inspected.truncated },
      });
    }

    // SCHEMA-008 & SCHEMA-009: MCP safety annotations
    const annotations = tool.annotations;
    if (annotations?.readOnlyHint === true && annotations?.destructiveHint === true) {
      findings.push({
        ruleId: 'SCHEMA-009',
        category: 'schema',
        severity: 'high',
        target,
        message: `Tool "${name}" sets both readOnlyHint: true and destructiveHint: true.`,
        suggestion: 'Set readOnlyHint: true only for non-mutating tools, or destructiveHint: true for destructive actions.',
      });
    } else if (!annotations || (annotations.readOnlyHint === undefined && annotations.destructiveHint === undefined)) {
      const seemsMutating = MUTATING_NAME_HINT.test(name);
      const seemsReadOnly = READONLY_NAME_HINT.test(name);
      if (seemsMutating || seemsReadOnly) {
        findings.push({
          ruleId: 'SCHEMA-008',
          category: 'schema',
          severity: 'low',
          target,
          message: `Tool "${name}" is missing MCP safety annotations (readOnlyHint / destructiveHint).`,
          suggestion: seemsMutating
            ? 'Add annotations: { readOnlyHint: false, destructiveHint: true } (or false if non-destructive).'
            : 'Add annotations: { readOnlyHint: true } so MCP clients can auto-approve safe reads.',
        });
      }
    }

    if (tool.outputSchema && typeof tool.outputSchema === 'object') {
      const output = inspectSchema(tool.outputSchema);
      if (output.unsupported.length || output.truncated) findings.push({
        ruleId: 'SCHEMA-012', category: 'schema', severity: 'info', target: `${target}.outputSchema`,
        message: output.truncated
          ? `Output schema inspection stopped at the resource bound (${MAX_SCHEMA_NODES} nodes / ${MAX_SCHEMA_DEPTH} levels); remaining constructs were not validated.`
          : `Output schema constructs not validated: ${output.unsupported.join(', ')}.`,
        suggestion: 'Review these constructs with a full JSON Schema validator for the schema dialect required by the server.',
        details: { constructs: output.unsupported, nodes: Math.min(output.nodes, MAX_SCHEMA_NODES), truncated: output.truncated },
      });
    }
  }

  return findings;
}
