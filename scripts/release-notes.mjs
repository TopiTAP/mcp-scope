#!/usr/bin/env node
// Generate rich GitHub Release notes from the CHANGELOG.md section for a
// version, so releases never ship with an empty description again.
//
// Usage:
//   node scripts/release-notes.mjs 0.9.0            # print notes markdown
//   node scripts/release-notes.mjs v0.9.0 --title   # print release title only
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HEADLINES = {
  '0.10.0': 'Community Release — SCHEMA-011, Validation Fixes, Leaner Tools',
  '0.9.0': 'Manifest Baselines & Drift Detection',
  '0.8.0': 'MCP Registry Auto-Publish, Windsurf & Gemini CLI Discovery',
  '0.7.2': 'npm Trusted Publishing (OIDC)',
  '0.7.1': 'Version-Sync Guard & README Refresh',
};

const args = process.argv.slice(2);
const titleOnly = args.includes('--title');
const version = (args.find((a) => !a.startsWith('--')) ?? '').replace(/^v/, '');
if (!/^\d+\.\d+\.\d+$/.test(version)) {
  console.error('Usage: node scripts/release-notes.mjs <version> [--title]');
  process.exit(2);
}

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const changelog = readFileSync(join(root, 'CHANGELOG.md'), 'utf8');

// Split into "## [x.y.z] - date" sections, newest first.
const sections = [];
const headingRe = /^## \[(\d+\.\d+\.\d+)\][^\n]*$/gm;
let match;
while ((match = headingRe.exec(changelog)) !== null) {
  sections.push({ version: match[1], start: match.index + match[0].length, headingStart: match.index });
}
const idx = sections.findIndex((s) => s.version === version);
if (idx === -1) {
  console.error(`No CHANGELOG.md section found for ${version}`);
  process.exit(1);
}
const end = idx + 1 < sections.length ? sections[idx + 1].headingStart : changelog.length;
const body = changelog.slice(sections[idx].start, end).trim();
const previous = idx + 1 < sections.length ? sections[idx + 1].version : null;

function headline() {
  if (HEADLINES[version]) return HEADLINES[version];
  const firstBullet = body.match(/^- \*\*(.+?)\*\*/m) ?? body.match(/^- (.+)$/m);
  if (firstBullet) {
    const text = firstBullet[1].replace(/[`*_]/g, '').replace(/:\s*$/, '').trim();
    return text.length > 80 ? `${text.slice(0, 77).trimEnd()}…` : text;
  }
  return 'Release';
}

if (titleOnly) {
  console.log(`v${version} — ${headline()}`);
  process.exit(0);
}

const lines = [
  `## What's New in v${version}`,
  '',
  `**${headline()}** — still with **zero runtime dependencies**.`,
  '',
  '### Highlights',
  '',
  body,
  '',
  '### Use in Claude Desktop / Claude Code / Cursor',
  '```json',
  '{',
  '  "mcpServers": {',
  '    "mcp-scope": {',
  '      "command": "npx",',
  `      "args": ["-y", "@ha282504/mcp-scope@${version}", "mcp"]`,
  '    }',
  '  }',
  '}',
  '```',
  '',
  'Or run the CLI directly:',
  '',
  '```bash',
  `npx -y @ha282504/mcp-scope@${version} doctor`,
  '```',
];
if (previous) {
  lines.push(
    '',
    `**Full Changelog**: https://github.com/TopiTAP/mcp-scope/compare/v${previous}...v${version}`,
  );
}
console.log(lines.join('\n'));
