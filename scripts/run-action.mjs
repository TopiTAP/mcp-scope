#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { appendFileSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ACTION_ROOT = resolve(__dirname, '..');
const CLI_PATH = resolve(ACTION_ROOT, 'dist', 'cli.js');
const COMMENT_MARKER = '<!-- mcp-scope-pr-comment -->';

function setOutput(name, value) {
  const outFile = process.env.GITHUB_OUTPUT;
  if (outFile) {
    appendFileSync(outFile, `${name}=${String(value)}\n`, 'utf8');
  }
}

function buildBaseArgs() {
  const mode = (process.env.INPUT_MODE || 'scan').trim();
  const args = [mode];

  const maxTokens = (process.env.INPUT_MAX_TOKENS || '').trim();
  if (maxTokens) args.push('--max-tokens', maxTokens);

  const maxToolTokens = (process.env.INPUT_MAX_TOOL_TOKENS || '').trim();
  if (maxToolTokens) args.push('--max-tool-tokens', maxToolTokens);

  const failOn = (process.env.INPUT_FAIL_ON || '').trim();
  if (failOn) args.push('--fail-on', failOn);

  const rulesConfig = (process.env.INPUT_RULES_CONFIG || '').trim();
  if (rulesConfig) args.push('--rules-config', rulesConfig);

  if (mode === 'audit-config') {
    const cfg = (process.env.INPUT_CONFIG || '').trim();
    if (cfg) args.push(cfg);
    if (process.env.INPUT_LIVE === 'true') args.push('--live');
  } else if (mode === 'scan') {
    const manifest = (process.env.INPUT_MANIFEST || '').trim();
    if (!manifest) throw new Error('Input "manifest" is required when mode=scan.');
    args.push(manifest);
  } else if (mode === 'inspect') {
    const url = (process.env.INPUT_URL || '').trim();
    const cmd = (process.env.INPUT_COMMAND || '').trim();
    if (url) {
      args.push('--url', url);
      const transport = (process.env.INPUT_TRANSPORT || '').trim();
      if (transport) args.push('--transport', transport);

      const rawHeaders = (process.env.INPUT_HEADERS || '').trim();
      if (rawHeaders) {
        if (rawHeaders.startsWith('{')) {
          const parsed = JSON.parse(rawHeaders);
          for (const [k, v] of Object.entries(parsed)) {
            args.push('--header', `${k}: ${String(v)}`);
          }
        } else {
          for (const line of rawHeaders.split(/\r?\n/)) {
            const trimmed = line.trim();
            if (trimmed) args.push('--header', trimmed);
          }
        }
      }
    } else if (cmd) {
      const parts = cmd.match(/(?:[^\s"']+|"[^"]*"|'[^']*')+/g) || [];
      args.push('--', ...parts.map((p) => p.replace(/^['"]|['"]$/g, '')));
    } else {
      throw new Error('Either "command" or "url" input is required when mode=inspect.');
    }
  } else {
    throw new Error(`Unsupported mode "${mode}". Expected: inspect, scan, or audit-config.`);
  }

  return args;
}

function runCli(args) {
  return spawnSync(process.execPath, [CLI_PATH, ...args], {
    encoding: 'utf8',
    maxBuffer: 10 * 1024 * 1024,
  });
}

async function upsertPrComment(markdownBody) {
  if (process.env.INPUT_COMMENT_PR !== 'true') return;
  const token = process.env.GITHUB_TOKEN;
  const eventPath = process.env.GITHUB_EVENT_PATH;
  const repo = process.env.GITHUB_REPOSITORY;
  if (!token || !eventPath || !repo || !existsSync(eventPath)) return;

  const event = JSON.parse(readFileSync(eventPath, 'utf8'));
  const prNumber = event.pull_request?.number;
  if (!prNumber) return;

  const apiBase = process.env.GITHUB_API_URL || 'https://api.github.com';
  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: 'application/vnd.github+json',
    'User-Agent': 'mcp-scope-action',
  };

  const commentsRes = await fetch(`${apiBase}/repos/${repo}/issues/${prNumber}/comments?per_page=100`, {
    headers,
  });
  if (!commentsRes.ok) {
    console.warn(`mcp-scope: unable to list PR comments (${commentsRes.status})`);
    return;
  }

  const comments = await commentsRes.json();
  const existing = Array.isArray(comments)
    ? comments.find((c) => typeof c.body === 'string' && c.body.includes(COMMENT_MARKER))
    : undefined;

  const body = `${COMMENT_MARKER}\n${markdownBody}`;
  const url = existing
    ? `${apiBase}/repos/${repo}/issues/comments/${existing.id}`
    : `${apiBase}/repos/${repo}/issues/${prNumber}/comments`;
  const method = existing ? 'PATCH' : 'POST';

  const postRes = await fetch(url, {
    method,
    headers: { ...headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({ body }),
  });
  if (!postRes.ok) {
    console.warn(`mcp-scope: failed to post PR comment (${postRes.status})`);
  }
}

async function main() {
  const baseArgs = buildBaseArgs();

  const jsonRes = runCli([...baseArgs, '--format', 'json']);
  if (jsonRes.status === 2) {
    console.error(jsonRes.stderr || jsonRes.stdout);
    process.exit(2);
  }

  const report = JSON.parse(jsonRes.stdout);
  const totalTokens = report.tokens?.totalTokens ?? report.totalLiveTokens ?? 0;

  setOutput('score', report.score ?? 0);
  setOutput('grade', report.grade ?? 'F');
  setOutput('total_tokens', totalTokens);
  setOutput('findings_count', Array.isArray(report.findings) ? report.findings.length : 0);
  setOutput('passed', report.passed ? 'true' : 'false');

  const mdRes = runCli([...baseArgs, '--format', 'markdown']);
  if (mdRes.stdout) {
    if (process.env.GITHUB_STEP_SUMMARY) {
      appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${mdRes.stdout}\n`, 'utf8');
    }
    await upsertPrComment(mdRes.stdout);
  }

  const sarifPath = (process.env.INPUT_SARIF_FILE || '').trim();
  if (sarifPath) {
    const sarifRes = runCli([...baseArgs, '--format', 'sarif']);
    if (sarifRes.stdout) {
      const absSarif = resolve(sarifPath);
      writeFileSync(absSarif, sarifRes.stdout, 'utf8');
      setOutput('sarif_file', absSarif);
    }
  }

  const htmlPath = (process.env.INPUT_HTML_FILE || '').trim();
  if (htmlPath) {
    const htmlRes = runCli([...baseArgs, '--format', 'html']);
    if (htmlRes.stdout) {
      const absHtml = resolve(htmlPath);
      writeFileSync(absHtml, htmlRes.stdout, 'utf8');
      setOutput('html_file', absHtml);
    }
  }

  const termRes = runCli([...baseArgs, '--format', 'terminal', '--no-color']);
  process.stdout.write(termRes.stdout || '');

  if (!report.passed) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(`mcp-scope action error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(2);
});
