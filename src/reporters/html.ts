import type { SnapshotDiffReport } from '../diff.js';
import type { DoctorReport } from '../doctor.js';
import { estimateMonthlyContextCostUsd } from '../tokens.js';
import type {
  AuditReport,
  ConfigAuditReport,
  Finding,
  HealthGrade,
  RuleDefinition,
  Severity,
  SeverityCounts,
} from '../types.js';
import { TOOL_VERSION } from '../version.js';

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function safeJsonForScript(data: unknown): string {
  return JSON.stringify(data)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026');
}

function gradeBadgeClass(grade: HealthGrade): string {
  if (grade === 'A') return 'grade-a';
  if (grade === 'B') return 'grade-b';
  if (grade === 'C') return 'grade-c';
  return 'grade-df';
}

function renderFindingsExplorer(findings: Finding[], counts?: SeverityCounts): string {
  const c = counts ?? {
    critical: findings.filter((f) => f.severity === 'critical').length,
    high: findings.filter((f) => f.severity === 'high').length,
    medium: findings.filter((f) => f.severity === 'medium').length,
    low: findings.filter((f) => f.severity === 'low').length,
    info: findings.filter((f) => f.severity === 'info').length,
  };

  const chips = (['all', 'critical', 'high', 'medium', 'low', 'info'] as const)
    .map((sev) => {
      const count = sev === 'all' ? findings.length : c[sev];
      const label = sev === 'all' ? 'All' : sev.toUpperCase();
      return `<button type="button" class="chip${sev === 'all' ? ' active' : ''}" data-sev-filter="${sev}">${label} <span class="chip-count">${count}</span></button>`;
    })
    .join('');

  const itemsHtml =
    findings.length === 0
      ? `<div class="empty-state">No issues detected. Clean bill of health!</div>`
      : findings
          .map(
            (f) => `
      <article class="finding-card sev-${escapeHtml(f.severity)}" data-sev="${escapeHtml(f.severity)}" data-cat="${escapeHtml(f.category)}" data-search="${escapeHtml(`${f.ruleId} ${f.category} ${f.target} ${f.message} ${f.suggestion ?? ''}`.toLowerCase())}">
        <div class="finding-head">
          <span class="sev-pill sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity.toUpperCase())}</span>
          <code class="rule-id">${escapeHtml(f.ruleId)}</code>
          <span class="cat-pill">${escapeHtml(f.category)}</span>
          <code class="target-code">${escapeHtml(f.target)}</code>
        </div>
        <p class="finding-msg">${escapeHtml(f.message)}</p>
        ${
          f.suggestion
            ? `<div class="finding-fix"><strong>Fix:</strong> ${escapeHtml(f.suggestion)}</div>`
            : ''
        }
      </article>`,
          )
          .join('\n');

  return `
    <section class="panel">
      <div class="panel-header">
        <h2>Audit Findings (${findings.length})</h2>
        <div class="controls">
          <input id="finding-search" type="search" class="input" placeholder="Search findings, rules, or targets..." aria-label="Search findings" />
          <select id="finding-cat" class="select" aria-label="Filter by category">
            <option value="all">All categories</option>
            <option value="security">Security</option>
            <option value="schema">Schema</option>
            <option value="tokens">Tokens</option>
            <option value="config">Config</option>
          </select>
        </div>
      </div>
      <div class="chip-row" role="group" aria-label="Severity filter">${chips}</div>
      <div id="findings-list" class="findings-list">${itemsHtml}</div>
      <div id="findings-empty-filter" class="empty-state" hidden>No findings match the active filter.</div>
    </section>`;
}

interface HtmlShellParams {
  pageTitle: string;
  heading: string;
  subtitle: string;
  version: string;
  timestamp: string;
  statusPassed?: boolean;
  statusLabel?: string;
  grade?: HealthGrade;
  score?: number;
  bodyHtml: string;
  reportData: unknown;
  downloadName: string;
}

function renderHtmlShell(params: HtmlShellParams): string {
  const statusPill =
    params.statusPassed === undefined
      ? ''
      : `<span class="status-pill ${params.statusPassed ? 'status-pass' : 'status-fail'}">${escapeHtml(
          params.statusLabel ?? (params.statusPassed ? 'PASSED' : 'FAILED'),
        )}</span>`;

  const gradePill =
    params.grade !== undefined && params.score !== undefined
      ? `<span class="grade-pill ${gradeBadgeClass(params.grade)}">${params.score}/100 &middot; Grade ${escapeHtml(params.grade)}</span>`
      : '';

  return `<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>${escapeHtml(params.pageTitle)}</title>
<style>
  :root {
    --bg: #0b1020;
    --surface: #121a2f;
    --surface-2: #18233f;
    --border: #253459;
    --text: #e6ecf7;
    --muted: #93a4c7;
    --accent: #5eead4;
    --accent-2: #38bdf8;
    --critical: #fb7185;
    --high: #f97316;
    --medium: #facc15;
    --low: #38bdf8;
    --info: #94a3b8;
    --pass: #22c55e;
    --fail: #ef4444;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  [data-theme="light"] {
    --bg: #f4f7fb;
    --surface: #ffffff;
    --surface-2: #f8fafc;
    --border: #dbe3ef;
    --text: #0f172a;
    --muted: #475569;
    --accent: #0f766e;
    --accent-2: #0284c7;
    --critical: #be123c;
    --high: #c2410c;
    --medium: #a16207;
    --low: #0369a1;
    --info: #64748b;
    --pass: #15803d;
    --fail: #b91c1c;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    line-height: 1.5;
  }
  .container {
    max-width: 1120px;
    margin: 0 auto;
    padding: 28px 20px 56px;
  }
  .topbar {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: flex-start;
    gap: 16px;
    margin-bottom: 24px;
  }
  .brand {
    font-family: var(--mono);
    font-size: 13px;
    color: var(--accent);
    letter-spacing: 0.04em;
    margin-bottom: 6px;
  }
  h1 {
    margin: 0;
    font-size: 24px;
    font-weight: 700;
    word-break: break-word;
  }
  .subtitle {
    margin: 4px 0 0;
    font-size: 13px;
    color: var(--muted);
  }
  .header-right {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
  }
  .btn, .chip, .select, .input {
    font-family: inherit;
    font-size: 13px;
    border: 1px solid var(--border);
    background: var(--surface);
    color: var(--text);
    border-radius: 8px;
    padding: 7px 12px;
  }
  .btn, .chip { cursor: pointer; }
  .btn:hover, .chip:hover { border-color: var(--accent-2); }
  .chip.active {
    background: var(--accent-2);
    color: #ffffff;
    border-color: var(--accent-2);
  }
  .chip-count { opacity: 0.8; margin-left: 4px; font-variant-numeric: tabular-nums; }
  .status-pill, .grade-pill, .sev-pill, .cat-pill {
    display: inline-flex;
    align-items: center;
    font-size: 12px;
    font-weight: 700;
    padding: 4px 10px;
    border-radius: 999px;
    letter-spacing: 0.03em;
  }
  .status-pass { background: rgba(34, 197, 94, 0.16); color: var(--pass); border: 1px solid rgba(34, 197, 94, 0.35); }
  .status-fail { background: rgba(239, 68, 68, 0.16); color: var(--fail); border: 1px solid rgba(239, 68, 68, 0.35); }
  .grade-a { background: rgba(34, 197, 94, 0.15); color: var(--pass); }
  .grade-b { background: rgba(56, 189, 248, 0.15); color: var(--low); }
  .grade-c { background: rgba(250, 204, 21, 0.15); color: var(--medium); }
  .grade-df { background: rgba(239, 68, 68, 0.15); color: var(--fail); }
  .kpi-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
    gap: 14px;
    margin-bottom: 22px;
  }
  .kpi-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 16px;
  }
  .kpi-label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
  .kpi-value { font-size: 24px; font-weight: 700; margin-top: 4px; font-variant-numeric: tabular-nums; }
  .kpi-sub { font-size: 12px; color: var(--muted); margin-top: 4px; }
  .panel {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 18px;
    margin-bottom: 20px;
  }
  .panel-header {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    margin-bottom: 14px;
  }
  .panel-header h2 { margin: 0; font-size: 17px; }
  .controls { display: flex; flex-wrap: wrap; gap: 8px; }
  .input { min-width: 220px; }
  .chip-row { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
  .table-wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td {
    text-align: left;
    padding: 10px 8px;
    border-bottom: 1px solid var(--border);
    vertical-align: middle;
  }
  th { color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }
  .num { text-align: right; font-variant-numeric: tabular-nums; }
  code { font-family: var(--mono); font-size: 12px; }
  .bar-track {
    width: 120px;
    height: 8px;
    background: var(--surface-2);
    border-radius: 999px;
    overflow: hidden;
    display: inline-block;
    vertical-align: middle;
    margin-right: 8px;
  }
  .bar-fill {
    height: 100%;
    background: linear-gradient(90deg, var(--accent), var(--accent-2));
    border-radius: 999px;
  }
  .findings-list { display: flex; flex-direction: column; gap: 10px; }
  .finding-card {
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-left: 4px solid var(--border);
    border-radius: 10px;
    padding: 12px 14px;
  }
  .finding-card.sev-critical { border-left-color: var(--critical); }
  .finding-card.sev-high { border-left-color: var(--high); }
  .finding-card.sev-medium { border-left-color: var(--medium); }
  .finding-card.sev-low { border-left-color: var(--low); }
  .finding-card.sev-info { border-left-color: var(--info); }
  .sev-pill.sev-critical { background: rgba(251, 113, 133, 0.16); color: var(--critical); }
  .sev-pill.sev-high { background: rgba(249, 115, 22, 0.16); color: var(--high); }
  .sev-pill.sev-medium { background: rgba(250, 204, 21, 0.16); color: var(--medium); }
  .sev-pill.sev-low { background: rgba(56, 189, 248, 0.16); color: var(--low); }
  .sev-pill.sev-info { background: rgba(148, 163, 184, 0.16); color: var(--info); }
  .finding-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 6px; }
  .rule-id { font-weight: 700; }
  .cat-pill { background: var(--surface); border: 1px solid var(--border); color: var(--muted); font-weight: 600; }
  .target-code { color: var(--accent-2); word-break: break-all; }
  .finding-msg { margin: 0; font-size: 14px; }
  .finding-fix { margin-top: 6px; font-size: 13px; color: var(--muted); }
  .empty-state { padding: 18px; text-align: center; color: var(--muted); }
  footer { margin-top: 28px; text-align: center; font-size: 12px; color: var(--muted); }
  footer a { color: var(--accent-2); text-decoration: none; }
</style>
</head>
<body>
  <div class="container">
    <header class="topbar">
      <div>
        <div class="brand">mcp-scope v${escapeHtml(params.version)}</div>
        <h1>${escapeHtml(params.heading)}</h1>
        <p class="subtitle">${escapeHtml(params.subtitle)} &middot; ${escapeHtml(params.timestamp)}</p>
      </div>
      <div class="header-right">
        ${gradePill}
        ${statusPill}
        <button id="theme-toggle" type="button" class="btn">Toggle Theme</button>
        <button id="download-json" type="button" class="btn">Export JSON</button>
      </div>
    </header>

    ${params.bodyHtml}

    <footer>
      Generated by <a href="https://github.com/TopiTAP/mcp-scope">mcp-scope</a> v${escapeHtml(params.version)}
    </footer>
  </div>

  <script id="mcp-scope-report-data" type="application/json">${safeJsonForScript(params.reportData)}</script>
  <script>
  (() => {
    const root = document.documentElement;
    const themeBtn = document.getElementById('theme-toggle');
    if (themeBtn) {
      themeBtn.addEventListener('click', () => {
        root.setAttribute('data-theme', root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark');
      });
    }

    const dlBtn = document.getElementById('download-json');
    const dataEl = document.getElementById('mcp-scope-report-data');
    if (dlBtn && dataEl) {
      dlBtn.addEventListener('click', () => {
        const blob = new Blob([dataEl.textContent || '{}'], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = ${JSON.stringify(params.downloadName)};
        a.click();
        URL.revokeObjectURL(url);
      });
    }

    let activeSev = 'all';
    const searchInput = document.getElementById('finding-search');
    const catSelect = document.getElementById('finding-cat');
    const cards = Array.from(document.querySelectorAll('#findings-list .finding-card'));
    const emptyFilter = document.getElementById('findings-empty-filter');

    function applyFindingFilters() {
      if (!cards.length) return;
      const q = (searchInput && searchInput.value ? searchInput.value : '').trim().toLowerCase();
      const cat = catSelect ? catSelect.value : 'all';
      let visible = 0;
      for (const card of cards) {
        const sevOk = activeSev === 'all' || card.dataset.sev === activeSev;
        const catOk = cat === 'all' || card.dataset.cat === cat;
        const textOk = !q || (card.dataset.search || '').includes(q);
        const show = sevOk && catOk && textOk;
        card.hidden = !show;
        if (show) visible++;
      }
      if (emptyFilter) emptyFilter.hidden = visible > 0;
    }

    for (const chip of document.querySelectorAll('[data-sev-filter]')) {
      chip.addEventListener('click', () => {
        activeSev = chip.getAttribute('data-sev-filter') || 'all';
        for (const c of document.querySelectorAll('[data-sev-filter]')) c.classList.remove('active');
        chip.classList.add('active');
        applyFindingFilters();
      });
    }
    if (searchInput) searchInput.addEventListener('input', applyFindingFilters);
    if (catSelect) catSelect.addEventListener('change', applyFindingFilters);

    const toolSearch = document.getElementById('tool-search');
    const toolSort = document.getElementById('tool-sort');
    const toolTbody = document.getElementById('tool-tbody');
    if (toolTbody) {
      const rows = Array.from(toolTbody.querySelectorAll('tr'));
      function renderToolRows() {
        const q = (toolSearch && toolSearch.value ? toolSearch.value : '').trim().toLowerCase();
        const mode = toolSort ? toolSort.value : 'tokens-desc';
        const sorted = [...rows].sort((a, b) => {
          if (mode === 'name-asc') return (a.dataset.name || '').localeCompare(b.dataset.name || '');
          if (mode === 'desc-desc') return Number(b.dataset.desc || 0) - Number(a.dataset.desc || 0);
          if (mode === 'schema-desc') return Number(b.dataset.schema || 0) - Number(a.dataset.schema || 0);
          if (mode === 'params-desc') return Number(b.dataset.params || 0) - Number(a.dataset.params || 0);
          return Number(b.dataset.tokens || 0) - Number(a.dataset.tokens || 0);
        });
        for (const row of sorted) {
          row.hidden = Boolean(q) && !(row.dataset.name || '').toLowerCase().includes(q);
          toolTbody.appendChild(row);
        }
      }
      if (toolSearch) toolSearch.addEventListener('input', renderToolRows);
      if (toolSort) toolSort.addEventListener('change', renderToolRows);
    }
  })();
  </script>
</body>
</html>`;
}

export function formatHtmlAuditReport(report: AuditReport): string {
  const serverTitle = report.serverInfo
    ? `${report.serverInfo.name}${report.serverInfo.version ? `@${report.serverInfo.version}` : ''}`
    : report.source;
  const monthlyCost = estimateMonthlyContextCostUsd(report.tokens.totalTokens);

  const toolRows =
    report.tokens.tools.length === 0
      ? `<tr><td colspan="6" class="empty-state">No tools exposed.</td></tr>`
      : report.tokens.tools
          .map(
            (t) => `
          <tr data-name="${escapeHtml(t.name)}" data-tokens="${t.totalTokens}" data-desc="${t.descriptionTokens}" data-schema="${t.schemaTokens}" data-params="${t.parameterCount}">
            <td><code>${escapeHtml(t.name)}</code></td>
            <td class="num"><strong>${t.totalTokens}</strong></td>
            <td>
              <div class="bar-track"><div class="bar-fill" style="width:${Math.max(2, Math.min(100, t.sharePercent))}%"></div></div>
              <span>${t.sharePercent.toFixed(1)}%</span>
            </td>
            <td class="num">${t.descriptionTokens}</td>
            <td class="num">${t.schemaTokens}</td>
            <td class="num">${t.parameterCount}</td>
          </tr>`,
          )
          .join('');

  const bodyHtml = `
    <section class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">Health Score</div>
        <div class="kpi-value">${report.score}/100</div>
        <div class="kpi-sub">Grade ${escapeHtml(report.grade)} &middot; ${report.durationMs}ms</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Context Footprint</div>
        <div class="kpi-value">~${report.tokens.totalTokens.toLocaleString()} tok</div>
        <div class="kpi-sub">~$${monthlyCost.toFixed(2)}/mo @ 100 turns/day</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Capabilities</div>
        <div class="kpi-value">${report.counts.tools} tools</div>
        <div class="kpi-sub">${report.counts.resources} resources &middot; ${report.counts.prompts} prompts</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Findings</div>
        <div class="kpi-value">${report.findings.length}</div>
        <div class="kpi-sub">${report.severityCounts.critical} crit &middot; ${report.severityCounts.high} high &middot; ${report.severityCounts.medium} med &middot; ${report.severityCounts.low} low</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Analysis Scope</div>
        <div class="kpi-value">Heuristic</div>
        <div class="kpi-sub">Metadata only; resource and prompt contents not fetched</div>
      </div>
    </section>

    <section class="panel"><div class="panel-body">
      <h2>Coverage and limitations</h2>
      <p><strong>Assessed:</strong> ${escapeHtml((report.coverage?.assessed ?? ['tool, resource, and prompt metadata']).join('; '))}</p>
      <p><strong>Not assessed:</strong> ${escapeHtml((report.coverage?.notAssessed ?? ['runtime behavior and retrieved content']).join('; '))}</p>
      <p><strong>Token estimates:</strong> ${escapeHtml(report.tokens.estimateNote)} (factor ${report.tokens.calibrationFactor})</p>
      ${report.coverage?.incompleteReasons?.length ? `<p><strong>Inventory incomplete:</strong> ${escapeHtml(report.coverage.incompleteReasons.join('; '))}</p>` : ''}
      <p>Findings are heuristic indicators. Findings do not establish malicious behavior, and no findings do not establish safety.</p>
    </div></section>

    <section class="panel">
      <div class="panel-header">
        <h2>Context Token Breakdown (${report.tokens.tools.length} tools)</h2>
        <div class="controls">
          <input id="tool-search" type="search" class="input" placeholder="Filter tools by name..." aria-label="Filter tools" />
          <select id="tool-sort" class="select" aria-label="Sort tools">
            <option value="tokens-desc">Sort: Total Tokens ↓</option>
            <option value="desc-desc">Sort: Description Tokens ↓</option>
            <option value="schema-desc">Sort: Schema Tokens ↓</option>
            <option value="params-desc">Sort: Parameter Count ↓</option>
            <option value="name-asc">Sort: Name A–Z</option>
          </select>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Tool</th>
              <th class="num">Total Tokens</th>
              <th>Context Share</th>
              <th class="num">Description</th>
              <th class="num">Schema</th>
              <th class="num">Params</th>
            </tr>
          </thead>
          <tbody id="tool-tbody">${toolRows}</tbody>
        </table>
      </div>
    </section>

    ${renderFindingsExplorer(report.findings, report.severityCounts)}
  `;

  return renderHtmlShell({
    pageTitle: `mcp-scope Report — ${serverTitle}`,
    heading: serverTitle,
    subtitle: `Transport: ${report.transport} · Source: ${report.source}`,
    version: report.toolVersion,
    timestamp: report.timestamp,
    statusPassed: report.passed,
    statusLabel: report.passed ? 'PASSED' : `FAILED (${report.failureReasons.join('; ')})`,
    grade: report.grade,
    score: report.score,
    bodyHtml,
    reportData: report,
    downloadName: 'mcp-scope-report.json',
  });
}

export function formatHtmlConfigReport(report: ConfigAuditReport): string {
  const serverRows =
    report.servers.length === 0
      ? `<tr><td colspan="5" class="empty-state">No servers configured.</td></tr>`
      : report.servers
          .map((s) => {
            const target = s.command ?? s.url ?? '—';
            const status = s.disabled
              ? 'Disabled'
              : s.liveError
                ? `Live error: ${s.liveError}`
                : s.liveSkipped
                  ? `Live skipped: ${s.liveSkipped}`
                : s.liveReport
                  ? `${s.liveReport.counts.tools} tools · ~${s.liveReport.tokens.totalTokens} tok · Grade ${s.liveReport.grade}`
                  : 'Static audit only';
            return `
              <tr>
                <td><strong>${escapeHtml(s.name)}</strong></td>
                <td><code>${escapeHtml(s.transport)}</code></td>
                <td><code>${escapeHtml(target)}</code></td>
                <td>${escapeHtml(status)}</td>
              </tr>`;
          })
          .join('');

  const bodyHtml = `
    <section class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">Health Score</div>
        <div class="kpi-value">${report.score}/100</div>
        <div class="kpi-sub">Grade ${escapeHtml(report.grade)}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Configured Servers</div>
        <div class="kpi-value">${report.servers.length}</div>
        <div class="kpi-sub">${report.totalLiveTokens > 0 ? `~${report.totalLiveTokens.toLocaleString()} live tokens/turn` : 'Static audit'}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Findings</div>
        <div class="kpi-value">${report.findings.length}</div>
        <div class="kpi-sub">${report.severityCounts.critical} crit &middot; ${report.severityCounts.high} high &middot; ${report.severityCounts.medium} med &middot; ${report.severityCounts.low} low</div>
      </div>
    </section>

    <section class="panel">
      <div class="panel-header"><h2>Configured MCP Servers</h2></div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Server</th>
              <th>Transport</th>
              <th>Target</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>${serverRows}</tbody>
        </table>
      </div>
    </section>

    ${renderFindingsExplorer(report.findings, report.severityCounts)}
  `;

  return renderHtmlShell({
    pageTitle: 'mcp-scope Config Audit Report',
    heading: 'MCP Client Config Audit',
    subtitle: report.configPath,
    version: report.toolVersion,
    timestamp: report.timestamp,
    statusPassed: report.passed,
    statusLabel: report.passed ? 'PASSED' : `FAILED (${report.failureReasons.join('; ')})`,
    grade: report.grade,
    score: report.score,
    bodyHtml,
    reportData: report,
    downloadName: 'mcp-scope-config-report.json',
  });
}

export function formatHtmlDiffReport(report: SnapshotDiffReport): string {
  const sign = report.tokenDelta > 0 ? '+' : '';
  const modRows =
    report.modifiedTools.length === 0
      ? `<tr><td colspan="4" class="empty-state">No modified tools.</td></tr>`
      : report.modifiedTools
          .map((m) => {
            const mSign = m.tokenDelta > 0 ? '+' : '';
            const breaking =
              m.breakingChanges.length === 0
                ? 'None'
                : m.breakingChanges.map((b) => escapeHtml(b)).join('<br />');
            return `
              <tr>
                <td><code>${escapeHtml(m.name)}</code></td>
                <td class="num">${m.beforeTokens} &rarr; ${m.afterTokens}</td>
                <td class="num"><strong>${mSign}${m.tokenDelta}</strong></td>
                <td>${breaking}</td>
              </tr>`;
          })
          .join('');

  const bodyHtml = `
    <section class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">Token Delta</div>
        <div class="kpi-value">${sign}${report.tokenDelta} tok</div>
        <div class="kpi-sub">${report.beforeTokens} &rarr; ${report.afterTokens} (${sign}${report.tokenDeltaPercent}%)</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Tools Changed</div>
        <div class="kpi-value">+${report.addedTools.length} / -${report.removedTools.length}</div>
        <div class="kpi-sub">${report.modifiedTools.length} modified</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Breaking Changes</div>
        <div class="kpi-value">${report.breakingChangesCount}</div>
        <div class="kpi-sub">${report.newFindingsCount} new findings &middot; ${report.resolvedFindingsCount} resolved</div>
      </div>
    </section>

    <section class="panel">
      <div class="panel-header"><h2>Modified Tools (${report.modifiedTools.length})</h2></div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Tool</th>
              <th class="num">Tokens</th>
              <th class="num">Delta</th>
              <th>Breaking Changes</th>
            </tr>
          </thead>
          <tbody>${modRows}</tbody>
        </table>
      </div>
    </section>

    ${renderFindingsExplorer(report.newFindings)}
  `;

  return renderHtmlShell({
    pageTitle: 'mcp-scope Snapshot Diff Report',
    heading: 'MCP Snapshot Diff',
    subtitle: `${report.beforeSource} -> ${report.afterSource}`,
    version: report.toolVersion,
    timestamp: report.timestamp,
    statusPassed: report.passed,
    statusLabel: report.passed ? 'PASSED' : `FAILED (${report.failureReasons.join('; ')})`,
    bodyHtml,
    reportData: report,
    downloadName: 'mcp-scope-diff-report.json',
  });
}

export function formatHtmlRules(rules: RuleDefinition[]): string {
  const rows = rules
    .map(
      (r) => `
      <tr>
        <td><code>${escapeHtml(r.id)}</code></td>
        <td><span class="cat-pill">${escapeHtml(r.category)}</span></td>
        <td><span class="sev-pill sev-${escapeHtml(r.severity)}">${escapeHtml(r.severity.toUpperCase())}</span></td>
        <td><strong>${escapeHtml(r.title)}</strong></td>
        <td>${escapeHtml(r.description)}</td>
      </tr>`,
    )
    .join('');

  const bodyHtml = `
    <section class="panel">
      <div class="panel-header"><h2>Built-in Rules (${rules.length})</h2></div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Category</th>
              <th>Severity</th>
              <th>Title</th>
              <th>Description</th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    </section>
  `;

  return renderHtmlShell({
    pageTitle: 'mcp-scope Rules Reference',
    heading: 'mcp-scope Built-in Rules',
    subtitle: `${rules.length} security, schema, token, and config rules`,
    version: TOOL_VERSION,
    timestamp: new Date().toISOString(),
    bodyHtml,
    reportData: rules,
    downloadName: 'mcp-scope-rules.json',
  });
}

export function formatHtmlDoctorReport(report: DoctorReport): string {
  const s = report.summary;
  const envRows = report.environment
    .map(
      (c) => `
      <tr>
        <td><strong>${escapeHtml(c.name)}</strong></td>
        <td><span class="sev-pill ${c.status === 'pass' ? 'sev-info' : c.status === 'warn' ? 'sev-medium' : 'sev-critical'}">${escapeHtml(c.status.toUpperCase())}</span></td>
        <td>${escapeHtml(c.detail)}</td>
      </tr>`,
    )
    .join('');

  const configRows =
    report.configs.length === 0
      ? `<tr><td colspan="5" class="empty-state">No local MCP configs discovered.</td></tr>`
      : report.configs
          .map((cfg) => {
            if (cfg.error) {
              return `
          <tr>
            <td><strong>${escapeHtml(cfg.client)}</strong></td>
            <td><code>${escapeHtml(cfg.configPath)}</code></td>
            <td><span class="sev-pill sev-critical">ERROR</span></td>
            <td class="num">-</td>
            <td>${escapeHtml(cfg.error)}</td>
          </tr>`;
            }
            const r = cfg.report!;
            return `
          <tr>
            <td><strong>${escapeHtml(cfg.client)}</strong></td>
            <td><code>${escapeHtml(cfg.configPath)}</code></td>
            <td><span class="grade-pill ${gradeBadgeClass(r.grade)}">${r.score}/100 (${escapeHtml(r.grade)})</span></td>
            <td class="num">${r.servers.length}</td>
            <td class="num">${r.totalLiveTokens > 0 ? `~${r.totalLiveTokens.toLocaleString()} tok` : '-'}</td>
          </tr>`;
          })
          .join('');

  const checklistHtml =
    report.checklist.length === 0
      ? `<div class="empty-state">All checks passed! Your local MCP environment is healthy.</div>`
      : report.checklist
          .map(
            (item, idx) => `
        <article class="finding-card sev-${escapeHtml(item.priority)}">
          <div class="finding-head">
            <strong>#${idx + 1}</strong>
            <span class="sev-pill sev-${escapeHtml(item.priority)}">${escapeHtml(item.priority.toUpperCase())}</span>
            <code class="rule-id">${escapeHtml(item.ruleId)}</code>
            <span class="cat-pill">${escapeHtml(item.source)}</span>
            ${item.target ? `<code class="target-code">${escapeHtml(item.target)}</code>` : ''}
          </div>
          <p class="finding-msg">${escapeHtml(item.action)}</p>
        </article>`,
          )
          .join('');

  const bodyHtml = `
    <section class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">Overall Score</div>
        <div class="kpi-value">${s.overallScore}/100</div>
        <div class="kpi-sub">Grade ${escapeHtml(s.overallGrade)} &middot; ${report.durationMs}ms</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Configs &amp; Servers</div>
        <div class="kpi-value">${s.configsFound} configs</div>
        <div class="kpi-sub">${s.totalServers} servers (${s.enabledServers} enabled)</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Live Token Footprint</div>
        <div class="kpi-value">${report.live ? `~${s.totalLiveTokens.toLocaleString()} tok` : 'Static'}</div>
        <div class="kpi-sub">${report.live ? `~$${s.estimatedMonthlyCostUsd.toFixed(2)}/mo @ 100 turns/day` : 'Pass --live to probe servers'}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Fix Checklist</div>
        <div class="kpi-value">${report.checklist.length}</div>
        <div class="kpi-sub">${s.severityCounts.critical} crit &middot; ${s.severityCounts.high} high &middot; ${s.severityCounts.medium} med</div>
      </div>
    </section>

    <section class="panel">
      <div class="panel-header"><h2>Environment Checks</h2></div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Check</th><th>Status</th><th>Detail</th></tr></thead>
          <tbody>${envRows}</tbody>
        </table>
      </div>
    </section>

    <section class="panel">
      <div class="panel-header"><h2>Discovered MCP Configs (${report.configs.length})</h2></div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Client</th><th>Path</th><th>Score</th><th>Servers</th><th>Live Tokens</th></tr></thead>
          <tbody>${configRows}</tbody>
        </table>
      </div>
    </section>

    <section class="panel">
      <div class="panel-header"><h2>Actionable Fix Checklist (${report.checklist.length})</h2></div>
      <div class="findings-list">${checklistHtml}</div>
    </section>
  `;

  return renderHtmlShell({
    pageTitle: 'mcp-scope Doctor Report',
    heading: 'mcp-scope Environment & MCP Doctor',
    subtitle: `${s.configsFound} config(s) discovered in ${report.cwd}`,
    score: s.overallScore,
    grade: s.overallGrade,
    version: report.toolVersion,
    timestamp: report.timestamp,
    statusPassed: s.passed,
    statusLabel: s.passed ? 'PASSED' : `FAILED (${s.failureReasons.join('; ')})`,
    bodyHtml,
    reportData: report,
    downloadName: 'mcp-scope-doctor-report.json',
  });
}
