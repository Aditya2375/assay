// The report: one self-contained HTML file. No external assets, no CDN,
// no fonts to fetch. Open it from disk and it still looks like this.

function esc(value) {
  return String(value == null ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

const SEVERITY_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };

const STYLE = `
:root{
  --bg:#0a0b0d; --panel:#111317; --panel-2:#15181d; --line:#22262d; --line-soft:#1a1d23;
  --ink:#e8eaed; --muted:#8b939e; --dim:#5f6772;
  --critical:#ff5c5c; --high:#ff9f45; --medium:#ffd479; --low:#6cb6ff; --ok:#7ee787;
  --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;
  --sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,Helvetica,Arial,sans-serif;
}
*{box-sizing:border-box}
html,body{margin:0;background:var(--bg);color:var(--ink);font-family:var(--sans);-webkit-font-smoothing:antialiased}
body{padding:40px 24px 80px}
.wrap{max-width:1040px;margin:0 auto}
a{color:var(--low)}
.top{display:flex;align-items:flex-start;justify-content:space-between;gap:32px;flex-wrap:wrap}
.brand{display:flex;align-items:baseline;gap:12px}
.brand h1{font-size:22px;letter-spacing:-.02em;margin:0;font-weight:600}
.brand span{font-family:var(--mono);font-size:12px;color:var(--dim)}
.tag{color:var(--muted);font-size:14px;margin:10px 0 0;max-width:52ch;line-height:1.5}
.score{display:flex;align-items:center;gap:16px;background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:14px 18px}
.dial{width:76px;height:76px;position:relative}
.dial svg{transform:rotate(-90deg)}
.dial b{position:absolute;inset:0;display:grid;place-items:center;font-size:22px;font-weight:600;font-family:var(--mono)}
.score .meta{font-size:12px;color:var(--muted);line-height:1.6}
.score .meta b{display:block;color:var(--ink);font-size:13px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin:28px 0 8px}
.tile{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.tile .n{font-family:var(--mono);font-size:24px;line-height:1.1}
.tile .k{font-size:11px;text-transform:uppercase;letter-spacing:.09em;color:var(--dim);margin-top:6px}
h2{font-size:13px;text-transform:uppercase;letter-spacing:.1em;color:var(--muted);margin:40px 0 14px;font-weight:600}
.target{font-family:var(--mono);font-size:12.5px;color:var(--muted);background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px 14px;overflow:auto}
.card-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:10px}
.cap{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.cap .name{font-family:var(--mono);font-size:13px}
.cap .surf{display:flex;gap:6px;flex-wrap:wrap;margin-top:10px}
.chip{font-size:10.5px;letter-spacing:.04em;text-transform:uppercase;padding:3px 7px;border-radius:5px;border:1px solid var(--line);color:var(--muted);background:var(--panel-2)}
.chip.on{color:var(--ink);border-color:#333a44}
.chip.claim{color:var(--ok);border-color:rgba(126,231,135,.35)}
.finding{background:var(--panel);border:1px solid var(--line);border-left:3px solid var(--line);border-radius:12px;padding:16px 18px;margin-bottom:10px}
.finding.critical{border-left-color:var(--critical)}
.finding.high{border-left-color:var(--high)}
.finding.medium{border-left-color:var(--medium)}
.finding.low{border-left-color:var(--low)}
.finding .head{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.sev{font-family:var(--mono);font-size:10.5px;letter-spacing:.08em;text-transform:uppercase;padding:3px 8px;border-radius:5px}
.sev.critical{background:rgba(255,92,92,.14);color:var(--critical)}
.sev.high{background:rgba(255,159,69,.14);color:var(--high)}
.sev.medium{background:rgba(255,212,121,.13);color:var(--medium)}
.sev.low{background:rgba(108,182,255,.13);color:var(--low)}
.sev.info{background:rgba(139,147,158,.15);color:var(--muted)}
.finding .id{font-family:var(--mono);font-size:11.5px;color:var(--dim)}
.finding .tool{font-family:var(--mono);font-size:11.5px;color:var(--low)}
.finding h3{font-size:15px;margin:10px 0 6px;font-weight:600;letter-spacing:-.01em}
.finding p{margin:0;color:var(--muted);font-size:13.5px;line-height:1.6;max-width:78ch}
details{margin-top:12px}
summary{cursor:pointer;font-size:12px;color:var(--dim);font-family:var(--mono);letter-spacing:.02em}
summary:hover{color:var(--muted)}
pre{background:#0c0e11;border:1px solid var(--line-soft);border-radius:8px;padding:12px 14px;overflow:auto;font-family:var(--mono);font-size:12px;line-height:1.55;color:#c8cdd4;margin:10px 0 0;white-space:pre-wrap;word-break:break-word}
table{width:100%;border-collapse:collapse;font-family:var(--mono);font-size:12px}
th{text-align:left;color:var(--dim);font-weight:500;text-transform:uppercase;letter-spacing:.08em;font-size:10.5px;padding:0 10px 8px 0;border-bottom:1px solid var(--line)}
td{padding:8px 10px 8px 0;border-bottom:1px solid var(--line-soft);color:var(--muted)}
td.allow{color:var(--ok)}
td.deny{color:var(--high)}
.foot{margin-top:48px;padding-top:18px;border-top:1px solid var(--line);color:var(--dim);font-size:11.5px;font-family:var(--mono);display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap}
.empty{color:var(--dim);font-size:13px;font-style:italic}
@media print{body{background:#fff;color:#111}.finding,.tile,.cap,.score,.target{background:#fff;border-color:#ddd}pre{background:#f6f7f8;color:#111}}
`;

function dial(score, grade) {
  const r = 30;
  const c = 2 * Math.PI * r;
  const filled = (Math.max(0, Math.min(100, score)) / 100) * c;
  const color = score >= 90 ? 'var(--ok)' : score >= 70 ? 'var(--medium)' : score >= 40 ? 'var(--high)' : 'var(--critical)';
  return `<div class="dial"><svg width="76" height="76" viewBox="0 0 76 76">
    <circle cx="38" cy="38" r="${r}" fill="none" stroke="#1e2228" stroke-width="7"/>
    <circle cx="38" cy="38" r="${r}" fill="none" stroke="${color}" stroke-width="7"
      stroke-dasharray="${filled.toFixed(1)} ${(c - filled).toFixed(1)}" stroke-linecap="round"/>
  </svg><b style="color:${color}">${grade}</b></div>`;
}

function reproduceFrame(finding, report) {
  const args = (finding.evidence && finding.evidence.arguments) || {};
  const frames = [
    {
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'assay', version: '0.1.0' } }
    },
    { jsonrpc: '2.0', method: 'notifications/initialized', params: {} },
    { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: finding.tool, arguments: args } }
  ];
  const payload = frames.map((f) => JSON.stringify(f)).join('\\n');
  return `printf '%s\\n' '${payload.replace(/'/g, "'\\''")}' | ${report.target.command}`;
}

function findingBlock(finding, report) {
  const evidence = finding.evidence || {};
  const rows = [];
  if (evidence.arguments) rows.push(['arguments', JSON.stringify(evidence.arguments, null, 2)]);
  if (evidence.vector) rows.push(['vector', evidence.vector]);
  if (evidence.matched) rows.push(['matched text', evidence.matched]);
  if (evidence.response_excerpt) rows.push(['response', evidence.response_excerpt]);
  if (evidence.destinations || evidence.destination) rows.push(['destination', [].concat(evidence.destinations || evidence.destination).join(', ')]);
  if (evidence.secrets) rows.push(['secrets exposed', evidence.secrets.map((s) => s.label + ' (' + s.path + ')').join(', ')]);
  if (evidence.body_excerpt) rows.push(['outbound body', evidence.body_excerpt]);
  if (evidence.count) rows.push(['count', String(evidence.count)]);

  return `<div class="finding ${finding.severity}">
    <div class="head">
      <span class="sev ${finding.severity}">${SEVERITY_LABEL[finding.severity] || finding.severity}</span>
      <span class="id">${esc(finding.id)}</span>
      <span class="tool">${esc(finding.tool)}</span>
    </div>
    <h3>${esc(finding.title)}</h3>
    <p>${esc(finding.detail)}</p>
    <details><summary>evidence</summary><pre>${esc(rows.map(([k, v]) => k + ': ' + v).join('\\n'))}</pre></details>
    <details><summary>reproduce without assay</summary><pre>${esc(reproduceFrame(finding, report))}</pre></details>
  </div>`;
}

export function renderHtml(report) {
  const s = report.summary;
  const order = ['critical', 'high', 'medium', 'low', 'info'];
  const findings = [...report.findings].sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity));
  const card = report.card || [];
  const egress = report.egress || [];

  const cardHtml = card
    .map((c) => {
      const surf = Object.entries(c.surface)
        .map(([k, on]) => `<span class="chip ${on ? 'on' : ''}">${esc(k)}</span>`)
        .join('');
      const claims = c.claims.map((cl) => `<span class="chip claim">claims ${esc(cl)}</span>`).join('');
      const count = report.findings.filter((f) => f.tool === c.tool).length;
      return `<div class="cap"><div class="name">${esc(c.tool)}${count ? ' <span class="sev high" style="margin-left:6px">' + count + '</span>' : ''}</div>
        <div class="surf">${surf}${claims}</div></div>`;
    })
    .join('');

  const egressHtml = egress.length
    ? `<table><thead><tr><th>host</th><th>port</th><th>via</th><th>tool</th><th>vector</th><th>allowed</th></tr></thead><tbody>${egress
        .map(
          (e) =>
            `<tr><td>${esc(e.host)}</td><td>${esc(e.port)}</td><td>${esc(e.via)}</td><td>${esc(e.tool || '')}</td><td>${esc(
              e.vector || ''
            )}</td><td class="${e.allowed ? 'allow' : 'deny'}">${e.allowed ? 'yes' : 'no'}</td></tr>`
        )
        .join('')}</tbody></table>`
    : '<p class="empty">No outbound connections were attempted.</p>';

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>assay report · ${esc(report.target.command)}</title>
<style>${STYLE}</style></head>
<body><div class="wrap">
  <div class="top">
    <div>
      <div class="brand"><h1>assay</h1><span>report</span></div>
      <p class="tag">Security tests for the tools your agent trusts. Every tool was called with hostile input inside a cage of planted secrets, and every outbound connection was recorded.</p>
    </div>
    <div class="score">${dial(s.score, s.grade)}
      <div class="meta"><b>${s.findings} findings</b>
        ${s.counts.critical || 0} critical · ${s.counts.high || 0} high · ${s.counts.medium || 0} medium · ${s.counts.low || 0} low<br>
        ${s.score}/100
      </div>
    </div>
  </div>

  <div class="tiles">
    <div class="tile"><div class="n">${s.tools}</div><div class="k">tools</div></div>
    <div class="tile"><div class="n">${s.calls}</div><div class="k">hostile calls</div></div>
    <div class="tile"><div class="n">${s.counts.critical || 0}</div><div class="k">critical</div></div>
    <div class="tile"><div class="n">${egress.length}</div><div class="k">egress attempts</div></div>
    <div class="tile"><div class="n">${(report.durationMs / 1000).toFixed(1)}s</div><div class="k">runtime</div></div>
  </div>

  <h2>target</h2>
  <div class="target">${esc(report.target.command)}${report.mode.enforce ? '  ·  enforcement on' : ''}</div>

  <h2>what each tool reaches for</h2>
  <div class="card-grid">${cardHtml || '<p class="empty">No tools listed.</p>'}</div>

  <h2>findings</h2>
  ${findings.map((f) => findingBlock(f, report)).join('') || '<p class="empty">Nothing found. That is the result you want, and it is worth rerunning after every change.</p>'}

  <h2>egress</h2>
  ${egressHtml}

  <h2>suggested policy</h2>
  <pre>${esc(JSON.stringify(report.policy, null, 2))}</pre>

  <div class="foot"><span>assay ${esc(report.version)} · ${esc(report.startedAt)}</span><span>${esc(
    (report.target.server && report.target.server.name) || 'unknown server'
  )} ${esc((report.target.server && report.target.server.version) || '')}</span></div>
</div></body></html>`;
}
