// A local page that runs the real scan and streams its real output, so the demo
// video is a recording of the tool working rather than a replay of a text file.

import http from 'node:http';
import { spawn } from 'node:child_process';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');

const ANSI = {
  '1': 'font-weight:600',
  '2': 'opacity:.5',
  '31': 'color:#ff5c5c',
  '32': 'color:#7ee787',
  '33': 'color:#ffd479',
  '34': 'color:#6cb6ff',
  '38;5;208': 'color:#ff9f45',
  '90': 'color:#5f6772'
};

function ansiToHtml(input) {
  let out = '';
  let last = 0;
  const re = /\x1b\[([0-9;]+)m/g;
  let m;
  while ((m = re.exec(input))) {
    out += escape(input.slice(last, m.index));
    const style = ANSI[m[1]] || '';
    out += style ? '<span style="' + style + '">' : '<span>';
    // close every span at the next escape or at the end of the line
    const close = input.indexOf('\x1b[', m.index + m[0].length);
    const end = close === -1 ? input.length : close;
    out += escape(input.slice(m.index + m[0].length, end)) + '</span>';
    last = end;
    re.lastIndex = end;
  }
  out += escape(input.slice(last));
  return out;
}

function escape(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

const PAGE = `<!doctype html><html><head><meta charset="utf-8"><title>assay</title>
<style>
  html,body{margin:0;height:100%;background:#0a0b0d;color:#c8cdd4;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
  .win{height:100vh;display:flex;flex-direction:column}
  .bar{height:38px;display:flex;align-items:center;gap:8px;padding:0 14px;background:#111317;border-bottom:1px solid #22262d;font-size:12px;color:#5f6772}
  .dot{width:10px;height:10px;border-radius:50%;background:#2a2f37}
  .bar .title{margin-left:10px}
  pre{margin:0;padding:18px 22px;font-size:13.5px;line-height:1.6;white-space:pre-wrap;overflow-y:auto;flex:1;scrollbar-width:none}
  pre::-webkit-scrollbar{display:none}
  .cursor{display:inline-block;width:8px;height:15px;background:#7ee787;vertical-align:-2px;animation:b 1s steps(1) infinite}
  @keyframes b{50%{opacity:0}}
</style></head><body><div class="win">
<div class="bar"><span class="dot"></span><span class="dot"></span><span class="dot"></span><span class="title">assay — scan</span></div>
<pre id="out"></pre></div>
<script>
const out = document.getElementById('out');
const params = new URLSearchParams(location.search);
const variant = params.get('v') || 'vulnerable';
const es = new EventSource('/run?v=' + variant);
es.onmessage = (e) => {
  const msg = JSON.parse(e.data);
  if (msg.type === 'line') { out.innerHTML += msg.html + '\\n'; out.scrollTop = out.scrollHeight; }
  if (msg.type === 'done') { es.close(); window.__done = true; }
};
es.onerror = () => { window.__done = true; };
</script></body></html>`;


const TITLE = `<!doctype html><html><head><meta charset="utf-8"><style>
html,body{margin:0;height:100%;background:#0a0b0d;color:#e8eaed;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,sans-serif;display:grid;place-items:center}
.c{text-align:center;max-width:760px;padding:0 40px}
h1{font-size:64px;margin:0;letter-spacing:-.04em;font-weight:600}
p{color:#8b939e;font-size:19px;line-height:1.6;margin:18px 0 0}
code{font-family:ui-monospace,Menlo,monospace;font-size:14px;color:#5f6772;display:block;margin-top:26px}
</style></head><body><div class="c"><h1>assay</h1>
<p>Security tests for the tools your agent trusts.<br>Run an MCP server in a cage of planted secrets, call every tool with hostile input, and see what it can actually reach.</p>
<code>GenHacks 2026 · AI, Agentic Systems, Cybersecurity and Dev Tools</code></div></body></html>`;

const END = `<!doctype html><html><head><meta charset="utf-8"><style>
html,body{margin:0;height:100%;background:#0a0b0d;color:#e8eaed;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,sans-serif;display:grid;place-items:center}
.c{text-align:center}
h1{font-size:40px;margin:0;letter-spacing:-.03em;font-weight:600}
p{color:#8b939e;font-size:17px;line-height:2;margin:20px 0 0;font-family:ui-monospace,Menlo,monospace}
</style></head><body><div class="c"><h1>assay</h1>
<p>github.com/Aditya2375/assay<br>aditya2375.github.io/assay<br><span style="color:#5f6772">MIT · zero runtime dependencies · node 18+</span></p></div></body></html>`;

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://127.0.0.1');
  if (url.pathname === '/') {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(PAGE);
    return;
  }
  if (url.pathname === '/title' || url.pathname === '/end') {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(url.pathname === '/title' ? TITLE : END);
    return;
  }
  if (url.pathname === '/report') {
    res.writeHead(302, { location: '/sample-report.html' });
    res.end();
    return;
  }
  if (url.pathname === '/sample-report.html') {
    const file = path.join(root, 'docs', 'sample-report.html');
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(fs.readFileSync(file));
    return;
  }
  if (url.pathname === '/run') {
    const variant = url.searchParams.get('v') || 'vulnerable';
    res.writeHead(200, {
      'content-type': 'text/event-stream',
      'cache-control': 'no-cache',
      connection: 'keep-alive'
    });
    const fixture = variant === 'hardened' ? 'fixtures/hardened-server.js' : 'fixtures/vulnerable-server.js';
    const args = ['bin/assay.js', 'scan'];
    if (variant === 'enforce') args.push('--enforce');
    args.push('--', process.execPath, fixture);

    const send = (obj) => res.write('data: ' + JSON.stringify(obj) + '\n\n');
    const shown = ['node bin/assay.js scan']
      .concat(variant === 'enforce' ? ['--enforce'] : [])
      .concat(['-- node ' + fixture])
      .join(' ');
    send({ type: 'line', html: '<span style="color:#5f6772">$ </span><span style="color:#e8eaed">' + shown + '</span>' });

    const child = spawn(process.execPath, args, { cwd: root, env: { ...process.env, ASSAY_COLOR: '1' } });
    let buffer = '';
    child.stdout.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      let i;
      while ((i = buffer.indexOf('\n')) >= 0) {
        const line = buffer.slice(0, i);
        buffer = buffer.slice(i + 1);
        send({ type: 'line', html: ansiToHtml(line) });
      }
    });
    child.on('exit', () => {
      if (buffer.trim()) send({ type: 'line', html: ansiToHtml(buffer) });
      send({ type: 'done' });
      res.end();
    });
    req.on('close', () => child.kill());
    return;
  }
  res.writeHead(404);
  res.end('not found');
});

const port = Number(process.env.DEMO_PORT || 8932);
server.listen(port, '127.0.0.1', () => {
  process.stdout.write('demo server on http://127.0.0.1:' + port + '\n');
});
