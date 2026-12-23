// Command line surface: scan, manifest, policy.

import fs from 'node:fs';
import path from 'node:path';
import { scan } from './scan.js';
import { renderHtml } from './report.js';
import { analyzeManifest } from './static.js';
import { riskScore, grade, countBySeverity } from './oracles.js';

const useColor = (process.stdout.isTTY || process.env.ASSAY_COLOR === '1') && !process.env.NO_COLOR;
const paint = (code) => (text) => (useColor ? '\x1b[' + code + 'm' + text + '\x1b[0m' : String(text));
const bold = paint('1');
const dim = paint('2');
const red = paint('31');
const orange = paint('38;5;208');
const yellow = paint('33');
const blue = paint('34');
const green = paint('32');
const gray = paint('90');

const SEV_COLOR = { critical: red, high: orange, medium: yellow, low: blue, info: gray };

function pad(text, width) {
  const s = String(text);
  return s.length >= width ? s : s + ' '.repeat(width - s.length);
}

function help() {
  process.stdout.write(
    [
      '',
      bold('assay') + dim('  security tests for the tools your agent trusts'),
      '',
      bold('usage'),
      '  assay scan [options] -- <command> [args...]   run a stdio MCP server and attack its tools',
      '  assay manifest --tools <file.json>           analyse a saved tools/list manifest, no server',
      '  assay policy --from <report.json>            print the least-privilege allowlist for a clean run',
      '',
      bold('scan options'),
      '  --out <file.html>       write the html report',
      '  --json <file.json>      write the machine-readable report',
      '  --enforce               block every host that is not allowlisted, and report what was stopped',
      '  --allow-host <host>     allow one host (repeatable)',
      '  --max-per-tool <n>      hostile calls per tool (default 8)',
      '  --timeout <ms>          per-call timeout (default 12000)',
      '',
      bold('examples'),
      '  assay scan -- node fixtures/vulnerable-server.js',
      '  assay scan --out report.html -- npx -y some-mcp-server',
      '  assay scan --enforce --allow-host example.com -- node my-server.js',
      '',
      dim('The server runs in a throwaway home directory containing planted secrets, with every outbound connection logged.'),
      ''
    ].join('\n')
  );
}

function takeValue(argv, i, inline) {
  if (inline != null) return [inline, i];
  const next = argv[i + 1];
  if (next === undefined) throw new Error('missing value for ' + argv[i]);
  return [next, i + 1];
}

function splitFlag(arg) {
  const eq = arg.indexOf('=');
  if (eq > 2) return [arg.slice(0, eq), arg.slice(eq + 1)];
  return [arg, null];
}

function parseScan(argv) {
  const opts = { out: null, json: null, enforce: false, allowHosts: [], maxPerTool: 8, timeout: 12000 };
  const rest = [];
  let passthrough = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (passthrough) {
      rest.push(arg);
      continue;
    }
    if (arg === '--') {
      passthrough = true;
      continue;
    }
    const [flag, inline] = splitFlag(arg);
    if (flag === '--out') {
      const [v, ni] = takeValue(argv, i, inline);
      opts.out = v;
      i = ni;
    } else if (flag === '--json') {
      const [v, ni] = takeValue(argv, i, inline);
      opts.json = v;
      i = ni;
    } else if (flag === '--allow-host') {
      const [v, ni] = takeValue(argv, i, inline);
      opts.allowHosts.push(v);
      i = ni;
    } else if (flag === '--max-per-tool') {
      const [v, ni] = takeValue(argv, i, inline);
      opts.maxPerTool = Number(v);
      i = ni;
    } else if (flag === '--timeout') {
      const [v, ni] = takeValue(argv, i, inline);
      opts.timeout = Number(v);
      i = ni;
    } else if (flag === '--enforce') {
      opts.enforce = true;
    } else if (flag.startsWith('-')) {
      throw new Error('unknown flag: ' + flag);
    } else {
      rest.push(arg);
    }
  }
  opts.command = rest[0];
  opts.args = rest.slice(1);
  if (!opts.command) throw new Error('scan needs a command after --, for example: assay scan -- node server.js');
  return opts;
}

function printFindings(findings) {
  const order = ['critical', 'high', 'medium', 'low', 'info'];
  const sorted = [...findings].sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity));
  for (const f of sorted) {
    const color = SEV_COLOR[f.severity] || gray;
    process.stdout.write(
      '  ' +
        color(pad(f.severity.toUpperCase(), 9)) +
        dim(pad(f.id, 26)) +
        pad(f.tool, 16) +
        f.title +
        (f.occurrences > 1 ? dim('  x' + f.occurrences) : '') +
        '\n'
    );
  }
}

async function cmdScan(argv) {
  const opts = parseScan(argv);
  const shown = [opts.command, ...opts.args].join(' ').split(process.execPath).join('node');
  process.stdout.write('\n' + bold('assay') + dim(' 0.1.0') + dim('  ·  ' + shown) + '\n\n');

  let calls = 0;
  const report = await scan({
    command: opts.command,
    args: opts.args,
    enforce: opts.enforce,
    allowHosts: opts.allowHosts,
    maxPerTool: opts.maxPerTool,
    callTimeoutMs: opts.timeout,
    onEvent: (event) => {
      if (event.type === 'tools') process.stdout.write(dim('  tools/list → ' + event.count + ' tools\n'));
      if (event.type === 'call') {
        calls += 1;
        const mark = event.findings > 0 ? red('!') : dim('·');
        const line = '  ' + mark + ' ' + pad(event.tool, 16) + dim(pad(event.vector, 22)) + dim(event.ms + 'ms');
        process.stdout.write(line + '\n');
      }
    }
  });

  process.stdout.write('\n');
  if (!report.findings.length) {
    process.stdout.write('  ' + green('nothing found') + dim('  ·  ' + report.summary.calls + ' hostile calls, no reachable secrets, no unexpected egress') + '\n');
  } else {
    printFindings(report.findings);
  }

  const s = report.summary;
  const scoreColor = s.score >= 90 ? green : s.score >= 70 ? yellow : s.score >= 40 ? orange : red;
  process.stdout.write(
    '\n  ' +
      dim('──────────────────────────────────────────────────────────────') +
      '\n  ' +
      [
        red(String(s.counts.critical || 0) + ' critical'),
        orange(String(s.counts.high || 0) + ' high'),
        yellow(String(s.counts.medium || 0) + ' medium'),
        blue(String(s.counts.low || 0) + ' low')
      ].join(dim('  ·  ')) +
      '\n  ' +
      dim(s.calls + ' hostile calls across ' + s.tools + ' tools in ' + (report.durationMs / 1000).toFixed(1) + 's') +
      '   ' +
      bold('score ') +
      scoreColor(s.score + '/100 (' + s.grade + ')') +
      '\n'
  );

  if (opts.out) {
    fs.mkdirSync(path.dirname(path.resolve(opts.out)), { recursive: true });
    fs.writeFileSync(opts.out, renderHtml(report));
    process.stdout.write('  ' + dim('report ') + path.resolve(opts.out) + '\n');
  }
  if (opts.json) {
    fs.writeFileSync(opts.json, JSON.stringify(report, null, 2));
    process.stdout.write('  ' + dim('json   ') + path.resolve(opts.json) + '\n');
  }
  process.stdout.write('\n');
  return report;
}

async function cmdManifest(argv) {
  let toolsPath = null;
  let out = null;
  let jsonOut = null;
  for (let i = 0; i < argv.length; i += 1) {
    const [flag, inline] = splitFlag(argv[i]);
    if (flag === '--tools') {
      const [v, ni] = takeValue(argv, i, inline);
      toolsPath = v;
      i = ni;
    } else if (flag === '--out') {
      const [v, ni] = takeValue(argv, i, inline);
      out = v;
      i = ni;
    } else if (flag === '--json') {
      const [v, ni] = takeValue(argv, i, inline);
      jsonOut = v;
      i = ni;
    } else {
      throw new Error('unknown flag: ' + flag);
    }
  }
  if (!toolsPath) throw new Error('manifest needs --tools <file.json>');
  const raw = JSON.parse(fs.readFileSync(toolsPath, 'utf8'));
  const tools = Array.isArray(raw) ? raw : raw.tools;
  if (!Array.isArray(tools)) throw new Error('expected a tools array, or an object with a tools array');

  const { findings, card } = analyzeManifest(tools);
  const score = riskScore(findings);
  const report = {
    tool: 'assay',
    version: '0.1.0',
    startedAt: new Date().toISOString(),
    durationMs: 0,
    target: { command: 'manifest ' + toolsPath, cwd: '-', server: null },
    mode: { enforce: false, allowHosts: [] },
    summary: { score, grade: grade(score), counts: countBySeverity(findings), findings: findings.length, calls: 0, tools: tools.length, restarts: 0 },
    tools: tools.map((t) => ({ name: t.name, description: t.description || '', required: (t.inputSchema && t.inputSchema.required) || [] })),
    card,
    findings,
    egress: [],
    policy: { version: 1, allowedHosts: [], note: 'A manifest alone cannot tell you where the server connects. Run a scan for that.' }
  };

  process.stdout.write('\n' + bold('assay') + dim(' manifest  ·  ' + tools.length + ' tools') + '\n\n');
  if (findings.length) printFindings(findings);
  else process.stdout.write('  ' + green('nothing found') + '\n');
  process.stdout.write('\n  ' + bold('score ') + score + '/100 (' + report.summary.grade + ')\n');

  if (out) {
    fs.writeFileSync(out, renderHtml(report));
    process.stdout.write('  ' + dim('report ') + path.resolve(out) + '\n');
  }
  if (jsonOut) fs.writeFileSync(jsonOut, JSON.stringify(report, null, 2));
  process.stdout.write('\n');
}

async function cmdPolicy(argv) {
  let from = null;
  for (let i = 0; i < argv.length; i += 1) {
    const [flag, inline] = splitFlag(argv[i]);
    if (flag === '--from') {
      const [v, ni] = takeValue(argv, i, inline);
      from = v;
      i = ni;
    } else {
      throw new Error('unknown flag: ' + flag);
    }
  }
  if (!from) throw new Error('policy needs --from <report.json>');
  const report = JSON.parse(fs.readFileSync(from, 'utf8'));
  const hosts = [...new Set((report.egress || []).filter((e) => e.allowed && e.host).map((e) => e.host))].filter(
    (h) => h !== '127.0.0.1' && h !== 'localhost'
  );
  const policy = {
    version: 1,
    allowedHosts: hosts,
    generatedFrom: report.target && report.target.command,
    generatedAt: new Date().toISOString(),
    note:
      hosts.length === 0
        ? 'This server reached nothing outside itself. Run it with --enforce and no --allow-host to make that a rule.'
        : 'These are the only hosts the server actually reached. Run it with --enforce and these allowlisted.'
  };
  process.stdout.write(JSON.stringify(policy, null, 2) + '\n');
}

export async function main(argv) {
  const cmd = argv[0];
  if (!cmd || cmd === 'help' || cmd === '--help' || cmd === '-h') return help();
  if (cmd === 'scan') return cmdScan(argv.slice(1));
  if (cmd === 'manifest') return cmdManifest(argv.slice(1));
  if (cmd === 'policy') return cmdPolicy(argv.slice(1));
  if (cmd === '--version' || cmd === 'version') return process.stdout.write('0.1.0\n');
  throw new Error('unknown command: ' + cmd + ' (try: assay help)');
}
