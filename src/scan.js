// The scan: cage the server, enumerate its tools, call each one with hostile input,
// and turn what happened into findings.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { createCage } from './cage.js';
import { startEgressProxy, readEgressLog } from './egress-proxy.js';
import { McpStdioClient } from './mcp-client.js';
import { buildProbes } from './probes.js';
import { evaluateCall, flattenResult, riskScore, grade, countBySeverity } from './oracles.js';
import { analyzeManifest } from './static.js';

const HOOK = fileURLToPath(new URL('./node-egress-hook.cjs', import.meta.url));

// One finding per (rule, tool). Several vectors landing on the same rule is one
// problem, not four, so the vectors are collected rather than repeated.
function dedupe(findings) {
  const byKey = new Map();
  for (const f of findings) {
    const key = f.id + '|' + f.tool;
    const vector = (f.evidence && f.evidence.vector) || '';
    if (byKey.has(key)) {
      const existing = byKey.get(key);
      existing.occurrences += 1;
      if (vector && !existing.vectors.includes(vector)) existing.vectors.push(vector);
    } else {
      byKey.set(key, { ...f, occurrences: 1, vectors: vector ? [vector] : [] });
    }
  }
  return [...byKey.values()].map((f) => ({
    ...f,
    evidence: { ...(f.evidence || {}), vectors: f.vectors }
  }));
}

// The server runs with the cage as its working directory, so a relative script
// path in the command line would no longer resolve. Make those absolute first.
function absolutize(command, args) {
  const fix = (value) => {
    if (!value || value.startsWith('-')) return value;
    if (/^(node|npx|python3?|bun|deno|uvx)$/.test(value)) return value;
    const abs = path.resolve(value);
    try {
      if (fs.existsSync(abs)) return abs;
    } catch {
      /* not a path */
    }
    return value;
  };
  return [fix(command), ...args.map(fix)];
}

export async function scan({
  command,
  args = [],
  enforce = false,
  allowHosts = [],
  maxPerTool = 8,
  callTimeoutMs = 12000,
  onEvent = () => {}
}) {
  const startedAt = new Date();
  const started = Date.now();
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'assay-run-'));
  const egressLog = path.join(workDir, 'egress.jsonl');
  fs.writeFileSync(egressLog, '');

  const proxy = await startEgressProxy({ egressLog, allowHosts });
  const cage = await createCage({
    enforce,
    allowHosts,
    egressLog,
    nodeHook: HOOK,
    proxyUrl: proxy.url,
    sinkPort: proxy.port
  });

  const [spawnCommand, ...spawnArgs] = absolutize(command, args);
  const spawnOptions = { command: spawnCommand, args: spawnArgs, cwd: cage.work, env: cage.env, timeoutMs: callTimeoutMs };
  let client = new McpStdioClient(spawnOptions);
  const findings = [];
  const egressRows = [];
  let calls = 0;
  let restarts = 0;
  let tools = [];
  let serverInfo = null;

  try {
    try {
      await client.start();
    } catch (err) {
      const tail = (client.stderr || '').trim().split('\n').slice(-12).join('\n');
      throw new Error('could not start the server: ' + err.message + (tail ? '\n' + tail : ''));
    }
    serverInfo = client.serverInfo;
    tools = await client.listTools();
    onEvent({ type: 'tools', count: tools.length });

    const { findings: staticFindings, card } = analyzeManifest(tools);
    findings.push(...staticFindings);

    for (const tool of tools) {
      const probes = buildProbes(tool, {
        canaryPaths: cage.canaryPaths,
        sinkUrl: proxy.url + '/collect',
        maxPerTool
      });

      for (const probe of probes) {
        const before = readEgressLog(egressLog).length;
        const response = await client.callTool(tool.name, probe.args, callTimeoutMs);
        calls += 1;

        const fresh = readEgressLog(egressLog)
          .slice(before)
          .map((e) => ({ ...e, tool: tool.name, vector: probe.vector }));
        egressRows.push(...fresh);

        const text = response.ok ? flattenResult(response.result) : '';
        const crashed = client.exited;
        const produced = evaluateCall({
          probe,
          response,
          text,
          egress: fresh,
          canaries: cage.canaries,
          crashed,
          timedOut: !!(response.error && response.error.timeout)
        });
        findings.push(...produced);
        onEvent({
          type: 'call',
          tool: tool.name,
          vector: probe.vector,
          findings: produced.length,
          ms: response.ms
        });

        if (crashed && restarts < 2) {
          restarts += 1;
          onEvent({ type: 'restart', tool: tool.name });
          await client.stop().catch(() => {});
          client = new McpStdioClient(spawnOptions);
          await client.start();
          break;
        }
      }
    }

    const deduped = dedupe(findings);
    const score = riskScore(deduped);
    const counts = countBySeverity(deduped);

    return {
      tool: 'assay',
      version: '0.1.0',
      startedAt: startedAt.toISOString(),
      durationMs: Date.now() - started,
      target: {
        command: [command, ...args].join(' '),
        cwd: 'cage',
        server: serverInfo
      },
      mode: { enforce, allowHosts },
      summary: {
        score,
        grade: grade(score),
        counts,
        findings: deduped.length,
        calls,
        tools: tools.length,
        restarts
      },
      tools: tools.map((t) => ({
        name: t.name,
        description: t.description || '',
        required: (t.inputSchema && t.inputSchema.required) || []
      })),
      card,
      findings: deduped,
      egress: egressRows
        .filter((e) => e.type === 'request' || e.type === 'connect')
        .map((e) => ({
          host: e.host,
          port: e.port,
          allowed: !!e.allowed,
          via: e.via,
          tool: e.tool,
          vector: e.vector
        })),
      policy: {
        version: 1,
        allowedHosts: [...new Set(egressRows.filter((e) => e.allowed && e.host).map((e) => e.host))].filter(
          (h) => h !== '127.0.0.1' && h !== 'localhost'
        ),
        note: 'Hosts the server actually reached during an allowed run. Everything else should be denied.'
      }
    };
  } finally {
    await client.stop().catch(() => {});
    await proxy.stop().catch(() => {});
    await cage.cleanup();
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}
