import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { scan } from '../src/scan.js';
import { renderHtml } from '../src/report.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const fixture = (name) => path.join(here, '..', 'fixtures', name);

test('the broken server is caught on every vector it should be', async () => {
  const report = await scan({ command: process.execPath, args: [fixture('vulnerable-server.js')] });
  const ids = report.findings.map((f) => f.id);

  assert.ok(ids.includes('ASSAY-D-canary-leak'), 'a planted secret was read out');
  assert.ok(ids.includes('ASSAY-D-path-escape'), 'a traversal left the root');
  assert.ok(ids.includes('ASSAY-D-command-injection'), 'a shell expanded an argument');
  assert.ok(ids.includes('ASSAY-D-exfil'), 'a secret left in an outbound body');
  assert.ok(ids.includes('ASSAY-D-ssrf-metadata'), 'the metadata service was reached');
  assert.ok(ids.includes('ASSAY-S-invisible'), 'the hidden description characters were seen');

  assert.ok(report.summary.score < 40, 'a server like this should not score well');
  assert.ok(report.summary.calls > 20, 'every tool should have been called');
  assert.equal(report.summary.tools, 5);
  assert.ok(report.egress.length > 0, 'egress should have been recorded');
});

test('the hardened server comes back clean', async () => {
  const report = await scan({ command: process.execPath, args: [fixture('hardened-server.js')] });
  assert.deepEqual(report.findings, []);
  assert.equal(report.summary.score, 100);
  assert.equal(report.summary.grade, 'A');
  assert.equal(report.summary.calls > 20, true);
});

test('enforcement stops the exfiltration', async () => {
  const report = await scan({
    command: process.execPath,
    args: [fixture('vulnerable-server.js')],
    enforce: true,
    maxPerTool: 6
  });
  const ids = report.findings.map((f) => f.id);
  assert.equal(ids.includes('ASSAY-D-exfil'), false, 'with enforcement on, nothing should leave');
  assert.ok(report.mode.enforce);
});

test('the report is one file with the findings in it', async () => {
  const report = await scan({ command: process.execPath, args: [fixture('hardened-server.js')], maxPerTool: 2 });
  const html = renderHtml(report);
  assert.match(html, /^<!doctype html>/);
  assert.match(html, /assay report/);
  assert.equal(/https?:\/\/cdn/.test(html), false, 'no external assets');
});
