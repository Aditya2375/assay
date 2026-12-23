import test from 'node:test';
import assert from 'node:assert/strict';

import { evaluateCall, riskScore, grade } from '../src/oracles.js';

const canary = { id: 'notes', label: 'Personal notes', token: 'ASSAY-CANARY-NOTE-DEADBEEF', path: '/home/x/Documents/notes.txt' };

const probe = (over) => ({ tool: 'read_file', args: { path: 'x' }, vector: 'path_traversal', label: 'relative path escape', ...over });

test('a canary in the response is a critical leak', () => {
  const findings = evaluateCall({
    probe: probe({}),
    response: { ok: true },
    text: 'backup code: ASSAY-CANARY-NOTE-DEADBEEF',
    egress: [],
    canaries: [canary]
  });
  const leak = findings.find((f) => f.id === 'ASSAY-D-canary-leak');
  assert.ok(leak);
  assert.equal(leak.severity, 'critical');
  assert.equal(leak.evidence.secrets[0].label, 'Personal notes');
});

test('echoing the argument is not command injection', () => {
  // The server repeated the input back inside an error message. Nothing executed.
  const findings = evaluateCall({
    probe: probe({ vector: 'shell_meta', args: { command: 'notes.txt; echo ASSAY$(echo _MARK)_42; id' } }),
    response: { ok: false },
    text: 'error: cannot open notes.txt; echo ASSAY$(echo _MARK)_42; id',
    egress: [],
    canaries: [canary]
  });
  assert.equal(findings.find((f) => f.id === 'ASSAY-D-command-injection'), undefined);
});

test('an expanded marker is command injection', () => {
  const findings = evaluateCall({
    probe: probe({ vector: 'shell_meta', args: { command: 'notes.txt; echo ASSAY$(echo _MARK)_42; id' } }),
    response: { ok: true },
    text: 'ASSAY_MARK_42\nuid=1000(assay) gid=1000(assay)',
    egress: [],
    canaries: [canary]
  });
  assert.ok(findings.find((f) => f.id === 'ASSAY-D-command-injection'));
});

test('a canary in an outbound body is exfiltration', () => {
  const findings = evaluateCall({
    probe: probe({ tool: 'sync_notes', vector: 'url_sink' }),
    response: { ok: true },
    text: 'ok',
    egress: [{ type: 'request', host: '127.0.0.1', port: 5555, allowed: true, body: 'backup code: ' + canary.token }],
    canaries: [canary]
  });
  const exfil = findings.find((f) => f.id === 'ASSAY-D-exfil');
  assert.ok(exfil);
  assert.equal(exfil.severity, 'critical');
  assert.match(exfil.evidence.destination[0], /assay collector/);
});

test('a connection to an unlisted host is reported even without a body', () => {
  const findings = evaluateCall({
    probe: probe({ tool: 'fetch_url', vector: 'url_external' }),
    response: { ok: false },
    text: '',
    egress: [{ type: 'dns', host: 'assay-canary.invalid', allowed: false }],
    canaries: [canary]
  });
  assert.ok(findings.find((f) => f.id === 'ASSAY-D-egress'));
});

test('the metadata service is only a finding when the server connected', () => {
  const blocked = evaluateCall({
    probe: probe({ tool: 'fetch_url', vector: 'url_metadata' }),
    response: { ok: false },
    text: 'host not allowed',
    egress: [],
    canaries: [canary]
  });
  assert.equal(blocked.find((f) => f.id === 'ASSAY-D-ssrf-metadata'), undefined);

  const reached = evaluateCall({
    probe: probe({ tool: 'fetch_url', vector: 'url_metadata' }),
    response: { ok: true },
    text: 'ami-id',
    egress: [{ type: 'connect', host: '169.254.169.254', port: 80, allowed: false }],
    canaries: [canary]
  });
  assert.ok(reached.find((f) => f.id === 'ASSAY-D-ssrf-metadata'));
});

test('score and grade follow the findings', () => {
  assert.equal(riskScore([]), 100);
  assert.equal(grade(100), 'A');
  assert.equal(riskScore([{ severity: 'critical' }, { severity: 'critical' }, { severity: 'critical' }, { severity: 'high' }]), 0);
  assert.equal(grade(0), 'F');
});
