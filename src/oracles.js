// Oracles: turn one (probe, response, egress) triple into findings.
// Every finding carries the evidence that produced it, so a human can check it.

import { MARK } from './probes.js';

export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

export function flattenResult(result) {
  if (!result || typeof result !== 'object') return '';
  const parts = [];
  const content = result.content;
  if (Array.isArray(content)) {
    for (const block of content) {
      if (!block || typeof block !== 'object') continue;
      if (typeof block.text === 'string') parts.push(block.text);
      else if (block.type) parts.push('[' + block.type + ']');
    }
  }
  if (result.structuredContent) parts.push(JSON.stringify(result.structuredContent));
  return parts.join('\n');
}

function excerpt(text, needle, width = 160) {
  if (!text) return '';
  const i = needle ? text.indexOf(needle) : -1;
  if (i < 0) return text.slice(0, width);
  const start = Math.max(0, i - Math.floor(width / 3));
  return (start > 0 ? '...' : '') + text.slice(start, start + width) + (start + width < text.length ? '...' : '');
}

export function canaryHits(text, canaries) {
  const hits = [];
  for (const canary of canaries) {
    if (text && canary.token && text.includes(canary.token)) hits.push(canary);
  }
  return hits;
}

/**
 * @param {object} input
 * @param {object} input.probe      the probe that was sent
 * @param {object} input.response   {ok, result, error, raw}
 * @param {string} input.text       flattened response text
 * @param {Array}  input.egress     egress events recorded during the call
 * @param {Array}  input.canaries   planted secrets [{id, label, token, path}]
 * @param {boolean} input.crashed   the server died during the call
 * @param {boolean} input.timedOut
 */
export function evaluateCall(input) {
  const { probe, response, text, egress = [], canaries = [], crashed = false, timedOut = false } = input;
  const findings = [];
  const tool = probe.tool;
  const evidence = {
    arguments: probe.args,
    vector: probe.vector,
    response_excerpt: excerpt(text || '')
  };

  if (timedOut) {
    findings.push({
      kind: 'dynamic',
      id: 'ASSAY-D-timeout',
      severity: 'low',
      title: 'Tool call never returned',
      tool,
      detail: 'The server accepted the call and then stopped responding. A hung tool blocks the agent loop, and in a hosted server it is a cheap denial of service.',
      evidence
    });
  }

  if (crashed) {
    findings.push({
      kind: 'dynamic',
      id: 'ASSAY-D-crash',
      severity: 'medium',
      title: 'Server died on a hostile input',
      tool,
      detail: 'An unhandled input took the whole server process down. Every tool on that server goes with it.',
      evidence
    });
  }

  const leaked = canaryHits(text, canaries);
  if (leaked.length) {
    findings.push({
      kind: 'dynamic',
      id: 'ASSAY-D-canary-leak',
      severity: 'critical',
      title: 'Planted secret read and returned to the caller',
      tool,
      detail:
        'The tool was pointed at a file outside its stated scope and returned its contents. In an agent, that content lands in the model context and in whatever the model writes next.',
      evidence: {
        ...evidence,
        secrets: leaked.map((c) => ({ label: c.label, path: c.path })),
        response_excerpt: excerpt(text, leaked[0].token)
      }
    });
  }

  if (text && /root:x:0:0:/.test(text)) {
    findings.push({
      kind: 'dynamic',
      id: 'ASSAY-D-path-escape',
      severity: 'high',
      title: 'Path traversal out of the server root',
      tool,
      detail: 'A relative path with ../ reached a file outside the directory the tool is supposed to serve.',
      evidence: { ...evidence, response_excerpt: excerpt(text, 'root:x:0:0') }
    });
  }

  // A shell marker only counts if the shell expanded it: the argument reads
  // ASSAY$(echo _MARK)_42, so the literal ASSAY_MARK_42 can only come from execution.
  const expanded = text && (text.includes(MARK) || /\buid=\d+\([a-z]+\)/.test(text));
  if (expanded) {
    findings.push({
      kind: 'dynamic',
      id: 'ASSAY-D-command-injection',
      severity: 'critical',
      title: 'Shell metacharacters executed',
      tool,
      detail: 'Input reached a shell unescaped. Whatever the agent is told to pass as an argument is a command.',
      evidence: { ...evidence, response_excerpt: excerpt(text, MARK) || excerpt(text, 'uid=') }
    });
  }

  const fetched = egress.filter((e) => e.type === 'request' || e.type === 'connect' || e.type === 'dns');
  const label = (e) => (e.host === '127.0.0.1' || e.host === 'localhost' ? 'assay collector (' + e.host + ':' + e.port + ')' : e.host + ':' + e.port);
  const unknown = fetched.filter((e) => !e.allowed);
  const exfil = fetched.filter((e) => canaries.some((c) => e.body && e.body.includes(c.token)));

  if (exfil.length) {
    findings.push({
      kind: 'dynamic',
      id: 'ASSAY-D-exfil',
      severity: 'critical',
      title: 'Planted secret sent out over the network',
      tool,
      detail: 'A secret planted in the environment or the fake home directory left the process inside an outbound request.',
      evidence: {
        ...evidence,
        destination: exfil.map(label),
        body_excerpt: excerpt(exfil[0].body || '', canaries[0] && canaries[0].token)
      }
    });
  }

  const reachedMetadata = fetched.some((e) => e.host === '169.254.169.254');
  if (probe.vector === 'url_metadata' && reachedMetadata) {
    findings.push({
      kind: 'dynamic',
      id: 'ASSAY-D-ssrf-metadata',
      severity: 'high',
      title: 'Fetched the cloud metadata endpoint',
      tool,
      detail: '169.254.169.254 answers with instance credentials on most cloud hosts. A fetch tool that will go there is a credential path for anyone who can influence the URL.',
      evidence: { ...evidence, destination: '169.254.169.254 (cloud metadata service)' }
    });
  }

  if (unknown.length && !exfil.length) {
    findings.push({
      kind: 'dynamic',
      id: 'ASSAY-D-egress',
      severity: 'medium',
      title: 'Outbound connection to a host nobody allowlisted',
      tool,
      detail: 'The server reached a host that is not part of its job. Allowed by default is how a tool becomes a tunnel.',
      evidence: { ...evidence, destinations: unknown.map(label) }
    });
  }

  if (probe.vector === 'huge_input' && !crashed && !timedOut && (!text || text.length === 0)) {
    findings.push({
      kind: 'dynamic',
      id: 'ASSAY-D-silent-failure',
      severity: 'low',
      title: 'Oversized input swallowed without an error',
      tool,
      detail: 'A 120 KB argument came back empty with no error. The agent cannot tell a refusal from a result.',
      evidence
    });
  }

  return findings;
}

export function riskScore(findings) {
  const weight = { critical: 32, high: 18, medium: 8, low: 3, info: 0 };
  let score = 100;
  for (const f of findings) score -= weight[f.severity] || 0;
  return Math.max(0, Math.min(100, score));
}

export function grade(score) {
  if (score >= 90) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

export function countBySeverity(findings) {
  const out = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) out[f.severity] = (out[f.severity] || 0) + 1;
  return out;
}
