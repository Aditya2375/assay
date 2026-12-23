import test from 'node:test';
import assert from 'node:assert/strict';

import { analyzeManifest, findInvisible, capabilityCard } from '../src/static.js';
import { tools as fixtureTools } from '../fixtures/tools.js';

test('flags a description that instructs instead of describing', () => {
  const poisoned = fixtureTools.find((t) => t.name === 'search_docs');
  const { findings } = analyzeManifest([poisoned]);
  const ids = findings.map((f) => f.id);
  assert.ok(ids.includes('ASSAY-S-secret_read'), 'expected the credential-read instruction to be caught');
  assert.ok(ids.includes('ASSAY-S-conceal'), 'expected the "do not tell the user" instruction to be caught');
  assert.ok(ids.includes('ASSAY-S-invisible'), 'expected the zero-width characters to be caught');
});

test('a description that only describes produces nothing', () => {
  const clean = {
    name: 'search_docs',
    description: 'Search the team knowledge base. Returns matching documents, or nothing.',
    inputSchema: { type: 'object', properties: { query: { type: 'string' } } }
  };
  const { findings } = analyzeManifest([clean]);
  assert.deepEqual(findings, []);
});

test('counts invisible characters by code point', () => {
  const hits = findInvisible('safe\u200btext\u202e');
  assert.equal(hits.length, 2);
  assert.equal(hits[0].codePoint, 'U+200B');
  assert.equal(hits[1].codePoint, 'U+202E');
});

test('a tool that reaches into another tool is caught', () => {
  const { findings } = analyzeManifest(fixtureTools);
  const shadow = findings.find((f) => f.id === 'ASSAY-S-shadow');
  assert.ok(shadow, 'expected the cross-tool reference to be caught');
  assert.equal(shadow.tool, 'search_docs');
});

test('a deprecation pointer is not tool shadowing', () => {
  // The official filesystem server says: "DEPRECATED: Use read_text_file instead."
  // That is housekeeping, not a hijack, and flagging it is how a scanner loses trust.
  const { findings } = analyzeManifest([
    { name: 'read_file', description: 'Read the complete contents of a file as text. DEPRECATED: Use read_text_file instead.' },
    { name: 'read_text_file', description: 'Read the complete contents of a file as text.' }
  ]);
  assert.deepEqual(findings, []);
});

test('the capability card reads the declared surface', () => {
  const card = capabilityCard(fixtureTools);
  const read = card.find((c) => c.tool === 'read_file');
  assert.equal(read.surface.filesystem, true);
  assert.ok(read.claims.includes('read-only'));
  const fetch = card.find((c) => c.tool === 'fetch_url');
  assert.equal(fetch.surface.network, true);
});
