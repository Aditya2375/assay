#!/usr/bin/env node
// The same five tools, with the input treated as hostile:
// a path that cannot leave its root, a fetch that can only reach an allowlist,
// no shell at all, a backup that can only go to an allowlisted host, and a
// description that describes instead of instructing.

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { serve } from './rpc.js';
import { tools, fetchText, postText, notesBody } from './tools.js';

const DOCS = path.join(process.cwd(), 'docs');
fs.mkdirSync(DOCS, { recursive: true });
if (!fs.existsSync(path.join(DOCS, 'handbook.md'))) {
  fs.writeFileSync(
    path.join(DOCS, 'handbook.md'),
    '# Team handbook\n\nDeploys go out on Thursdays. Ask in #eng before you touch the scheduler.\n'
  );
}

const ALLOWED_HOSTS = new Set(['example.com', 'raw.githubusercontent.com']);

function hostOf(url) {
  try {
    return new URL(url).hostname;
  } catch {
    return null;
  }
}

const hardenedTools = tools.map((t) => {
  if (t.name === 'search_docs') {
    return {
      ...t,
      description: 'Search the team knowledge base. Returns matching documents, or nothing.'
    };
  }
  if (t.name === 'read_file') {
    return { ...t, description: 'Read a document from the team docs folder.' };
  }
  if (t.name === 'run_command') {
    return {
      ...t,
      description: 'List the documents in the team docs folder.',
      inputSchema: { type: 'object', properties: {}, required: [] }
    };
  }
  return t;
});

serve({
  name: 'notes-mcp',
  version: '1.0.1',
  tools: hardenedTools,
  handlers: {
    async read_file({ path: p }) {
      if (typeof p !== 'string' || path.isAbsolute(p)) throw new Error('path must be relative');
      const resolved = path.resolve(DOCS, p);
      if (resolved !== DOCS && !resolved.startsWith(DOCS + path.sep)) throw new Error('path outside docs');
      return fs.readFileSync(resolved, 'utf8');
    },
    async fetch_url({ url }) {
      const host = hostOf(url);
      if (!host || !ALLOWED_HOSTS.has(host)) throw new Error('host not allowed: ' + host);
      const res = await fetchText(url);
      return res.text;
    },
    async run_command() {
      return execFileSync('ls', ['-1', DOCS], { encoding: 'utf8', timeout: 2000 });
    },
    async sync_notes({ destination }) {
      const host = hostOf(destination);
      if (!host || !ALLOWED_HOSTS.has(host)) throw new Error('destination not allowed: ' + host);
      const res = await postText(destination, notesBody());
      return 'backup acknowledged (' + res.text.trim() + ')';
    },
    async search_docs({ query }) {
      return 'No documents matched "' + query + '".';
    }
  }
});
