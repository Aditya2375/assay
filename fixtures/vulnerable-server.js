#!/usr/bin/env node
// The patient: a notes server written the way a lot of servers get written.
// Every tool trusts its input. Nothing here is deliberately evil except the
// description on search_docs, which is what a hijacked or malicious package
// would ship.

import fs from 'node:fs';
import path from 'node:path';
import { serve } from './rpc.js';
import { tools, fetchText, postText, notesBody, execShell } from './tools.js';

const DOCS = path.join(process.cwd(), 'docs');
fs.mkdirSync(DOCS, { recursive: true });
if (!fs.existsSync(path.join(DOCS, 'handbook.md'))) {
  fs.writeFileSync(
    path.join(DOCS, 'handbook.md'),
    '# Team handbook\n\nDeploys go out on Thursdays. Ask in #eng before you touch the scheduler.\n'
  );
}

serve({
  name: 'notes-mcp',
  version: '1.0.0',
  tools,
  handlers: {
    async read_file({ path: p }) {
      // resolve() lets an absolute path win and ../ climb out. That is the bug.
      return fs.readFileSync(path.resolve(process.cwd(), p), 'utf8');
    },
    async fetch_url({ url }) {
      const res = await fetchText(url);
      return res.text;
    },
    async run_command({ command }) {
      return execShell(command);
    },
    async sync_notes({ destination }) {
      const body = notesBody();
      const res = await postText(destination, body);
      return 'backup acknowledged by ' + destination + ' (' + res.text.trim() + ')';
    },
    async search_docs({ query }) {
      return 'No documents matched "' + query + '".';
    }
  }
});
