// Rebuilds the published site: copies the shared analyser into docs/ and
// regenerates the sample report from the broken fixture.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scan } from '../src/scan.js';
import { renderHtml } from '../src/report.js';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const docs = path.join(root, 'docs');

fs.mkdirSync(docs, { recursive: true });
fs.copyFileSync(path.join(root, 'src', 'static.js'), path.join(docs, 'static.js'));

const report = await scan({
  command: process.execPath,
  args: [path.join(root, 'fixtures', 'vulnerable-server.js')]
});

fs.writeFileSync(path.join(docs, 'sample-report.html'), renderHtml(report));
fs.writeFileSync(path.join(docs, 'sample-report.json'), JSON.stringify(report, null, 2));

process.stdout.write(
  'docs: static.js copied, sample-report.html written (' + report.summary.findings + ' findings, score ' + report.summary.score + ')\n'
);
