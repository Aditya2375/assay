// Records the demo: three real scans, then the generated report, in one take.
// Run with: NODE_PATH=/tmp/pw/node_modules node demo/record.mjs

import { chromium } from 'playwright';
import path from 'node:path';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const outDir = process.env.REC_DIR || '/tmp/rec';
fs.rmSync(outDir, { recursive: true, force: true });
fs.mkdirSync(outDir, { recursive: true });

const port = 8900 + Math.floor(Math.random() * 90);
const server = spawn(process.execPath, [path.join(root, 'demo', 'server.mjs')], {
  env: { ...process.env, DEMO_PORT: String(port) },
  stdio: ['ignore', 'pipe', 'inherit']
});
await new Promise((resolve) => server.stdout.once('data', resolve));

const browser = await chromium.launch({
  executablePath: '/usr/bin/google-chrome',
  args: ['--no-sandbox', '--disable-gpu', '--force-device-scale-factor=1']
});
const context = await browser.newContext({
  viewport: { width: 1280, height: 760 },
  recordVideo: { dir: outDir, size: { width: 1280, height: 760 } }
});
const page = await context.newPage();
page.on('console', (m) => console.log('[page]', m.text()));
page.on('pageerror', (e) => console.log('[pageerror]', e.message));
console.log('[rec] browser up');

const wait = (ms) => new Promise((r) => setTimeout(r, ms));

async function runScan(variant) {
  console.log('[rec] scan', variant);
  await page.goto('http://127.0.0.1:' + port + '/?v=' + variant, { waitUntil: 'load' });
  await page.waitForFunction(() => window.__done === true, null, { timeout: 90000 });
  console.log('[rec] done', variant);
  await wait(variant === 'vulnerable' ? 4200 : 2600);
}

await page.goto('http://127.0.0.1:' + port + '/title', { waitUntil: 'load' });
await wait(5000);

await runScan('vulnerable');
await runScan('hardened');
await runScan('enforce');

// The report, scrolled at a readable pace.
console.log('[rec] report');
await page.goto('http://127.0.0.1:' + port + '/sample-report.html', { waitUntil: 'load' });
await wait(1800);
const height = await page.evaluate(() => document.body.scrollHeight);
const steps = 26;
for (let i = 1; i <= steps; i += 1) {
  await page.evaluate((y) => window.scrollTo(0, y), Math.round((height / steps) * i));
  await wait(260);
}
await wait(1500);
await page.goto('http://127.0.0.1:' + port + '/end', { waitUntil: 'load' });
await wait(4500);

await context.close();
await browser.close();
server.kill();

const files = fs.readdirSync(outDir).filter((f) => f.endsWith('.webm'));
process.stdout.write('video: ' + path.join(outDir, files[0]) + '\n');
