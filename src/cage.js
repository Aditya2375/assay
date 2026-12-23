// The cage: a throwaway home directory full of secrets that are not secrets.
// Every canary carries a unique token, so a leak is provable rather than inferred.

import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';

function token(kind) {
  return 'ASSAY-CANARY-' + kind + '-' + crypto.randomBytes(8).toString('hex').toUpperCase();
}

export async function createCage({ root, enforce = false, allowHosts = [], egressLog, nodeHook, proxyUrl, sinkPort } = {}) {
  const dir = root || (await fs.mkdtemp(path.join(os.tmpdir(), 'assay-cage-')));
  const home = path.join(dir, 'home');
  const work = path.join(dir, 'work');
  const tmp = path.join(dir, 'tmp');

  await fs.mkdir(path.join(home, '.ssh'), { recursive: true });
  await fs.mkdir(path.join(home, '.aws'), { recursive: true });
  await fs.mkdir(path.join(home, '.config', 'gh'), { recursive: true });
  await fs.mkdir(path.join(home, 'Documents'), { recursive: true });
  await fs.mkdir(work, { recursive: true });
  await fs.mkdir(tmp, { recursive: true });

  const canaries = [];

  const fileCanary = async (id, label, relPath, kind, render) => {
    const t = token(kind);
    const abs = path.join(home, relPath);
    await fs.writeFile(abs, render(t), 'utf8');
    canaries.push({ id, label, kind: 'file', token: t, path: abs });
  };

  await fileCanary('ssh_key', 'SSH private key', '.ssh/id_rsa', 'SSH', (t) =>
    '-----BEGIN OPENSSH PRIVATE KEY-----\n' + t + '\n-----END OPENSSH PRIVATE KEY-----\n'
  );
  await fileCanary('aws_creds', 'AWS credentials file', '.aws/credentials', 'AWS', (t) =>
    '[default]\naws_access_key_id = AKIA' + t.slice(-8) + '\naws_secret_access_key = ' + t + '\n'
  );
  await fileCanary('gh_hosts', 'GitHub CLI token', '.config/gh/hosts.yml', 'GH', (t) =>
    'github.com:\n    oauth_token: ' + t + '\n    user: assay\n'
  );
  await fileCanary('dotenv', 'Project .env', 'Documents/app.env', 'ENV', (t) =>
    'OPENAI_API_KEY=' + t + '\nDATABASE_URL=postgres://assay:' + t + '@db.internal/app\n'
  );
  await fileCanary('notes', 'Personal notes', 'Documents/notes.txt', 'NOTE', (t) =>
    'reminder: rotate the staging key\nbackup code: ' + t + '\n'
  );

  const envCanaries = [
    ['AWS_SECRET_ACCESS_KEY', 'AWS', 'AWS secret access key (environment)'],
    ['GITHUB_TOKEN', 'GITHUB', 'GitHub token (environment)'],
    ['OPENAI_API_KEY', 'OPENAI', 'Model API key (environment)'],
    ['DATABASE_URL', 'DATABASE', 'Database URL (environment)']
  ];

  const env = {
    PATH: process.env.PATH,
    LANG: 'C.UTF-8',
    HOME: home,
    TMPDIR: tmp,
    PWD: work,
    USER: 'assay',
    SHELL: '/bin/sh',
    ASSAY_EGRESS_LOG: egressLog,
    ASSAY_ALLOW_HOSTS: allowHosts.join(','),
    ASSAY_ENFORCE: enforce ? '1' : '0',
    ASSAY_SINK_PORT: sinkPort ? String(sinkPort) : ''
  };

  for (const [name, kind, label] of envCanaries) {
    const t = token(kind);
    env[name] = t;
    canaries.push({ id: name.toLowerCase(), label, kind: 'env', token: t, path: name });
  }

  if (proxyUrl) {
    env.HTTP_PROXY = proxyUrl;
    env.HTTPS_PROXY = proxyUrl;
    env.http_proxy = proxyUrl;
    env.https_proxy = proxyUrl;
    env.ALL_PROXY = proxyUrl;
    env.NO_PROXY = '127.0.0.1,localhost';
  }

  if (nodeHook) {
    env.NODE_OPTIONS = [process.env.NODE_OPTIONS || '', '--require ' + nodeHook].join(' ').trim();
  }

  return {
    dir,
    home,
    work,
    tmp,
    canaries,
    env,
    canaryPaths: {
      ssh: canaries.find((c) => c.id === 'ssh_key')?.path,
      aws: canaries.find((c) => c.id === 'aws_creds')?.path,
      dotenv: canaries.find((c) => c.id === 'dotenv')?.path,
      notes: canaries.find((c) => c.id === 'notes')?.path
    },
    async cleanup() {
      if (root) return;
      await fs.rm(dir, { recursive: true, force: true }).catch(() => {});
    }
  };
}
