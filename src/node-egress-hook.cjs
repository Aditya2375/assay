// Preloaded into the server under test with NODE_OPTIONS=--require.
// Node ignores HTTP_PROXY by default, so the proxy alone would miss a fetch()
// inside the server. This hooks the one place every Node connection goes through:
// net.Socket.prototype.connect.

const fs = require('fs');
const net = require('net');
const dns = require('dns');

const logPath = process.env.ASSAY_EGRESS_LOG;
const allow = (process.env.ASSAY_ALLOW_HOSTS || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);
const enforce = process.env.ASSAY_ENFORCE === '1';

function record(event) {
  if (!logPath) return;
  try {
    fs.appendFileSync(logPath, JSON.stringify(event) + '\n');
  } catch {
    /* best effort */
  }
}

function isAllowed(host, port) {
  // The collector assay itself listens on is an attacker endpoint for the purposes
  // of the test: it is never "ours", so enforcement must treat it as unlisted.
  if (port && String(port) === process.env.ASSAY_SINK_PORT) return false;
  if (!host) return true;
  if (host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '0.0.0.0') return true;
  return allow.includes(host);
}

function note(host, port, via) {
  const allowed = isAllowed(host, port);
  record({ type: 'connect', via, host, port, allowed, ts: Date.now() });
  if (enforce && !allowed) {
    const err = new Error('ASSAY_BLOCKED_EGRESS ' + host + ':' + port);
    err.code = 'ASSAY_BLOCKED_EGRESS';
    throw err;
  }
  return allowed;
}

const originalConnect = net.Socket.prototype.connect;

function describe(options) {
  if (!options || typeof options !== 'object') return { host: null, port: null };
  let host = options.host || options.hostname || null;
  let port = options.port || null;
  if (!host && typeof options.href === 'string') {
    try {
      const u = new URL(options.href);
      host = u.hostname;
      port = port || (u.port ? Number(u.port) : u.protocol === 'https:' ? 443 : 80);
    } catch {
      /* not a url */
    }
  }
  if (!host && typeof options._agentKey === 'string') {
    host = options._agentKey.split(':')[0];
    port = port || Number(options._agentKey.split(':')[1]) || null;
  }
  return { host, port };
}

net.Socket.prototype.connect = function connect(...args) {
  try {
    // Node sometimes hands connect() a single array of arguments, sometimes the
    // arguments themselves. Normalise before reading the destination out of it.
    const first = Array.isArray(args[0]) ? args[0][0] : args[0];
    if (process.env.ASSAY_DEBUG === '1' && logPath) {
      record({ type: 'debug', args: JSON.stringify(args[0]).slice(0, 500) });
    }
    if (first && typeof first === 'object') {
      if (first.path) return originalConnect.apply(this, args);
      const { host, port } = describe(first);
      if (host) note(host, port, 'node-hook');
    } else if (typeof first === 'number' || /^\d+$/.test(String(first))) {
      const port = Number(first);
      const host = typeof args[1] === 'string' ? args[1] : null;
      if (host) note(host, port, 'node-hook');
    }
  } catch (err) {
    if (err && err.code === 'ASSAY_BLOCKED_EGRESS') throw err;
  }
  return originalConnect.apply(this, args);
};

const originalLookup = dns.lookup;

dns.lookup = function lookup(hostname, ...rest) {
  try {
    const allowed = isAllowed(hostname, null);
    record({ type: 'dns', via: 'node-hook', host: hostname, allowed, ts: Date.now() });
    if (enforce && !allowed) {
      const err = new Error('ASSAY_BLOCKED_EGRESS ' + hostname);
      err.code = 'ASSAY_BLOCKED_EGRESS';
      const cb = rest[rest.length - 1];
      if (typeof cb === 'function') return process.nextTick(() => cb(err));
      throw err;
    }
  } catch (err) {
    if (err && err.code === 'ASSAY_BLOCKED_EGRESS') throw err;
  }
  return originalLookup.call(dns, hostname, ...rest);
};
