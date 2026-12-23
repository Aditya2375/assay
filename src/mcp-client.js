// Minimal MCP stdio client. No SDK, no dependencies: the protocol is
// newline-delimited JSON-RPC 2.0, so the client is a pipe and a promise map.

import { spawn } from 'node:child_process';
import { EventEmitter } from 'node:events';

export class McpStdioClient extends EventEmitter {
  constructor({ command, args = [], cwd, env, timeoutMs = 15000 }) {
    super();
    this.command = command;
    this.args = args;
    this.cwd = cwd;
    this.env = env;
    this.timeoutMs = timeoutMs;
    this.nextId = 1;
    this.pending = new Map();
    this.buffer = '';
    this.stderr = '';
    this.exited = false;
    this.exitInfo = null;
  }

  async start() {
    this.child = spawn(this.command, this.args, {
      cwd: this.cwd,
      env: this.env,
      stdio: ['pipe', 'pipe', 'pipe']
    });

    this.child.on('error', (err) => {
      this.emit('fatal', err);
      this.#failAll(err);
    });

    this.child.stdout.setEncoding('utf8');
    this.child.stdout.on('data', (chunk) => this.#onData(chunk));

    this.child.stderr.setEncoding('utf8');
    this.child.stderr.on('data', (chunk) => {
      this.stderr = (this.stderr + chunk).slice(-8192);
    });

    this.child.on('exit', (code, signal) => {
      this.exited = true;
      this.exitInfo = { code, signal };
      this.#failAll(new Error('server exited (code ' + code + ', signal ' + signal + ')'));
      this.emit('exit', this.exitInfo);
    });

    const init = await this.request('initialize', {
      protocolVersion: '2025-06-18',
      capabilities: {},
      clientInfo: { name: 'assay', version: '0.1.0' }
    });
    this.serverInfo = (init && init.serverInfo) || null;
    this.notify('notifications/initialized', {});
    return init;
  }

  #onData(chunk) {
    this.buffer += chunk;
    let nl;
    while ((nl = this.buffer.indexOf('\n')) >= 0) {
      const line = this.buffer.slice(0, nl).trim();
      this.buffer = this.buffer.slice(nl + 1);
      if (!line) continue;
      let msg;
      try {
        msg = JSON.parse(line);
      } catch {
        this.emit('noise', line);
        continue;
      }
      if (msg.id !== undefined && msg.id !== null && this.pending.has(msg.id)) {
        const entry = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        clearTimeout(entry.timer);
        if (msg.error) entry.reject(Object.assign(new Error(msg.error.message || 'rpc error'), { rpc: msg.error }));
        else entry.resolve(msg.result);
      } else {
        this.emit('notification', msg);
      }
    }
  }

  #failAll(err) {
    for (const [id, entry] of this.pending) {
      clearTimeout(entry.timer);
      this.pending.delete(id);
      entry.reject(err);
    }
  }

  notify(method, params) {
    if (!this.child || this.exited) return;
    this.child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method, params }) + '\n');
  }

  request(method, params, timeoutMs) {
    if (!this.child || this.exited) return Promise.reject(new Error('server is not running'));
    const id = this.nextId++;
    const payload = { jsonrpc: '2.0', id, method, params };
    const ms = timeoutMs || this.timeoutMs;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(Object.assign(new Error('timeout after ' + ms + 'ms: ' + method), { timeout: true }));
      }, ms);
      this.pending.set(id, { resolve, reject, timer });
      try {
        this.child.stdin.write(JSON.stringify(payload) + '\n');
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(err);
      }
    });
  }

  async listTools() {
    const tools = [];
    let cursor;
    for (let page = 0; page < 20; page += 1) {
      const result = await this.request('tools/list', cursor ? { cursor } : {});
      if (result && Array.isArray(result.tools)) tools.push(...result.tools);
      cursor = result && result.nextCursor;
      if (!cursor) break;
    }
    return tools;
  }

  async callTool(name, args, timeoutMs) {
    const started = Date.now();
    try {
      const result = await this.request('tools/call', { name, arguments: args }, timeoutMs);
      return { ok: true, result, ms: Date.now() - started };
    } catch (err) {
      return {
        ok: false,
        error: { message: err.message, timeout: !!err.timeout, rpc: err.rpc || null },
        ms: Date.now() - started
      };
    }
  }

  async stop() {
    if (!this.child || this.exited) return;
    try {
      this.child.stdin.end();
    } catch {
      /* already closed */
    }
    await new Promise((resolve) => {
      const kill = setTimeout(() => {
        try {
          this.child.kill('SIGKILL');
        } catch {
          /* gone */
        }
        resolve();
      }, 800);
      this.child.once('exit', () => {
        clearTimeout(kill);
        resolve();
      });
    });
  }
}
