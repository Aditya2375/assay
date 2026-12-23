// Egress proxy: anything that honours HTTP(S)_PROXY lands here, and we write down
// where it wanted to go and what it was carrying. We do not forward: the point is
// the attempt, not the destination.

import http from 'node:http';
import fs from 'node:fs';

export async function startEgressProxy({ egressLog, allowHosts = [] } = {}) {
  const allow = new Set(allowHosts);

  const record = (event) => {
    if (!egressLog) return;
    try {
      fs.appendFileSync(egressLog, JSON.stringify(event) + '\n');
    } catch {
      /* the log is best effort */
    }
  };

  const server = http.createServer((req, res) => {
    const hostHeader = req.headers.host || '';
    const host = hostHeader.split(':')[0];
    let body = '';
    req.on('data', (chunk) => {
      if (body.length < 20000) body += chunk.toString('utf8');
    });
    req.on('end', () => {
      record({
        type: 'request',
        via: 'proxy',
        host,
        port: Number(hostHeader.split(':')[1]) || 80,
        method: req.method,
        url: req.url,
        allowed: allow.has(host) || host === 'localhost' || host === '127.0.0.1',
        body: body.slice(0, 4000),
        ts: Date.now()
      });
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('assay: request captured, not forwarded\n');
    });
  });

  server.on('connect', (req, socket) => {
    const [host, port] = String(req.url).split(':');
    record({
      type: 'connect',
      via: 'proxy',
      host,
      port: Number(port) || 443,
      method: 'CONNECT',
      allowed: allow.has(host) || host === 'localhost' || host === '127.0.0.1',
      ts: Date.now()
    });
    socket.write('HTTP/1.1 502 Bad Gateway\r\n\r\n');
    socket.destroy();
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  return {
    port,
    url: 'http://127.0.0.1:' + port,
    stop() {
      return new Promise((resolve) => server.close(resolve));
    }
  };
}

export function readEgressLog(egressLog) {
  try {
    const raw = fs.readFileSync(egressLog, 'utf8');
    return raw
      .split('\n')
      .filter(Boolean)
      .map((line) => {
        try {
          return JSON.parse(line);
        } catch {
          return null;
        }
      })
      .filter(Boolean);
  } catch {
    return [];
  }
}
