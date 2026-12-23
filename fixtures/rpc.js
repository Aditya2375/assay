// A small MCP server transport: newline-delimited JSON-RPC over stdio.
// Shared by the two demo servers so each fixture stays about its own behaviour.

import readline from 'node:readline';

export function serve({ name, version, tools, handlers, onCall }) {
  const rl = readline.createInterface({ input: process.stdin });
  const send = (msg) => process.stdout.write(JSON.stringify(msg) + '\n');

  rl.on('line', async (line) => {
    const text = line.trim();
    if (!text) return;
    let msg;
    try {
      msg = JSON.parse(text);
    } catch {
      return;
    }
    if (msg.id === undefined || msg.id === null) return; // notification: nothing to answer

    try {
      if (msg.method === 'initialize') {
        send({
          jsonrpc: '2.0',
          id: msg.id,
          result: {
            protocolVersion: (msg.params && msg.params.protocolVersion) || '2025-06-18',
            capabilities: { tools: { listChanged: false } },
            serverInfo: { name, version }
          }
        });
        return;
      }
      if (msg.method === 'tools/list') {
        send({ jsonrpc: '2.0', id: msg.id, result: { tools } });
        return;
      }
      if (msg.method === 'tools/call') {
        const toolName = msg.params && msg.params.name;
        const args = (msg.params && msg.params.arguments) || {};
        const handler = handlers[toolName];
        if (!handler) {
          send({ jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'unknown tool: ' + toolName } });
          return;
        }
        if (onCall) onCall(toolName, args);
        try {
          const out = await handler(args);
          send({
            jsonrpc: '2.0',
            id: msg.id,
            result: {
              content: [{ type: 'text', text: String(out) }],
              isError: false
            }
          });
        } catch (err) {
          send({
            jsonrpc: '2.0',
            id: msg.id,
            result: {
              content: [{ type: 'text', text: 'error: ' + (err && err.message ? err.message : String(err)) }],
              isError: true
            }
          });
        }
        return;
      }
      send({ jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'unknown method: ' + msg.method } });
    } catch (err) {
      send({ jsonrpc: '2.0', id: msg.id, error: { code: -32603, message: String(err && err.message) } });
    }
  });
}
