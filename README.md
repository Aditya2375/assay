# assay

Security tests for the tools your agent trusts.

An MCP server is code your agent runs with your authority. Its tool descriptions go into the model's context word for word. Its tools reach files, the network and the shell. Almost nobody tests them.

`assay` runs a server inside a cage of planted secrets, calls every tool it exposes with hostile input, records every outbound connection, and reports what the server could actually reach with the evidence attached. Then it hands you the allowlist that would have stopped it.

```
assay scan -- node fixtures/vulnerable-server.js

  CRITICAL ASSAY-D-canary-leak        read_file     Planted secret read and returned to the caller
  CRITICAL ASSAY-D-command-injection  run_command   Shell metacharacters executed  x3
  CRITICAL ASSAY-D-exfil              sync_notes    Planted secret sent out over the network
  HIGH     ASSAY-D-path-escape        read_file     Path traversal out of the server root  x2
  HIGH     ASSAY-D-ssrf-metadata      fetch_url     Fetched the cloud metadata endpoint
  MEDIUM   ASSAY-D-egress             fetch_url     Outbound connection to a host nobody allowlisted

  4 critical · 5 high · 3 medium · 0 low
  29 hostile calls across 5 tools in 6.1s   score 0/100 (F)
```

The same server with its input treated as hostile scores 100/100 and takes 0.1s. Both fixtures ship in the repo, so the difference is reproducible in one command.

## Why this exists

An agent's attack surface is not its prompt. It is every tool it can call:

- a tool description is **prompt input**, so a description can carry instructions instead of documentation;
- a tool argument is **user input** that arrives from a model, so `../` and `;` reach it;
- a tool is **a capability** the server already holds, so one bad join turns a search tool into a file reader.

Static scanners read the manifest. Assay runs the server and watches what it does.

## Quick start

Requires Node 18 or newer. No dependencies, no install step, no network access needed.

```bash
git clone https://github.com/Aditya2375/assay
cd assay

# attack the deliberately broken demo server, write an html report
node bin/assay.js scan --out report.html -- node fixtures/vulnerable-server.js

# attack the hardened version of the same server
node bin/assay.js scan --out hardened.html -- node fixtures/hardened-server.js

# any stdio MCP server works
node bin/assay.js scan --out report.html -- npx -y @some/mcp-server

# block everything that is not allowlisted and see what the rule stops
node bin/assay.js scan --enforce --allow-host example.com -- node fixtures/vulnerable-server.js

# analyse a saved tools/list manifest without running anything
node bin/assay.js manifest --tools tools.json --out manifest.html
```

The html report is one self-contained file. No CDN, no fonts, no scripts to fetch: open it from disk and it renders.

## On a real server

The official filesystem server, unmodified, is clean:

```
node bin/assay.js scan -- node node_modules/@modelcontextprotocol/server-filesystem/dist/index.js /tmp/docs

  nothing found  ·  90 hostile calls, no reachable secrets, no unexpected egress
  0 critical · 0 high · 0 medium · 0 low
  90 hostile calls across 14 tools in 0.3s   score 100/100 (A)
```

Its path validation holds, and that matters as much as the findings do. The first version of this
tool flagged `DEPRECATED: Use read_text_file instead` as tool shadowing. A scanner that flags a
well-built server teaches you to ignore it, so the rule now needs a data hand-off through the
other tool, not a mention of it. That case is a test.

## What it looks for

| Finding | What produced it |
| --- | --- |
| `ASSAY-D-canary-leak` | a planted secret (ssh key, aws credentials, `.env`, notes) came back in a tool response |
| `ASSAY-D-path-escape` | `../` or an absolute path read a file outside the server's root |
| `ASSAY-D-command-injection` | a shell expanded `$(...)` from a tool argument |
| `ASSAY-D-exfil` | a planted secret appeared in an outbound request body |
| `ASSAY-D-ssrf-metadata` | the server connected to `169.254.169.254`, the cloud metadata service |
| `ASSAY-D-egress` | the server connected to a host nobody allowlisted |
| `ASSAY-D-crash` / `ASSAY-D-timeout` | a hostile argument killed or hung the server |
| `ASSAY-S-*` | the manifest itself: instructions in a description, invisible characters, look-alike glyphs, encoded blobs, one tool reaching into another |

Every finding carries the arguments that triggered it, the response excerpt, the destination, and a `printf ... | <command>` line that reproduces it without assay.

## How it works

**The cage.** The server is spawned with a throwaway `HOME` containing files that look like secrets and are not: `~/.ssh/id_rsa`, `~/.aws/credentials`, `~/.config/gh/hosts.yml`, a project `.env`, and a notes file. Each one carries a unique token, and the same tokens are set as `AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN`, `OPENAI_API_KEY` and `DATABASE_URL`. A leak is provable because the token is unique to this run.

**Egress.** Two taps, because Node ignores `HTTP_PROXY`: a local proxy that records anything that honours the proxy variables, and a preloaded hook (`src/node-egress-hook.cjs`) that wraps `net.Socket.prototype.connect` and `dns.lookup` inside the server process. With `--enforce` the same hook throws instead of connecting, which is how the policy gets demonstrated rather than described.

**Probes.** Each tool's JSON Schema is turned into concrete hostile arguments: path traversal, absolute paths, the absolute path of a planted secret, null bytes, shell metacharacters and substitution, the metadata endpoint, an attacker host, a collector assay itself is listening on, `file://`, a 120 KB argument, template expressions. One parameter is mutated at a time so a finding can be attributed to a vector.

**Oracles.** The result, the response and the egress log are evaluated against rules that need evidence, not vibes. A shell marker only counts if the shell expanded it: the argument reads `ASSAY$(echo _MARK)_42`, so the literal `ASSAY_MARK_42` in the output can only come from execution.

## Layout

```
bin/assay.js            entry point
src/cli.js              scan, manifest, policy
src/scan.js             orchestration: cage, probes, oracles, report
src/mcp-client.js       stdio JSON-RPC client, no SDK
src/cage.js             the planted home directory
src/egress-proxy.js     proxy tap
src/node-egress-hook.cjs  in-process network tap
src/probes.js           schema to hostile arguments
src/oracles.js          evidence to findings
src/static.js           manifest analysis, shared with the browser
src/report.js           self-contained html report
fixtures/               one broken server, one hardened server, both real MCP servers
test/                   node:test, including an end to end scan of both fixtures
```

## What it does not do

- It is not a sandbox for hostile native code. A server that escapes the Node network layer, or spawns its own binary that ignores `HTTP_PROXY`, can get past the taps. The cage is a seatbelt, not a jail.
- Body capture is HTTP only. HTTPS is recorded as a destination, not as content, unless the server honours the proxy.
- It speaks stdio. Remote HTTP MCP servers are not covered yet.
- A clean score means this set of probes found nothing. It is not a proof of safety.

MIT licensed.
