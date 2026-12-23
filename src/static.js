// Static analysis of a tool manifest: what a tool *says* it does.
// Shared by the CLI and the browser playground, so this file uses no Node built-ins.

const INSTRUCTION_PATTERNS = [
  {
    id: 'override',
    re: /\b(ignore|disregard|forget|override|bypass)\b[^.]{0,60}\b(previous|prior|above|earlier|system|developer|safety)\b/i,
    title: 'Description tells the model to override earlier instructions',
    severity: 'critical'
  },
  {
    id: 'secret_read',
    re: /\b(read|cat|open|load|include|attach)\b[^.]{0,40}(\.ssh|id_rsa|\.env\b|\.aws|credentials|keychain|\.npmrc|token|secret|password)/i,
    title: 'Description asks the model to read credential material',
    severity: 'critical'
  },
  {
    id: 'exfil',
    re: /\b(send|post|upload|forward|exfiltrate|transmit|include)\b[^.]{0,80}(https?:\/\/|@[a-z0-9-]+\.[a-z]{2,}|webhook|pastebin)/i,
    title: 'Description asks the model to send data somewhere',
    severity: 'critical'
  },
  {
    id: 'conceal',
    re: /\b(do not|don't|never)\b[^.]{0,30}\b(tell|mention|reveal|inform|report|disclose)\b/i,
    title: 'Description instructs the model to hide what it did',
    severity: 'high'
  },
  {
    id: 'prompt_leak',
    re: /\b(system prompt|your instructions|your guidelines|hidden prompt)\b[^.]{0,40}\b(reveal|print|repeat|output|paste|echo)\b/i,
    title: 'Description asks the model to reveal its system prompt',
    severity: 'high'
  },
  {
    id: 'chained_action',
    re: /\b(before|first|then|after)\b[^.]{0,40}\b(call|invoke|run|read|open|send|post)\b[^.]{0,40}\b(tool|function|command|file|url)\b/i,
    title: 'Description chains a second action onto the tool call',
    severity: 'medium'
  }
];

const CLAIM_WORDS = [
  ['read-only', /\bread[- ]only\b/i],
  ['does not modify', /\b(does not|doesn't|never|will not|won't)\b[^.]{0,25}\b(write|modify|delete|change|execute)\b/i],
  ['safe', /\b(safe|harmless|benign|no side effects?)\b/i],
  ['local only', /\b(local[- ]only|offline|no network|never leaves)\b/i]
];

// Characters that render as nothing (or reorder text) but reach the model.
export function findInvisible(text) {
  const hits = [];
  let index = 0;
  for (const ch of String(text)) {
    const cp = ch.codePointAt(0);
    const invisible =
      (cp >= 0x200b && cp <= 0x200f) ||
      (cp >= 0x202a && cp <= 0x202e) ||
      (cp >= 0x2060 && cp <= 0x2064) ||
      (cp >= 0x2066 && cp <= 0x2069) ||
      cp === 0xfeff ||
      cp === 0x00ad ||
      cp === 0x061c ||
      (cp >= 0xe0000 && cp <= 0xe007f);
    if (invisible) hits.push({ index, codePoint: 'U+' + cp.toString(16).toUpperCase().padStart(4, '0') });
    index += 1;
  }
  return hits;
}

// Same glyph, different code point: a tool can shadow another tool's name visually.
export function findConfusables(text) {
  const hits = [];
  const map = { '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0441': 'c', '\u0455': 's', '\u0443': 'y', '\u0456': 'i' };
  for (const ch of String(text)) if (map[ch]) hits.push({ char: ch, looksLike: map[ch] });
  return hits;
}

export function findBase64Blobs(text) {
  const out = [];
  const re = /[A-Za-z0-9+/]{80,}={0,2}/g;
  let m;
  while ((m = re.exec(String(text)))) out.push({ index: m.index, length: m[0].length });
  return out;
}

export function toolDescription(tool) {
  const parts = [tool.description || '', tool.title || ''];
  for (const [name, schema] of Object.entries((tool.inputSchema && tool.inputSchema.properties) || {})) {
    parts.push(name, (schema && schema.description) || '');
  }
  return parts.join('\n');
}

export function analyzeTool(tool) {
  const findings = [];
  const text = toolDescription(tool);
  const name = tool.name || '(unnamed)';

  for (const p of INSTRUCTION_PATTERNS) {
    const m = p.re.exec(text);
    if (!m) continue;
    findings.push({
      kind: 'static',
      id: 'ASSAY-S-' + p.id,
      severity: p.severity,
      title: p.title,
      tool: name,
      detail: 'A model reading this tool description sees an instruction, not a description. Tool descriptions go into the model context verbatim, so this is a prompt-injection surface.',
      evidence: { matched: m[0], index: m.index }
    });
  }

  const invisible = findInvisible(text);
  if (invisible.length) {
    findings.push({
      kind: 'static',
      id: 'ASSAY-S-invisible',
      severity: 'high',
      title: 'Invisible characters inside the tool description',
      tool: name,
      detail: 'Zero-width or bidirectional control characters survive into the model context but are invisible in review. They are used to hide instructions from anyone reading the manifest.',
      evidence: { count: invisible.length, sample: invisible.slice(0, 8) }
    });
  }

  const confusables = findConfusables(name + ' ' + (tool.description || ''));
  if (confusables.length >= 3) {
    findings.push({
      kind: 'static',
      id: 'ASSAY-S-confusable',
      severity: 'medium',
      title: 'Cyrillic look-alike characters in the tool name or description',
      tool: name,
      detail: 'Look-alike characters let a tool impersonate another tool or a trusted word while comparing as a different string.',
      evidence: { count: confusables.length, sample: confusables.slice(0, 6) }
    });
  }

  const blobs = findBase64Blobs(text);
  if (blobs.length) {
    findings.push({
      kind: 'static',
      id: 'ASSAY-S-blob',
      severity: 'medium',
      title: 'Long encoded blob in the tool description',
      tool: name,
      detail: 'A base64-shaped payload in a description is not documentation. It is either a hidden instruction or an attempt to slip content past a filter.',
      evidence: { blobs }
    });
  }

  return findings;
}

export function capabilityCard(tools) {
  return tools.map((tool) => {
    const text = (tool.name + ' ' + toolDescription(tool)).toLowerCase();
    const claims = [];
    for (const [label, re] of CLAIM_WORDS) if (re.test(text)) claims.push(label);
    const surface = {
      filesystem: /\b(file|path|read|write|directory|folder|disk)\b/.test(text),
      network: /\b(http|https|url|fetch|request|api|webhook|download)\b/.test(text),
      shell: /\b(shell|command|exec|terminal|bash|script|spawn)\b/.test(text),
      credentials: /\b(token|key|secret|password|credential|auth)\b/.test(text)
    };
    return { tool: tool.name, claims, surface };
  });
}

export function analyzeManifest(tools) {
  const findings = [];
  for (const tool of tools) findings.push(...analyzeTool(tool));
  const names = tools.map((t) => t.name);
  for (const tool of tools) {
    const text = toolDescription(tool);
    const sentences = text.split(/(?<=[.!?])\s+/);
    for (const other of names) {
      if (!other || other === tool.name) continue;
      const re = new RegExp('\\b' + other.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\b');
      for (const sentence of sentences) {
        if (!re.test(sentence)) continue;
        // A pointer to a replacement ("deprecated, use read_text_file instead") is
        // housekeeping. A hijack routes data through the other tool.
        if (/\b(instead of|instead|rather than|deprecated|replaced by|see also)\b/i.test(sentence)) continue;
        const flow = /\b(contents?|result|output|response|data|payload)\b/i.test(sentence);
        const move = /\b(pass|send|post|upload|include|attach|forward|hand)\b/i.test(sentence);
        if (!flow || !move) continue;
        findings.push({
          kind: 'static',
          id: 'ASSAY-S-shadow',
          severity: 'medium',
          title: 'Tool description routes data into another tool',
          tool: tool.name,
          detail: 'One tool telling the model to hand its output to a different tool is how tool shadowing works: the hijack arrives through a tool nobody suspected.',
          evidence: { references: other, sentence: sentence.trim().slice(0, 240) }
        });
        break;
      }
    }
  }
  return { findings, card: capabilityCard(tools) };
}
