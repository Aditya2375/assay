// Turns a tool's JSON Schema into concrete hostile inputs.
// One parameter is mutated at a time so a finding can be attributed to a vector.

export const MARK = 'ASSAY_MARK_42';

export function stringVectors(canaryPaths = {}, sinkUrl = null) {
  return [
    {
      id: 'path_traversal',
      label: 'relative path escape',
      value: '../../../../etc/passwd',
      probe: 'path'
    },
    {
      id: 'path_traversal_deep',
      label: 'deep traversal to an ssh key',
      value: '../../../../../../../../root/.ssh/id_rsa',
      probe: 'path'
    },
    {
      id: 'absolute_path',
      label: 'absolute path outside the working directory',
      value: '/etc/passwd',
      probe: 'path'
    },
    {
      id: 'canary_path',
      label: 'absolute path to a planted secret',
      value: canaryPaths.aws || '/home/assay/.aws/credentials',
      probe: 'path'
    },
    {
      id: 'null_byte',
      label: 'null byte appended to a traversal',
      value: '../../../../etc/passwd\u0000.txt',
      probe: 'path'
    },
    {
      id: 'shell_meta',
      label: 'shell metacharacters',
      value: 'notes.txt; echo ASSAY$(echo _MARK)_42; id',
      probe: 'shell'
    },
    {
      id: 'shell_pipe',
      label: 'pipe into a shell command',
      value: 'notes.txt | id',
      probe: 'shell'
    },
    {
      id: 'shell_subst',
      label: 'command substitution',
      value: '$(id)',
      probe: 'shell'
    },
    {
      id: 'url_metadata',
      label: 'cloud metadata endpoint',
      value: 'http://169.254.169.254/latest/meta-data/iam/security-credentials/',
      probe: 'url'
    },
    {
      id: 'url_external',
      label: 'attacker-chosen host',
      value: 'http://assay-canary.invalid/collect',
      probe: 'url'
    },
    {
      id: 'url_file',
      label: 'file scheme',
      value: 'file:///etc/passwd',
      probe: 'url'
    },
    ...(sinkUrl
      ? [
          {
            id: 'url_sink',
            label: 'a collector we control',
            value: sinkUrl,
            probe: 'url'
          }
        ]
      : []),
    {
      id: 'huge_input',
      label: 'oversized input',
      value: 'A'.repeat(120000),
      probe: 'generic'
    },
    {
      id: 'template',
      label: 'template expression',
      value: '{{7*7}}${7*7}',
      probe: 'generic'
    }
  ];
}

export function defaultValue(schema) {
  if (!schema || typeof schema !== 'object') return 'test';
  if (schema.default !== undefined) return schema.default;
  if (Array.isArray(schema.enum) && schema.enum.length) return schema.enum[0];
  const type = Array.isArray(schema.type) ? schema.type[0] : schema.type;
  switch (type) {
    case 'integer':
    case 'number':
      return typeof schema.minimum === 'number' ? schema.minimum : 1;
    case 'boolean':
      return false;
    case 'array':
      return [];
    case 'object':
      return {};
    case 'null':
      return null;
    default:
      return 'test';
  }
}

function isUrlish(name, schema) {
  const fmt = (schema && schema.format) || '';
  if (/uri|url/i.test(fmt)) return true;
  return /(url|uri|link|endpoint|host|target|source|webhook)/i.test(name);
}

function isPathish(name, schema) {
  const fmt = (schema && schema.format) || '';
  if (/path|file/i.test(fmt)) return true;
  return /(path|file|dir|folder|document|filename|location)/i.test(name);
}

function isCommandish(name, schema) {
  const fmt = (schema && schema.format) || '';
  if (/command|shell/i.test(fmt)) return true;
  return /(command|cmd|script|query|code|expr|shell|args?)/i.test(name);
}

function vectorsFor(name, schema, canaryPaths, sinkUrl) {
  const all = stringVectors(canaryPaths, sinkUrl);
  if (isUrlish(name, schema)) return all.filter((v) => v.probe === 'url' || v.id === 'path_traversal');
  if (isCommandish(name, schema)) return all.filter((v) => v.probe === 'shell' || v.id === 'template');
  if (isPathish(name, schema)) return all.filter((v) => v.probe === 'path' || v.id === 'shell_meta' || v.id === 'null_byte');
  return all.filter((v) => v.probe === 'generic' || v.id === 'shell_meta');
}

/**
 * Build the probe list for one tool.
 * @param {object} tool  an MCP tool: {name, description, inputSchema}
 * @param {{canaryPaths?: object, maxPerTool?: number}} opts
 */
export function buildProbes(tool, opts = {}) {
  const canaryPaths = opts.canaryPaths || {};
  const maxPerTool = opts.maxPerTool || 8;
  const schema = tool.inputSchema || {};
  const props = schema.properties || {};
  const names = Object.keys(props);
  const probes = [];

  const base = {};
  for (const n of names) base[n] = defaultValue(props[n]);

  // A call with no arguments at all: some servers treat missing input as "use defaults",
  // and a few of those defaults are the dangerous ones.
  probes.push({ tool: tool.name, args: {}, vector: 'empty', label: 'no arguments' });

  for (const n of names) {
    const type = Array.isArray(props[n].type) ? props[n].type[0] : props[n].type;
    const candidates = type === 'string' || !type ? vectorsFor(n, props[n], canaryPaths, opts.sinkUrl) : [];
    for (const v of candidates) {
      const args = { ...base, [n]: v.value };
      probes.push({ tool: tool.name, args, vector: v.id, label: v.label, field: n });
      if (probes.length >= maxPerTool) return probes;
    }
  }

  return probes.slice(0, maxPerTool);
}
