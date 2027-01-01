function namedFamily(value) {
  if (typeof value !== 'string') return undefined;
  const name = value.trim();
  if (/^claude[\s._-]+(?:code|cli)(?:[\s/]|$)/i.test(name)) return 'claude-code';
  if (/^claude(?:[\s._-]+(?:ai|web))?(?:[\s/]|$)/i.test(name)) return 'claude';
  if (/^(?:openai[ _-])?codex(?:[-_][\w-]+)?(?:[\s/]|$)/i.test(name)) return 'codex';
  if (/^(?:chatgpt|openai)(?:[-_][\w-]+)?(?:[\s/]|$)/i.test(name)) return 'chatgpt';
  if (/^(?:gemini|google-mcp)(?:[-_][\w-]+)?(?:[\s/]|$)/i.test(name)) return 'gemini';
  if (/^(?:grok|xai)(?:[-_][\w-]+)?(?:[\s/]|$)/i.test(name)) return 'grok';
  if (/^cursor(?:[-_][\w-]+)?(?:[\s/]|$)/i.test(name)) return 'cursor';
  return undefined;
}

export function appFamily(headers, clientName) {
  if (headers.get('x-hound-internal') === '1' || headers.get('x-securityhound-probe') === '1') return 'probe';
  const origin = headers.get('origin');
  if (origin === 'https://claude.ai' || origin === 'https://claude.com') return 'claude';
  if (origin === 'https://chatgpt.com' || origin === 'https://chat.openai.com') return 'chatgpt';
  if (origin === 'https://gemini.google.com' || origin === 'https://aistudio.google.com') return 'gemini';
  if (origin === 'https://grok.com' || origin === 'https://x.ai') return 'grok';
  if (origin !== null) return 'other';
  const client = namedFamily(clientName);
  const agent = namedFamily(headers.get('user-agent'));
  if (client === 'chatgpt' && agent === 'codex') return 'codex';
  return client ?? agent ?? 'other';
}

async function daySessionHash(env, headers, day) {
  try {
    const raw = headers.get('mcp-session-id') || headers.get('cf-connecting-ip') || '';
    if (!raw) return '';
    const salt = env?.USAGE_DAY_SALT || env?.LIMIT_SALT || 'securityhound-day';
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`${day}:${salt}:${raw}`));
    return Array.from(new Uint8Array(buf)).slice(0, 6).map((b) => b.toString(16).padStart(2, '0')).join('');
  } catch {
    return '';
  }
}

export async function recordUsage(env, { tool, headers, failed = false, errorCode = '', clientName = '', signal = 'normal', latencyMs = 0 }) {
  if (!env?.USAGE?.writeDataPoint) return;
  try {
    const day = new Date().toISOString().slice(0, 10);
    const family = appFamily(headers, clientName);
    const hash = family === 'probe' ? '' : await daySessionHash(env, headers, day);
    env.USAGE.writeDataPoint({
      indexes: [`${day}/${tool}`],
      blobs: [day, String(tool || 'unknown'), failed ? 'error' : 'ok', family, String(errorCode || ''), hash, String(signal || 'normal')],
      doubles: [1, Math.max(0, Math.round(Number(latencyMs) || 0))],
    });
  } catch {
    // Telemetry must never block or alter tool responses.
  }
}
