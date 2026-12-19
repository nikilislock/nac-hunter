import Groq from 'groq-sdk';
import { createHash } from 'node:crypto';

const states = new Map();
let cursor = 0;

export function normalizeKeys(keys, legacyKey, environmentKey) {
  const raw = Array.isArray(keys) && keys.length ? keys : [legacyKey || environmentKey];
  return [...new Set(raw.filter(value => typeof value === 'string').map(value => value.trim()).filter(Boolean))].slice(0, 8);
}

function fingerprint(key) {
  return createHash('sha256').update(key).digest('hex');
}

function rateLimited(error) {
  const code = error?.error?.error?.code || error?.error?.code;
  return error?.status === 429 ||
    (error?.status === 413 && (code === 'rate_limit_exceeded' || /ITPM|tokens per minute/i.test(error?.message || '')));
}

function retryDelay(error) {
  const header = Number(error?.headers?.['retry-after']);
  if (Number.isFinite(header) && header > 0) return Math.max(1000, Math.ceil(header * 1000));
  return 30000;
}

export async function createWithRetry(source, options, socket, wait = ms => new Promise(resolve => setTimeout(resolve, ms)), clientFactory = key => new Groq({ apiKey: key })) {
  const keys = Array.isArray(source) ? source : ['test-client'];
  if (!keys.length) throw new Error('API anahtarı gerekli.');
  let logicalNow = Date.now();
  const started = logicalNow;
  let failures = 0;

  while (logicalNow - started < 130000 && failures < 20) {
    if (socket.connected === false) throw new Error('Bağlantı kesildi; işlem durduruldu.');
    const now = Math.max(Date.now(), logicalNow);
    let selected = -1;
    let nextAvailable = Infinity;
    for (let step = 0; step < keys.length; step++) {
      const index = (cursor + step) % keys.length;
      const state = states.get(fingerprint(keys[index]));
      if (state?.invalid) continue;
      if (state?.until > now) {
        nextAvailable = Math.min(nextAvailable, state.until);
        continue;
      }
      selected = index;
      break;
    }
    if (selected < 0) {
      if (nextAvailable === Infinity) throw new Error('Tüm API anahtarları geçersiz. Ayarlardan kontrol edin.');
      const delay = Math.max(1000, nextAvailable - now);
      socket.emit('ai:status', { status: 'rate_limit', seconds: Math.ceil(delay / 1000) });
      await wait(delay);
      if (socket.connected === false) throw new Error('Bağlantı kesildi; işlem durduruldu.');
      logicalNow = now + delay;
      continue;
    }

    cursor = (selected + 1) % keys.length;
    try {
      const client = Array.isArray(source) ? clientFactory(keys[selected]) : source;
      const result = await client.chat.completions.create(options);
      return result;
    } catch (error) {
      failures++;
      const id = fingerprint(keys[selected]);
      if (error?.status === 401) {
        states.set(id, { invalid: true });
        socket.emit('ai:key-error', { index: selected, error: 'invalid' });
        continue;
      }
      if (!rateLimited(error)) throw error;
      states.set(id, { until: now + retryDelay(error) });
      socket.emit('ai:status', { status: 'rate_limit', seconds: Math.ceil(retryDelay(error) / 1000) });
    }
  }
  throw new Error('AI sağlayıcısının kotası şu anda dolu. Bir süre sonra yeniden deneyin.');
}
