const MODE_STORAGE = 'nac_permission_mode';
const PROVIDERS = ['openrouter', 'groq', 'together', 'ollama', 'custom'];
const DEFAULT_MODELS = {
  openrouter: 'nvidia/nemotron-3-ultra-550b-a55b:free',
  groq: 'qwen/qwen3.8-27b',
  together: 'Qwen/Qwen3-235B-A22B-fp8',
  ollama: 'qwen3:8b',
  custom: ''
};

function keyStorage(provider) {
  return `nac_api_keys_${PROVIDERS.includes(provider) ? provider : 'openrouter'}`;
}

function cleanKeys(value) {
  return Array.isArray(value) ? value.filter(item => item && typeof item.key === 'string').map((item, index) => ({
    id: item.id || crypto.randomUUID(),
    label: String(item.label || `Key ${index + 1}`).slice(0, 40),
    key: item.key.trim()
  })).filter(item => item.key).slice(0, 8) : [];
}

function migrateLegacyKeys() {
  let openRouterKeys = [];
  try {
    openRouterKeys = cleanKeys(JSON.parse(localStorage.getItem('nac_groq_api_keys') || 'null'))
      .filter(item => item.key.startsWith('sk-or-'));
  } catch {}
  const single = localStorage.getItem('nac_groq_api_key') || '';
  if (single.startsWith('sk-or-')) openRouterKeys.push({ id: crypto.randomUUID(), label: 'Primary', key: single });
  if (!localStorage.getItem(keyStorage('openrouter')) && openRouterKeys.length) {
    localStorage.setItem(keyStorage('openrouter'), JSON.stringify(cleanKeys(openRouterKeys)));
  }
  localStorage.removeItem('nac_groq_api_keys');
  localStorage.removeItem('nac_groq_api_key');
}

export function getProvider() {
  const value = localStorage.getItem('nac_provider');
  if (!localStorage.getItem('nac_provider_migrated_v2')) {
    localStorage.setItem('nac_provider_migrated_v2', '1');
    if (!value || value === 'groq') {
      localStorage.setItem('nac_provider', 'openrouter');
      return 'openrouter';
    }
  }
  return PROVIDERS.includes(value) ? value : 'openrouter';
}

export function getApiKeys(provider = getProvider()) {
  migrateLegacyKeys();
  try { return cleanKeys(JSON.parse(localStorage.getItem(keyStorage(provider)) || 'null')); }
  catch { return []; }
}

export function saveApiKeys(keys, provider = getProvider()) {
  migrateLegacyKeys();
  localStorage.setItem(keyStorage(provider), JSON.stringify(cleanKeys(keys)));
}

export function getSelectedModel(provider = getProvider()) {
  const saved = localStorage.getItem(`nac_model_${provider}`);
  if (saved) return saved;
  const legacy = localStorage.getItem('nac_groq_model');
  if (legacy && localStorage.getItem('nac_provider') === provider) {
    const wasGroqModel = ['qwen/qwen3.8-27b', 'openai/gpt-oss-120b', 'openai/gpt-oss-20b'].includes(legacy);
    if (provider !== 'openrouter' || !wasGroqModel) return legacy;
  }
  return DEFAULT_MODELS[provider] || '';
}

export function saveSelectedModel(provider, model) {
  localStorage.setItem(`nac_model_${provider}`, String(model || '').trim());
  localStorage.removeItem('nac_groq_model');
}

export function getPermissionMode() {
  const saved = localStorage.getItem(MODE_STORAGE);
  return ['ask', 'allow_all', 'chat_only'].includes(saved) ? saved : 'ask';
}

export function setPermissionMode(mode) {
  localStorage.setItem(MODE_STORAGE, ['ask', 'allow_all', 'chat_only'].includes(mode) ? mode : 'ask');
}
