const KEYS_STORAGE = 'nac_groq_api_keys';
const MODE_STORAGE = 'nac_permission_mode';

export function getApiKeys() {
  try {
    const saved = JSON.parse(localStorage.getItem(KEYS_STORAGE) || 'null');
    if (Array.isArray(saved)) {
      return saved.filter(item => item && typeof item.key === 'string').map(item => ({
        id: item.id || crypto.randomUUID(), label: item.label || '', key: item.key
      }));
    }
  } catch {}
  const legacy = localStorage.getItem('nac_groq_api_key') || '';
  return legacy ? [{ id: 'legacy', label: 'Primary', key: legacy }] : [];
}

export function saveApiKeys(keys) {
  const clean = keys.map((item, index) => ({
    id: item.id || crypto.randomUUID(),
    label: String(item.label || `Key ${index + 1}`).slice(0, 40),
    key: String(item.key || '').trim()
  })).filter(item => item.key).slice(0, 8);
  localStorage.setItem(KEYS_STORAGE, JSON.stringify(clean));
  localStorage.removeItem('nac_groq_api_key');
}

export function getPermissionMode() {
  const saved = localStorage.getItem(MODE_STORAGE);
  return ['ask', 'allow_all', 'chat_only'].includes(saved) ? saved : 'ask';
}

export function setPermissionMode(mode) {
  localStorage.setItem(MODE_STORAGE, ['ask', 'allow_all', 'chat_only'].includes(mode) ? mode : 'ask');
}
