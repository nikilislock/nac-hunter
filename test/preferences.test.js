import test from 'node:test';
import assert from 'node:assert/strict';
import { getApiKeys, getProvider, saveApiKeys } from '../client/src/preferences.js';

test('legacy Groq storage is cleared while an OpenRouter key is retained', () => {
  const values = new Map([
    ['nac_provider', 'groq'],
    ['nac_groq_api_keys', JSON.stringify([
      { id: 'old', label: 'Old', key: 'gsk_sample' },
      { id: 'router', label: 'Router', key: 'sk-or-example' }
    ])],
    ['nac_groq_api_key', 'gsk_sample']
  ]);
  globalThis.localStorage = {
    getItem: key => values.get(key) ?? null,
    setItem: (key, value) => values.set(key, String(value)),
    removeItem: key => values.delete(key)
  };
  assert.equal(getProvider(), 'openrouter');
  assert.deepEqual(getApiKeys('openrouter').map(item => item.key), ['sk-or-example']);
  assert.equal(values.has('nac_groq_api_keys'), false);
  assert.equal(values.has('nac_groq_api_key'), false);
  saveApiKeys([], 'openrouter');
  assert.deepEqual(getApiKeys('openrouter'), []);
});
