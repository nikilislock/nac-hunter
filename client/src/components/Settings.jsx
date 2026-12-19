import { useEffect, useState } from 'react';
import { IoAdd, IoClose, IoEye, IoEyeOff, IoTrash } from 'react-icons/io5';
import { t, getLanguage, setLanguage } from '../i18n.js';
import { getApiKeys, saveApiKeys, getProvider, getSelectedModel, saveSelectedModel, getPermissionMode, setPermissionMode } from '../preferences.js';

const PROVIDERS = [
  { value: 'groq', label: 'Groq', url: 'https://api.groq.com/openai/v1', keyUrl: 'https://console.groq.com/keys', placeholder: 'gsk_...' },
  { value: 'openrouter', label: 'OpenRouter', url: 'https://openrouter.ai/api/v1', keyUrl: 'https://openrouter.ai/keys', placeholder: 'sk-or-...' },
  { value: 'together', label: 'Together AI', url: 'https://api.together.xyz/v1', keyUrl: 'https://api.together.xyz/settings/api-keys', placeholder: 'tok_...' },
  { value: 'ollama', label: 'Ollama (Local)', url: 'http://localhost:11434/v1', keyUrl: '', placeholder: 'ollama' },
  { value: 'custom', label: 'Custom API', url: '', keyUrl: '', placeholder: 'sk-...' },
];

const PROVIDER_MODELS = {
  groq: [
    { value: 'qwen/qwen3.8-27b', label: 'Qwen 3.8 27B (Fast)' },
    { value: 'openai/gpt-oss-120b', label: 'GPT-OSS 120B (Smart)' },
    { value: 'openai/gpt-oss-20b', label: 'GPT-OSS 20B' },
  ],
  openrouter: [
    { value: 'nvidia/nemotron-3-ultra-550b-a55b:free', label: 'Nemotron 3 Ultra 550B (Free)' },
    { value: 'nvidia/nemotron-3.5-lightning:free', label: 'Nemotron 3.5 Lightning (Free)' },
    { value: 'google/gemma-4-31b-it:free', label: 'Gemma 4 31B (Free)' },
    { value: 'scaledown/toolcall-fast:free', label: 'Toolcall Fast (Free)' },
    { value: 'deepseek/deepseek-v4.1-flash-1214', label: 'DeepSeek V4.1 Flash' },
    { value: 'qwen/qwen4-35b-a3b', label: 'Qwen4 35B' },
    { value: 'mistralai/mistral-5-flash', label: 'Mistral 5 Flash' },
    { value: 'openrouter/free', label: 'OpenRouter Free Router' },
    { value: 'openrouter/auto', label: 'OpenRouter Auto (paid models possible)' },
  ],
  together: [
    { value: 'Qwen/Qwen3-235B-A22B-fp8', label: 'Qwen3 235B' },
    { value: 'deepseek-ai/DeepSeek-V3', label: 'DeepSeek V3' },
    { value: 'meta-llama/Llama-4-Maverick-17B-128E-Instruct-FP8', label: 'Llama 4 Maverick' },
  ],
  ollama: [
    { value: 'qwen3:8b', label: 'Qwen3 8B' },
    { value: 'qwen3:14b', label: 'Qwen3 14B' },
    { value: 'llama3.1:8b', label: 'Llama 3.1 8B' },
    { value: 'mistral:7b', label: 'Mistral 7B' },
    { value: 'deepseek-r1:8b', label: 'DeepSeek R1 8B' },
  ],
  custom: [],
};

const MODES = ['ask', 'allow_all', 'chat_only'];

export default function Settings({ isOpen, onClose }) {
  const [keys, setKeys] = useState([]);
  const [visibleKeys, setVisibleKeys] = useState(new Set());
  const [provider, setProvider] = useState('openrouter');
  const [model, setModel] = useState('nvidia/nemotron-3-ultra-550b-a55b:free');
  const [customUrl, setCustomUrl] = useState('');
  const [customModel, setCustomModel] = useState('');
  const [mode, setMode] = useState('ask');
  const [lang, setLang] = useState('tr');

  useEffect(() => {
    if (!isOpen) return;
    setVisibleKeys(new Set());
    const savedProvider = getProvider();
    setProvider(savedProvider);
    setKeys(getApiKeys(savedProvider));
    setModel(getSelectedModel(savedProvider));
    setCustomUrl(localStorage.getItem('nac_custom_url') || '');
    setCustomModel(localStorage.getItem('nac_custom_model') || '');
    setMode(getPermissionMode());
    setLang(getLanguage());
  }, [isOpen]);

  const currentModels = PROVIDER_MODELS[provider] || [];
  const modelOptions = model && !currentModels.some(item => item.value === model)
    ? [{ value: model, label: model }, ...currentModels] : currentModels;
  const providerInfo = PROVIDERS.find(p => p.value === provider);

  if (!isOpen) return null;

  const updateKey = (id, field, value) => {
    setKeys(current => current.map(item => item.id === id ? { ...item, [field]: value } : item));
  };

  const handleProviderChange = (newProvider) => {
    setProvider(newProvider);
    setKeys(getApiKeys(newProvider));
    setModel(getSelectedModel(newProvider));
  };

  const save = () => {
    saveApiKeys(keys, provider);
    localStorage.setItem('nac_provider', provider);
    saveSelectedModel(provider, provider === 'custom' ? customModel : model);
    localStorage.setItem('nac_base_url', provider === 'custom' ? customUrl : '');
    if (provider === 'custom') {
      localStorage.setItem('nac_custom_url', customUrl);
      localStorage.setItem('nac_custom_model', customModel);
    }
    setPermissionMode(mode);
    setLanguage(lang);
    onClose();
    window.location.reload();
  };

  return (
    <div className="modal-overlay" onMouseDown={onClose}>
      <div className="modal" role="dialog" aria-modal="true" aria-labelledby="settings-title" onMouseDown={event => event.stopPropagation()}>
        <div className="modal-heading">
          <div>
            <span className="eyebrow">NAC HUNTER / CONFIG</span>
            <h2 id="settings-title">{t('settings')}</h2>
          </div>
          <button className="icon-button" type="button" onClick={onClose} aria-label={t('cancel')}><IoClose /></button>
        </div>

        <div className="modal-scroll">
          <section className="settings-section">
            <div className="settings-section-title">
              <div><h3>{t('aiProvider')}</h3><p>{t('aiProviderHelp')}</p></div>
            </div>
            <div className="settings-grid">
              <label className="modal-field">
                <span>{t('aiProvider')}</span>
                <select value={provider} onChange={e => handleProviderChange(e.target.value)}>
                  {PROVIDERS.map(p => <option key={p.value} value={p.value}>{p.label}</option>)}
                </select>
              </label>
              <label className="modal-field">
                <span>{t('aiModel')}</span>
                {provider === 'custom' ? (
                  <input value={customModel} onChange={e => setCustomModel(e.target.value)} placeholder="model-name" />
                ) : currentModels.length ? (
                  <select value={model} onChange={e => setModel(e.target.value)}>
                    {modelOptions.map(item => <option key={item.value} value={item.value}>{item.label}</option>)}
                  </select>
                ) : (
                  <input value={model} onChange={e => setModel(e.target.value)} placeholder="model-name" />
                )}
              </label>
            </div>
            {provider === 'custom' && (
              <label className="modal-field" style={{marginTop: '0.5rem'}}>
                <span>API Base URL</span>
                <input value={customUrl} onChange={e => setCustomUrl(e.target.value)} placeholder="https://api.example.com/v1" />
              </label>
            )}
          </section>

          <section className="settings-section">
            <div className="settings-section-title">
              <div><h3>{t('apiKeys')}</h3><p>{provider === 'ollama' ? t('ollamaNoKey') : t('apiKeysHelp')}</p></div>
              <button type="button" className="subtle-button" onClick={() => setKeys(current => [...current, { id: crypto.randomUUID(), label: `Key ${current.length + 1}`, key: '' }])} disabled={keys.length >= 8}>
                <IoAdd /> {t('addKey')}
              </button>
            </div>
            <div className="api-key-list">
              {keys.map((item, index) => (
                <div className="api-key-row" key={item.id}>
                  <span className="key-number">{String(index + 1).padStart(2, '0')}</span>
                  <input aria-label={`${t('keyLabel')} ${index + 1}`} value={item.label} onChange={event => updateKey(item.id, 'label', event.target.value)} placeholder={t('keyLabel')} maxLength={40} />
                  <input aria-label={`${t('apiKey')} ${index + 1}`} type={visibleKeys.has(item.id) ? 'text' : 'password'} value={item.key} onChange={event => updateKey(item.id, 'key', event.target.value)} placeholder={providerInfo?.placeholder || 'sk-...'} autoComplete="off" spellCheck={false} />
                  <button type="button" className="icon-button" aria-label={t('show')} onClick={() => setVisibleKeys(current => {
                    const next = new Set(current);
                    if (next.has(item.id)) next.delete(item.id); else next.add(item.id);
                    return next;
                  })}>{visibleKeys.has(item.id) ? <IoEyeOff /> : <IoEye />}</button>
                  <button type="button" className="icon-button danger" aria-label={t('removeKey')} onClick={() => setKeys(current => current.filter(row => row.id !== item.id))}><IoTrash /></button>
                </div>
              ))}
              {!keys.length && <p className="settings-empty">{t('noKeys')}</p>}
            </div>
            {providerInfo?.keyUrl && <p className="settings-note">{t('sameOrgLimit')} <a href={providerInfo.keyUrl} target="_blank" rel="noopener noreferrer">{providerInfo.label} API Keys</a></p>}
          </section>

          <section className="settings-section settings-grid">
            <label className="modal-field"><span>{t('language')}</span><select value={lang} onChange={event => setLang(event.target.value)}><option value="tr">Türkçe</option><option value="en">English</option></select></label>
          </section>

          <section className="settings-section">
            <div className="settings-section-title"><div><h3>{t('permissions')}</h3><p>{t('permissionsHelp')}</p></div></div>
            <div className="permission-options">
              {MODES.map(value => (
                <label className={`permission-option ${mode === value ? 'selected' : ''}`} key={value}>
                  <input type="radio" name="permission-mode" value={value} checked={mode === value} onChange={() => setMode(value)} />
                  <span><strong>{t(`permission_${value}`)}</strong><small>{t(`permission_${value}_help`)}</small></span>
                </label>
              ))}
            </div>
          </section>
        </div>

        <div className="modal-actions"><button className="modal-cancel" type="button" onClick={onClose}>{t('cancel')}</button><button className="modal-save" type="button" onClick={save}>{t('save')}</button></div>
      </div>
    </div>
  );
}
