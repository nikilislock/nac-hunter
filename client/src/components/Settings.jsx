import { useState, useEffect } from 'react';
import { t, getLanguage, setLanguage } from '../i18n.js';

const MODELS = [
  { value: 'qwen/qwen3.8-27b',    label: 'Qwen 3.8 27B' },
  { value: 'openai/gpt-oss-120b', label: 'GPT-OSS 120B' },
  { value: 'openai/gpt-oss-20b',  label: 'GPT-OSS 20B' },
];

const LANGUAGES = [
  { value: 'en', label: 'English' },
  { value: 'tr', label: 'Turkce' },
];

export default function Settings({ isOpen, onClose }) {
  const [apiKey, setApiKey] = useState('');
  const [model, setModel] = useState('qwen/qwen3.8-27b');
  const [showKey, setShowKey] = useState(false);
  const [lang, setLang] = useState('en');

  useEffect(() => {
    if (isOpen) {
      setApiKey(localStorage.getItem('nac_groq_api_key') || '');
      setModel(localStorage.getItem('nac_groq_model') || 'qwen/qwen3.8-27b');
      setLang(getLanguage());
      setShowKey(false);
    }
  }, [isOpen]);

  if (!isOpen) return null;

  const save = () => {
    localStorage.setItem('nac_groq_api_key', apiKey);
    localStorage.setItem('nac_groq_model', model);
    setLanguage(lang);
    onClose();
    window.location.reload();
  };

  const modelLabel = (m) => {
    if (m.value === 'qwen/qwen3.8-27b') return `${m.label} (${t('recommended')})`;
    if (m.value === 'openai/gpt-oss-120b') return `${m.label} (${t('strongest')})`;
    if (m.value === 'openai/gpt-oss-20b') return `${m.label} (${t('fastest')})`;
    return m.label;
  };

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal" onClick={e => e.stopPropagation()}>
        <h2>{t('settings')}</h2>

        <div className="modal-field">
          <label>{t('language')}</label>
          <select value={lang} onChange={e => setLang(e.target.value)}>
            {LANGUAGES.map(l => (
              <option key={l.value} value={l.value}>{l.label}</option>
            ))}
          </select>
        </div>

        <div className="modal-field">
          <label>{t('apiKey')}</label>
          <div className="password-wrapper">
            <input
              type={showKey ? 'text' : 'password'}
              value={apiKey}
              onChange={e => setApiKey(e.target.value)}
              placeholder="gsk_..."
              autoComplete="off"
            />
            <button
              className="password-toggle"
              onClick={() => setShowKey(!showKey)}
              type="button"
            >
              {showKey ? t('hide') : t('show')}
            </button>
          </div>
        </div>

        <div className="modal-field">
          <label>{t('aiModel')}</label>
          <select value={model} onChange={e => setModel(e.target.value)}>
            {MODELS.map(m => (
              <option key={m.value} value={m.value}>{modelLabel(m)}</option>
            ))}
          </select>
        </div>

        <div className="modal-field" style={{ marginTop: 8 }}>
          <label style={{ color: 'var(--text-secondary)', fontSize: '0.65rem', lineHeight: 1.4 }}>
            {t('apiKeyHelp')} <a href="https://console.groq.com/keys" target="_blank" rel="noopener noreferrer" style={{ color: 'var(--accent-cyan)' }}>console.groq.com/keys</a>. {t('apiKeyLocal')}
          </label>
        </div>

        <div className="modal-actions">
          <button className="modal-cancel" onClick={onClose}>{t('cancel')}</button>
          <button className="modal-save" onClick={save}>{t('save')}</button>
        </div>
      </div>
    </div>
  );
}
