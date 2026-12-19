import { useEffect, useState } from 'react';
import { IoAdd, IoClose, IoEye, IoEyeOff, IoTrash } from 'react-icons/io5';
import { t, getLanguage, setLanguage } from '../i18n.js';
import { getApiKeys, saveApiKeys, getPermissionMode, setPermissionMode } from '../preferences.js';

const MODELS = [
  { value: 'qwen/qwen3.8-27b', label: 'Qwen 3.8 27B' },
  { value: 'openai/gpt-oss-120b', label: 'GPT-OSS 120B' },
  { value: 'openai/gpt-oss-20b', label: 'GPT-OSS 20B' },
];

const MODES = ['ask', 'allow_all', 'chat_only'];

export default function Settings({ isOpen, onClose }) {
  const [keys, setKeys] = useState([]);
  const [visibleKeys, setVisibleKeys] = useState(new Set());
  const [model, setModel] = useState('qwen/qwen3.8-27b');
  const [mode, setMode] = useState('ask');
  const [lang, setLang] = useState('tr');

  useEffect(() => {
    if (!isOpen) return;
    setKeys(getApiKeys());
    setVisibleKeys(new Set());
    setModel(localStorage.getItem('nac_groq_model') || 'qwen/qwen3.8-27b');
    setMode(getPermissionMode());
    setLang(getLanguage());
  }, [isOpen]);

  if (!isOpen) return null;

  const updateKey = (id, field, value) => {
    setKeys(current => current.map(item => item.id === id ? { ...item, [field]: value } : item));
  };

  const save = () => {
    saveApiKeys(keys);
    localStorage.setItem('nac_groq_model', model);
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
              <div><h3>{t('apiKeys')}</h3><p>{t('apiKeysHelp')}</p></div>
              <button type="button" className="subtle-button" onClick={() => setKeys(current => [...current, { id: crypto.randomUUID(), label: `Key ${current.length + 1}`, key: '' }])} disabled={keys.length >= 8}>
                <IoAdd /> {t('addKey')}
              </button>
            </div>
            <div className="api-key-list">
              {keys.map((item, index) => (
                <div className="api-key-row" key={item.id}>
                  <span className="key-number">{String(index + 1).padStart(2, '0')}</span>
                  <input aria-label={`${t('keyLabel')} ${index + 1}`} value={item.label} onChange={event => updateKey(item.id, 'label', event.target.value)} placeholder={t('keyLabel')} maxLength={40} />
                  <input aria-label={`${t('apiKey')} ${index + 1}`} type={visibleKeys.has(item.id) ? 'text' : 'password'} value={item.key} onChange={event => updateKey(item.id, 'key', event.target.value)} placeholder="gsk_..." autoComplete="off" spellCheck={false} />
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
            <p className="settings-note">{t('sameOrgLimit')} <a href="https://console.groq.com/keys" target="_blank" rel="noopener noreferrer">Groq API Keys</a></p>
          </section>

          <section className="settings-section settings-grid">
            <label className="modal-field"><span>{t('aiModel')}</span><select value={model} onChange={event => setModel(event.target.value)}>{MODELS.map(item => <option key={item.value} value={item.value}>{item.label}</option>)}</select></label>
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
