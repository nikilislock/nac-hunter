import { useState } from 'react';
import { IoSearch, IoFlash, IoWifi, IoBug, IoGitNetwork } from 'react-icons/io5';
import { t } from '../i18n.js';

const CATEGORY_ICONS = {
  layer2:   <IoGitNetwork />,
  recon:    <IoSearch />,
  exploit:  <IoBug />,
  protocol: <IoWifi />,
  other:    <IoFlash />,
};

export default function Sidebar({ modules, onRunModule, activeProcesses }) {
  const [filter, setFilter] = useState('');

  const filtered = modules.filter(m =>
    m.name.toLowerCase().includes(filter.toLowerCase()) ||
    m.description.toLowerCase().includes(filter.toLowerCase())
  );

  const grouped = {};
  for (const m of filtered) {
    const cat = m.category || 'other';
    if (!grouped[cat]) grouped[cat] = [];
    grouped[cat].push(m);
  }

  const categoryOrder = ['layer2', 'recon', 'exploit', 'protocol', 'other'];

  return (
    <>
      <div className="sidebar-header">
        <h2>{t('testModules')}</h2>
        <span className="module-count">{modules.length}</span>
      </div>

      <div className="sidebar-search">
        <input
          type="text"
          placeholder={t('search')}
          value={filter}
          onChange={e => setFilter(e.target.value)}
        />
      </div>

      <div className="module-list">
        {categoryOrder.map(cat => {
          const items = grouped[cat];
          if (!items || items.length === 0) return null;
          const icon = CATEGORY_ICONS[cat] || CATEGORY_ICONS.other;

          return (
            <div key={cat}>
              <div className="category-label">
                {icon} {t(cat)}
              </div>
              {items.map(m => {
                const isRunning = activeProcesses.has(m.id);
                return (
                  <div
                    key={m.id}
                    className={`module-card ${isRunning ? 'running' : ''}`}
                  >
                    <div className="module-card-top">
                      <h3>{m.name}</h3>
                      <span className={`risk-badge ${m.risk || 'low'}`}>
                        {t(m.risk || 'low')}
                      </span>
                    </div>
                    <p>{m.description}</p>
                    <button
                      className={`run-btn ${isRunning ? 'stop' : ''}`}
                      onClick={() => onRunModule(m.id)}
                    >
                      {isRunning ? t('stop') : t('run')}
                    </button>
                  </div>
                );
              })}
            </div>
          );
        })}

        {filtered.length === 0 && (
          <div style={{ color: 'var(--text-secondary)', fontSize: '0.75rem', textAlign: 'center', marginTop: 30 }}>
            {t('noModules')}
          </div>
        )}
      </div>
    </>
  );
}
