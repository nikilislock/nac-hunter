import { useState, useEffect } from 'react';
import socket from './socket.js';
import Sidebar from './components/Sidebar.jsx';
import Terminal from './components/Terminal.jsx';
import AIChat from './components/AIChat.jsx';
import Settings from './components/Settings.jsx';
import { IoScan, IoSettingsSharp } from 'react-icons/io5';
import { t } from './i18n.js';

export default function App() {
  const [modules, setModules] = useState([]);
  const [activeProcesses, setActiveProcesses] = useState(new Set());
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [connected, setConnected] = useState(false);

  useEffect(() => {
    socket.on('connect', () => setConnected(true));
    socket.on('disconnect', () => setConnected(false));

    socket.on('terminal:started', ({ pid, moduleId }) => {
      if (moduleId) {
        setActiveProcesses(prev => new Set([...prev, moduleId]));
      }
    });

    socket.on('terminal:exited', ({ pid, moduleId }) => {
      if (moduleId) {
        setActiveProcesses(prev => {
          const next = new Set(prev);
          next.delete(moduleId);
          return next;
        });
      }
    });

    fetch('/api/modules')
      .then(r => r.json())
      .then(data => setModules(data.modules || []))
      .catch(() => {});

    return () => {
      socket.off('connect');
      socket.off('disconnect');
      socket.off('terminal:started');
      socket.off('terminal:exited');
    };
  }, []);

  const handleRunModule = (moduleId) => {
    if (activeProcesses.has(moduleId)) {
      socket.emit('terminal:kill-module', { moduleId });
    } else {
      socket.emit('terminal:run-module', { moduleId });
    }
  };

  return (
    <div className="app">
      <header className="header">
        <div className="header-left">
          <IoScan className="header-icon" />
          <div className="brand-text"><h1>{t('appName')}</h1><small>NETWORK SECURITY WORKSPACE</small></div>
          <span className="header-version">{t('version')}</span>
        </div>
        <div className="header-right">
          <div className={`connection-dot ${connected ? 'connected' : ''}`} />
          <span className="connection-text">
            {connected ? t('connected') : t('disconnected')}
          </span>
          <button className="settings-btn" onClick={() => setSettingsOpen(true)} aria-label={t('settings')} title={t('settings')}>
            <IoSettingsSharp />
          </button>
        </div>
      </header>

      <aside className="sidebar">
        <Sidebar
          modules={modules}
          onRunModule={handleRunModule}
          activeProcesses={activeProcesses}
        />
      </aside>

      <main className="terminal-container">
        <Terminal socket={socket} />
      </main>

      <aside className="ai-panel">
        <AIChat socket={socket} onOpenSettings={() => setSettingsOpen(true)} />
      </aside>

      <footer className="statusbar">
        <span>
          {t('activeProcesses', { n: activeProcesses.size })} | {t('modules', { n: modules.length })}
        </span>
        <span className="statusbar-right">NAC Hunter</span>
      </footer>

      <Settings
        isOpen={settingsOpen}
        onClose={() => setSettingsOpen(false)}
      />
    </div>
  );
}
