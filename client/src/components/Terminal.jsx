import { useEffect, useRef, useState } from 'react';
import { Terminal as XTerm } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import { WebLinksAddon } from '@xterm/addon-web-links';
import '@xterm/xterm/css/xterm.css';
import { t } from '../i18n.js';

export default function Terminal({ socket }) {
  const containerRef = useRef(null);
  const termRef = useRef(null);
  const fitRef = useRef(null);
  const [command, setCommand] = useState('');

  useEffect(() => {
    const term = new XTerm({
      cursorBlink: true,
      cursorStyle: 'bar',
      fontSize: 13,
      fontFamily: "'Cascadia Code', 'Fira Code', 'Consolas', monospace",
      theme: {
        background: '#0d1117',
        foreground: '#e6edf3',
        cursor: '#00bcd4',
        cursorAccent: '#0d1117',
        selectionBackground: 'rgba(0, 188, 212, 0.25)',
        black: '#0d1117',
        red: '#ff4444',
        green: '#00ff41',
        yellow: '#ff9800',
        blue: '#00bcd4',
        magenta: '#d55fde',
        cyan: '#00bcd4',
        white: '#e6edf3',
        brightBlack: '#8b949e',
        brightRed: '#ff6b6b',
        brightGreen: '#39ff6b',
        brightYellow: '#ffb74d',
        brightBlue: '#4dd0e1',
        brightMagenta: '#e57fe5',
        brightCyan: '#4dd0e1',
        brightWhite: '#ffffff',
      },
      allowTransparency: true,
      scrollback: 5000,
    });

    const fit = new FitAddon();
    const links = new WebLinksAddon();
    term.loadAddon(fit);
    term.loadAddon(links);

    term.open(containerRef.current);
    fit.fit();

    term.writeln('\x1b[36m╔══════════════════════════════════════════╗\x1b[0m');
    term.writeln('\x1b[36m║\x1b[0m  \x1b[32m⊕  NAC HUNTER - Terminal\x1b[0m                \x1b[36m║\x1b[0m');
    term.writeln('\x1b[36m║\x1b[0m  \x1b[90m' + t('terminalBanner') + '\x1b[0m' + ' '.repeat(Math.max(0, 38 - t('terminalBanner').length)) + '\x1b[36m║\x1b[0m');
    term.writeln('\x1b[36m╚══════════════════════════════════════════╝\x1b[0m');
    term.writeln('');

    termRef.current = term;
    fitRef.current = fit;

    const onStarted = ({ pid, command: cmd }) => {
      term.writeln(`\r\n\x1b[36m━━━ Process started (PID: ${pid}) ━━━\x1b[0m`);
      if (cmd) term.writeln(`\x1b[90m$ ${cmd}\x1b[0m`);
      term.writeln('');
    };

    const onData = ({ data }) => {
      term.write(data);
    };

    const onExited = ({ pid, code }) => {
      const color = code === 0 ? '32' : '31';
      term.writeln(`\r\n\x1b[${color}m━━━ Process exited (code: ${code}) ━━━\x1b[0m\r\n`);
    };

    socket.on('terminal:started', onStarted);
    socket.on('terminal:data', onData);
    socket.on('terminal:exited', onExited);

    const observer = new ResizeObserver(() => {
      try { fit.fit(); } catch {}
    });
    observer.observe(containerRef.current);

    return () => {
      observer.disconnect();
      socket.off('terminal:started', onStarted);
      socket.off('terminal:data', onData);
      socket.off('terminal:exited', onExited);
      term.dispose();
    };
  }, [socket]);

  const runCommand = () => {
    const cmd = command.trim();
    if (!cmd) return;
    socket.emit('terminal:run', { command: cmd });
    setCommand('');
  };

  const handleKeyDown = (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      runCommand();
    }
  };

  return (
    <>
      <div className="terminal-wrapper" ref={containerRef} />
      <div className="command-bar">
        <input
          type="text"
          placeholder={t('terminalPlaceholder')}
          value={command}
          onChange={e => setCommand(e.target.value)}
          onKeyDown={handleKeyDown}
        />
        <button onClick={runCommand}>{t('terminalRun')}</button>
      </div>
    </>
  );
}
