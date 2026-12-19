import { useEffect, useRef, useState } from 'react';
import { Terminal as XTerm } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import { WebLinksAddon } from '@xterm/addon-web-links';
import '@xterm/xterm/css/xterm.css';
import { IoCopyOutline, IoTrashOutline } from 'react-icons/io5';
import { t } from '../i18n.js';

export default function Terminal({ socket }) {
  const containerRef = useRef(null);
  const termRef = useRef(null);
  const fitRef = useRef(null);
  const [command, setCommand] = useState('');

  useEffect(() => {
    const term = new XTerm({
      cursorBlink: true,
      cursorStyle: 'block',
      fontSize: 13,
      lineHeight: 1.28,
      letterSpacing: 0.2,
      fontFamily: "'Cascadia Code', 'Fira Code', 'Consolas', monospace",
      theme: {
        background: '#0b0b0d', foreground: '#e8e5e5', cursor: '#f0444f', cursorAccent: '#0b0b0d',
        selectionBackground: 'rgba(240, 68, 79, 0.32)',
        black: '#101014', red: '#f0444f', green: '#70c994', yellow: '#e0ad66', blue: '#8ca8d8',
        magenta: '#c895cc', cyan: '#80bfc7', white: '#e8e5e5', brightBlack: '#76727a',
        brightRed: '#ff6870', brightGreen: '#a1dfb7', brightYellow: '#efc98f', brightBlue: '#b1c5e6',
        brightMagenta: '#dcb8df', brightCyan: '#a8dbe0', brightWhite: '#ffffff'
      },
      allowTransparency: false,
      scrollback: 10000,
    });

    const fit = new FitAddon();
    const links = new WebLinksAddon();
    term.loadAddon(fit);
    term.loadAddon(links);

    term.open(containerRef.current);
    fit.fit();

    term.writeln('\x1b[31mNAC HUNTER\x1b[0m  /  ' + t('terminalBanner'));
    term.writeln('\x1b[90m────────────────────────────────────────────────────────\x1b[0m');
    term.writeln('');

    termRef.current = term;
    fitRef.current = fit;

    const onStarted = ({ pid, command: cmd }) => {
      term.writeln(`\r\n\x1b[31m▌\x1b[0m Process ${pid} started`);
      if (cmd) term.writeln(`\x1b[90m› ${cmd}\x1b[0m`);
      term.writeln('');
    };

    const onData = ({ data }) => {
      term.write(String(data).replace(/\r?\n/g, '\r\n'));
    };

    const onExited = ({ pid, code }) => {
      const color = code === 0 ? '32' : '31';
      term.writeln(`\r\n\x1b[${color}m▌ Process exited · ${code}\x1b[0m\r\n`);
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

  const copyOutput = async () => {
    const term = termRef.current;
    if (!term) return;
    const selection = term.getSelection();
    const buffer = term.buffer.active;
    const lines = [];
    for (let i = Math.max(0, buffer.length - 2000); i < buffer.length; i++) {
      lines.push(buffer.getLine(i)?.translateToString(true) || '');
    }
    await navigator.clipboard.writeText(selection || lines.join('\n'));
  };

  return (
    <>
      <div className="terminal-header"><div><span className="eyebrow">LIVE EXECUTION</span><h2>{t('terminalTitle')}</h2></div><div className="terminal-actions"><span className="terminal-ready"><span />{t('terminalReady')}</span><button type="button" className="icon-button" onClick={copyOutput} title={t('terminalCopy')} aria-label={t('terminalCopy')}><IoCopyOutline /></button><button type="button" className="icon-button" onClick={() => termRef.current?.clear()} title={t('terminalClear')} aria-label={t('terminalClear')}><IoTrashOutline /></button></div></div>
      <div className="terminal-wrapper" ref={containerRef} />
      <div className="command-bar">
        <span className="command-prompt">PS &gt;</span>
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
