import { useState, useEffect, useRef } from 'react';
import { IoChatbubbleEllipses, IoTrash } from 'react-icons/io5';
import { t, getLanguage } from '../i18n.js';

const TOOL_ICONS = {
  run_command: '⚡',
  write_and_execute_script: '📝',
  search_cve: '🔍',
  fetch_webpage: '🌐',
};

function getToolLabel(name) {
  const map = {
    run_command: 'toolCommand',
    write_and_execute_script: 'toolScript',
    search_cve: 'toolCVE',
    fetch_webpage: 'toolWeb',
  };
  return t(map[name] || name);
}

function parseContent(text, onRunCode) {
  const parts = [];
  const codeRegex = /```(powershell|python|ps1|py|bash|shell|cmd)?\n([\s\S]*?)```/g;
  let lastIndex = 0;
  let match;

  while ((match = codeRegex.exec(text)) !== null) {
    if (match.index > lastIndex) {
      parts.push({ type: 'text', content: text.slice(lastIndex, match.index) });
    }
    parts.push({
      type: 'code',
      lang: match[1] || 'powershell',
      content: match[2].trim(),
    });
    lastIndex = match.index + match[0].length;
  }

  if (lastIndex < text.length) {
    parts.push({ type: 'text', content: text.slice(lastIndex) });
  }

  return parts.map((part, i) => {
    if (part.type === 'text') {
      return <span key={i}>{part.content}</span>;
    }
    return (
      <div key={i} className="ai-code-block">
        <div className="ai-code-block-header">
          <span>{part.lang}</span>
          <button
            className="ai-code-run-btn"
            onClick={() => onRunCode(part.content, part.lang)}
          >
            {t('aiCodeRun')}
          </button>
        </div>
        <pre>{part.content}</pre>
      </div>
    );
  });
}

function ToolIndicator({ name, args, status, preview }) {
  const icon = TOOL_ICONS[name] || '🔧';
  const label = getToolLabel(name);
  const isRunning = status === 'running';

  let detail = '';
  if (args) {
    if (name === 'run_command' && args.command) detail = args.command;
    else if (name === 'write_and_execute_script' && args.filename) detail = args.filename;
    else if (name === 'search_cve' && args.query) detail = args.query;
    else if (name === 'fetch_webpage' && args.url) {
      try { detail = new URL(args.url).hostname; } catch { detail = args.url; }
    }
  }

  return (
    <div className={`ai-tool-indicator ${isRunning ? 'running' : 'done'}`}>
      <span className="tool-icon">{icon}</span>
      <span className="tool-label">{label}</span>
      {detail && <span className="tool-detail">{detail}</span>}
      {isRunning && <span className="tool-spinner" />}
      {!isRunning && <span className="tool-check">✓</span>}
      {preview && !isRunning && (
        <div className="tool-preview">{preview}</div>
      )}
    </div>
  );
}

export default function AIChat({ socket }) {
  const [messages, setMessages] = useState([]);
  const [input, setInput] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const [aiStatus, setAiStatus] = useState(null);
  const messagesEndRef = useRef(null);

  const apiKey = localStorage.getItem('nac_groq_api_key') || '';
  const model = localStorage.getItem('nac_groq_model') || 'qwen/qwen3.8-27b';

  const timeLocale = getLanguage() === 'tr' ? 'tr-TR' : 'en-US';

  useEffect(() => {
    const onChunk = ({ content }) => {
      setMessages(prev => {
        const updated = [...prev];
        const last = updated[updated.length - 1];
        if (last && last.role === 'assistant' && last.type === 'text' && !last.done) {
          last.content += content;
        } else {
          updated.push({
            role: 'assistant',
            type: 'text',
            content,
            time: new Date().toLocaleTimeString(timeLocale, { hour: '2-digit', minute: '2-digit' }),
            done: false,
          });
        }
        return updated;
      });
      setAiStatus(null);
    };

    const onDone = () => {
      setMessages(prev => {
        const updated = [...prev];
        const last = updated[updated.length - 1];
        if (last && last.role === 'assistant') last.done = true;
        return updated;
      });
      setIsLoading(false);
      setAiStatus(null);
    };

    const onError = ({ error }) => {
      setMessages(prev => [
        ...prev,
        {
          role: 'assistant',
          type: 'text',
          content: t('aiError', { msg: error }),
          time: new Date().toLocaleTimeString(timeLocale, { hour: '2-digit', minute: '2-digit' }),
          done: true,
          isError: true,
        },
      ]);
      setIsLoading(false);
      setAiStatus(null);
    };

    const onStatus = ({ status, iteration }) => {
      setAiStatus({ status, iteration });
    };

    const onToolStart = ({ name, args, id }) => {
      setMessages(prev => [
        ...prev,
        {
          role: 'assistant',
          type: 'tool',
          toolName: name,
          toolArgs: args,
          toolId: id,
          status: 'running',
          time: new Date().toLocaleTimeString(timeLocale, { hour: '2-digit', minute: '2-digit' }),
        },
      ]);
    };

    const onToolEnd = ({ name, id, preview }) => {
      setMessages(prev => {
        const updated = [...prev];
        for (let i = updated.length - 1; i >= 0; i--) {
          if (updated[i].type === 'tool' && updated[i].toolId === id) {
            updated[i] = { ...updated[i], status: 'done', preview };
            break;
          }
        }
        return updated;
      });
    };

    socket.on('ai:chunk', onChunk);
    socket.on('ai:done', onDone);
    socket.on('ai:error', onError);
    socket.on('ai:status', onStatus);
    socket.on('ai:tool-start', onToolStart);
    socket.on('ai:tool-end', onToolEnd);

    return () => {
      socket.off('ai:chunk', onChunk);
      socket.off('ai:done', onDone);
      socket.off('ai:error', onError);
      socket.off('ai:status', onStatus);
      socket.off('ai:tool-start', onToolStart);
      socket.off('ai:tool-end', onToolEnd);
    };
  }, [socket, timeLocale]);

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages]);

  const send = () => {
    const text = input.trim();
    if (!text || isLoading) return;

    setMessages(prev => [
      ...prev,
      {
        role: 'user',
        type: 'text',
        content: text,
        time: new Date().toLocaleTimeString(timeLocale, { hour: '2-digit', minute: '2-digit' }),
      },
    ]);
    setInput('');
    setIsLoading(true);

    socket.emit('ai:message', { content: text, apiKey, model });
  };

  const handleKeyDown = (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      send();
    }
  };

  const runCode = (code, lang) => {
    if (lang === 'python' || lang === 'py') {
      socket.emit('terminal:run', { command: `python -c "${code.replace(/"/g, '\\"')}"` });
    } else {
      socket.emit('terminal:run', { command: code });
    }
  };

  const clearChat = () => {
    setMessages([]);
    socket.emit('ai:clear');
    setAiStatus(null);
  };

  if (!apiKey) {
    return (
      <>
        <div className="ai-header">
          <h2>{t('aiTitle')}</h2>
        </div>
        <div className="ai-no-key">
          <IoChatbubbleEllipses style={{ fontSize: '2.5rem', color: 'var(--text-secondary)', opacity: 0.3 }} />
          <p>{t('aiNoKey')}</p>
          <button onClick={() => {
            document.querySelector('.settings-btn')?.click();
          }}>
            {t('aiOpenSettings')}
          </button>
        </div>
      </>
    );
  }

  const statusText = aiStatus
    ? aiStatus.status === 'thinking'
      ? t('aiThinking')
      : aiStatus.status === 'rate_limit'
        ? t('aiRateLimit', { n: aiStatus.seconds })
        : t('aiAnalyzing', { n: aiStatus.iteration })
    : null;

  return (
    <>
      <div className="ai-header">
        <h2>{t('aiTitle')}</h2>
        <div className="ai-header-actions">
          <span className="ai-model-badge">{model.split('-').slice(0, 2).join('-')}</span>
          <button className="ai-clear-btn" onClick={clearChat} title={t('aiClear')}>
            <IoTrash />
          </button>
        </div>
      </div>

      <div className="ai-messages">
        {messages.length === 0 ? (
          <div className="ai-empty">
            <div className="ai-empty-icon">⊕</div>
            <div>{t('aiEmpty').split('\n').map((line, i) => <span key={i}>{line}<br /></span>)}</div>
          </div>
        ) : (
          messages.map((msg, i) => {
            if (msg.type === 'tool') {
              return (
                <ToolIndicator
                  key={i}
                  name={msg.toolName}
                  args={msg.toolArgs}
                  status={msg.status}
                  preview={msg.preview}
                />
              );
            }
            return (
              <div
                key={i}
                className={`ai-message ${msg.role} ${msg.isError ? 'error' : ''}`}
              >
                <span className="msg-role">{msg.role === 'user' ? t('you') : t('ai')}</span>
                <span className="msg-time">{msg.time}</span>
                <div>
                  {msg.role === 'assistant'
                    ? parseContent(msg.content, runCode)
                    : msg.content}
                  {msg.role === 'assistant' && !msg.done && (
                    <span className="ai-typing">|</span>
                  )}
                </div>
              </div>
            );
          })
        )}
        {statusText && (
          <div className="ai-status-indicator">
            <span className="tool-spinner" />
            <span>{statusText}</span>
          </div>
        )}
        <div ref={messagesEndRef} />
      </div>

      <div className="ai-input">
        <textarea
          rows={1}
          placeholder={t('aiPlaceholder')}
          value={input}
          onChange={e => setInput(e.target.value)}
          onKeyDown={handleKeyDown}
          disabled={isLoading}
        />
        <button
          className="ai-send-btn"
          onClick={send}
          disabled={isLoading || !input.trim()}
        >
          {isLoading ? '...' : t('aiSend')}
        </button>
      </div>
    </>
  );
}
