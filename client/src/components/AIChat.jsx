import { useEffect, useRef, useState } from 'react';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import { IoAdd, IoCheckmark, IoChatbubbleEllipses, IoClose, IoCopyOutline, IoPlay, IoTimeOutline, IoTrash } from 'react-icons/io5';
import { t, getLanguage } from '../i18n.js';
import { getApiKeys, getProvider, getSelectedModel, getPermissionMode } from '../preferences.js';

const TOOL_LABELS = {
  run_command: 'toolCommand', write_and_execute_script: 'toolScript',
  search_cve: 'toolCVE', fetch_webpage: 'toolWeb',
  search_history: 'toolHistory', read_output: 'toolOutput', read_message: 'toolMessage'
};

function timeOf(message) {
  const value = message.timestamp || message.time;
  if (!value) return '';
  if (!value.includes('T')) return value;
  return new Date(value).toLocaleTimeString(getLanguage() === 'tr' ? 'tr-TR' : 'en-US', { hour: '2-digit', minute: '2-digit' });
}

function CodeBlock({ code, language, onRun }) {
  const [copied, setCopied] = useState(false);
  const runnable = ['powershell', 'ps1', 'cmd'].includes(language.toLowerCase());
  const copy = async () => {
    await navigator.clipboard.writeText(code);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1500);
  };
  return <div className="ai-code-block">
    <div className="ai-code-block-header"><span>{language || 'text'}</span><div>
      <button type="button" onClick={copy}><IoCopyOutline /> {copied ? t('copied') : t('copy')}</button>
      {runnable && <button type="button" className="ai-code-run-btn" onClick={() => onRun(code)}><IoPlay /> {t('aiCodeRun')}</button>}
    </div></div>
    <pre><code>{code}</code></pre>
  </div>;
}

function MarkdownText({ content, onRun }) {
  return <div className="markdown-body"><ReactMarkdown remarkPlugins={[remarkGfm]} skipHtml components={{
    pre({ children }) {
      const child = Array.isArray(children) ? children[0] : children;
      const language = /language-([\w-]+)/.exec(child?.props?.className || '')?.[1] || '';
      const code = String(child?.props?.children || '').replace(/\n$/, '');
      return <CodeBlock code={code} language={language} onRun={onRun} />;
    },
    code({ node, ...props }) { return <code {...props} />; },
    a({ node, ...props }) { return <a {...props} target="_blank" rel="noopener noreferrer" />; },
    img({ alt }) { return <span>{alt || '[image]'}</span>; }
  }}>{String(content || '')}</ReactMarkdown></div>;
}

function ToolEntry({ message, conversationId, onViewOutput }) {
  const name = message.toolName;
  const label = t(TOOL_LABELS[name] || name);
  const detail = name === 'run_command' ? message.toolArgs?.command
    : name === 'write_and_execute_script' ? message.toolArgs?.filename
      : name === 'search_cve' || name === 'search_history' ? message.toolArgs?.query
        : name === 'fetch_webpage' ? message.toolArgs?.url : message.toolArgs?.output_id || message.toolArgs?.message_id;
  return <div className={`ai-tool-entry ${message.status || 'done'}`}>
    <div className="ai-tool-row"><span className="tool-pip" /><strong>{label}</strong><span className="tool-state">{message.status === 'running' ? t('running') : message.status === 'denied' ? t('denied') : t('finished')}</span></div>
    {detail && <div className="tool-detail">{detail}</div>}
    {message.preview && <pre className="tool-preview">{message.preview}</pre>}
    {message.outputId && conversationId && <button className="output-link" type="button" onClick={() => onViewOutput(message.outputId)}>{t('viewFullOutput')} →</button>}
  </div>;
}

export default function AIChat({ socket, onOpenSettings }) {
  const [conversations, setConversations] = useState([]);
  const [conversationId, setConversationId] = useState(null);
  const [dataDirectory, setDataDirectory] = useState('');
  const [serverKeyConfigured, setServerKeyConfigured] = useState(false);
  const [messages, setMessages] = useState([]);
  const [input, setInput] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const [aiStatus, setAiStatus] = useState(null);
  const [approval, setApproval] = useState(null);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [output, setOutput] = useState(null);
  const [notice, setNotice] = useState('');
  const endRef = useRef(null);
  const activeId = useRef(null);
  const provider = getProvider();
  const model = getSelectedModel(provider);
  const permissionMode = getPermissionMode();
  const keyCount = getApiKeys(provider).length;
  const hasKey = keyCount > 0 || provider === 'ollama' || (provider === 'openrouter' && serverKeyConfigured);

  const refreshList = async () => {
    const response = await fetch('/api/conversations');
    if (!response.ok) throw new Error(t('historyLoadError'));
    const data = await response.json();
    setConversations(data.conversations || []);
    setDataDirectory(data.dataDirectory || '');
    setServerKeyConfigured(Boolean(data.hasServerKey));
    return data.conversations || [];
  };

  const openConversation = async id => {
    const response = await fetch(`/api/conversations/${id}`);
    if (!response.ok) throw new Error(t('historyLoadError'));
    const chat = await response.json();
    activeId.current = id;
    setConversationId(id);
    setMessages(chat.messages || []);
    setHistoryOpen(false);
    localStorage.setItem('nac_active_conversation', id);
  };

  const newConversation = async () => {
    const response = await fetch('/api/conversations', { method: 'POST' });
    if (!response.ok) throw new Error(t('historyLoadError'));
    const chat = await response.json();
    await refreshList();
    await openConversation(chat.id);
    setInput('');
    setNotice('');
  };

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const list = await refreshList();
        if (cancelled) return;
        const saved = localStorage.getItem('nac_active_conversation');
        if (list.length) await openConversation(list.some(item => item.id === saved) ? saved : list[0].id);
        else await newConversation();
      } catch (error) { if (!cancelled) setNotice(error.message); }
    })();
    return () => { cancelled = true; };
  }, []);

  useEffect(() => {
    const current = payload => payload.conversationId === activeId.current;
    const onChunk = payload => {
      if (!current(payload)) return;
      setMessages(previous => previous.some(item => item.id === payload.id)
        ? previous.map(item => item.id === payload.id ? { ...item, content: item.content + payload.content } : item)
        : [...previous, { id: payload.id || crypto.randomUUID(), role: 'assistant', type: 'text', content: payload.content, timestamp: new Date().toISOString() }]);
      setAiStatus(null);
    };
    const onToolStart = payload => {
      if (!current(payload)) return;
      setMessages(previous => [...previous, { id: payload.id, role: 'assistant', type: 'tool', toolName: payload.name, toolArgs: payload.args, status: 'running', timestamp: new Date().toISOString() }]);
    };
    const onToolEnd = payload => {
      if (!current(payload)) return;
      setMessages(previous => previous.map(item => item.id === payload.id ? { ...item, status: payload.denied ? 'denied' : 'done', preview: payload.preview, outputId: payload.outputId } : item));
    };
    const onDone = async payload => {
      if (!current(payload)) return;
      setIsLoading(false); setAiStatus(null); setApproval(null);
      await refreshList().catch(() => {});
      await openConversation(payload.conversationId).catch(() => {});
    };
    const onError = payload => {
      if (!current(payload)) return;
      setMessages(previous => [...previous, { id: crypto.randomUUID(), role: 'assistant', type: 'text', content: payload.error, isError: true, timestamp: new Date().toISOString() }]);
      setIsLoading(false); setAiStatus(null); setApproval(null);
      refreshList().catch(() => {});
    };
    const onStatus = payload => { if (current(payload)) setAiStatus(payload); };
    const onApproval = payload => { if (current(payload)) { setApproval(payload); setAiStatus(null); } };
    const onKeyError = payload => { if (current(payload)) setNotice(t('keyInvalid', { n: payload.index + 1 })); };
    socket.on('ai:chunk', onChunk);
    socket.on('ai:tool-start', onToolStart);
    socket.on('ai:tool-end', onToolEnd);
    socket.on('ai:done', onDone);
    socket.on('ai:error', onError);
    socket.on('ai:status', onStatus);
    socket.on('ai:approval-request', onApproval);
    socket.on('ai:key-error', onKeyError);
    return () => {
      socket.off('ai:chunk', onChunk); socket.off('ai:tool-start', onToolStart);
      socket.off('ai:tool-end', onToolEnd); socket.off('ai:done', onDone);
      socket.off('ai:error', onError); socket.off('ai:status', onStatus);
      socket.off('ai:approval-request', onApproval); socket.off('ai:key-error', onKeyError);
    };
  }, [socket]);

  useEffect(() => { endRef.current?.scrollIntoView({ behavior: 'smooth' }); }, [messages, aiStatus, approval]);

  const send = () => {
    const content = input.trim();
    if (!content || isLoading || !conversationId) return;
    setMessages(previous => [...previous, { id: crypto.randomUUID(), role: 'user', type: 'text', content, timestamp: new Date().toISOString() }]);
    setInput(''); setIsLoading(true); setNotice('');
    socket.emit('ai:message', {
      conversationId, content, model, permissionMode,
      apiKeys: getApiKeys(provider).map(item => item.key),
      baseUrl: provider === 'custom' ? localStorage.getItem('nac_base_url') || '' : '',
      provider
    });
  };

  const respondApproval = allowed => {
    if (!approval) return;
    socket.emit('ai:approval-response', { id: approval.id, allowed });
    setApproval(null);
  };

  const viewOutput = async outputId => {
    const response = await fetch(`/api/conversations/${conversationId}/outputs/${outputId}?offset=0&limit=12000`);
    if (!response.ok) { setNotice(t('historyLoadError')); return; }
    setOutput({ outputId, ...await response.json() });
  };

  const loadMoreOutput = async () => {
    if (!output || output.nextOffset >= output.total) return;
    const response = await fetch(`/api/conversations/${conversationId}/outputs/${output.outputId}?offset=${output.nextOffset}&limit=12000`);
    if (!response.ok) return;
    const next = await response.json();
    setOutput(previous => ({ ...previous, content: previous.content + next.content, nextOffset: next.nextOffset }));
  };

  const deleteActive = async () => {
    if (!conversationId || isLoading || !window.confirm(t('deleteConversationConfirm'))) return;
    await fetch(`/api/conversations/${conversationId}`, { method: 'DELETE' });
    const list = await refreshList();
    if (list.length) await openConversation(list[0].id); else await newConversation();
  };

  const runCode = code => socket.emit('terminal:run', { command: code });
  const statusText = aiStatus?.status === 'rate_limit'
    ? t('aiRateLimit', { n: aiStatus.seconds })
    : aiStatus?.status === 'thinking' ? t('aiThinking')
      : aiStatus?.status === 'retrying_no_tools' ? t('aiRetryingNoTools')
      : aiStatus ? t('aiAnalyzing', { n: aiStatus.iteration }) : '';

  return <>
    <div className="ai-header">
      <div><span className="eyebrow">NAC / INTELLIGENCE</span><h2>{t('aiTitle')}</h2></div>
      <div className="ai-header-actions">
        <button type="button" className="icon-button" onClick={() => setHistoryOpen(value => !value)} aria-label={t('conversationHistory')} title={t('conversationHistory')}><IoTimeOutline /></button>
        <button type="button" className="icon-button" onClick={() => newConversation().catch(error => setNotice(error.message))} disabled={isLoading} aria-label={t('newConversation')} title={t('newConversation')}><IoAdd /></button>
      </div>
    </div>
    <div className="ai-context-bar"><span>{provider.toUpperCase()}</span><span className="context-divider" /><span>{model.split('/').at(-1)}</span><span className="context-divider" /><span>{t(`permission_${permissionMode}`)}</span></div>
    {historyOpen && <div className="conversation-drawer">
      <div className="drawer-header"><strong>{t('conversationHistory')}</strong><button type="button" className="icon-button" onClick={() => setHistoryOpen(false)} aria-label={t('close')}><IoClose /></button></div>
      <div className="conversation-list">{conversations.map(item => <button type="button" key={item.id} disabled={isLoading} className={`conversation-item ${item.id === conversationId ? 'active' : ''}`} onClick={() => openConversation(item.id).catch(error => setNotice(error.message))}><strong>{item.title}</strong><small>{new Date(item.updatedAt).toLocaleDateString()} · {item.messageCount} {t('messagesShort')}</small></button>)}</div>
      <div className="drawer-footer"><button type="button" className="subtle-button danger" onClick={deleteActive} disabled={isLoading}><IoTrash /> {t('deleteConversation')}</button><small>{t('savedLocally')}<br />{dataDirectory}</small></div>
    </div>}
    <div className="ai-messages">
      {!hasKey && <div className="ai-empty"><IoChatbubbleEllipses /><h3>{t('aiNoKeyTitle')}</h3><p>{t('aiNoKey')}</p><button type="button" onClick={onOpenSettings}>{t('aiOpenSettings')}</button></div>}
      {hasKey && !messages.length && <div className="ai-empty"><IoChatbubbleEllipses /><h3>{t('aiEmptyTitle')}</h3><p>{t('aiEmpty')}</p></div>}
      {messages.map(message => message.type === 'tool'
        ? <ToolEntry key={message.id} message={message} conversationId={conversationId} onViewOutput={viewOutput} />
        : <article key={message.id} className={`ai-message ${message.role} ${message.isError ? 'error' : ''}`}>
          <div className="message-meta"><strong>{message.role === 'user' ? t('you') : t('ai')}</strong><time>{timeOf(message)}</time></div>
          {message.role === 'assistant' ? <MarkdownText content={message.content} onRun={runCode} /> : <p>{message.content}</p>}
        </article>)}
      {statusText && <div className="ai-status-indicator" role="status"><span className="tool-spinner" />{statusText}</div>}
      {notice && <div className="ai-notice" role="status">{notice}</div>}
      <div ref={endRef} />
    </div>
    {approval && <div className="approval-panel" role="dialog" aria-label={t('approvalTitle')}><div className="approval-heading"><strong>{t('approvalTitle')}</strong><span>{t(TOOL_LABELS[approval.name] || approval.name)}</span></div><pre>{JSON.stringify(approval.args, null, 2)}</pre><div className="approval-actions"><button type="button" onClick={() => respondApproval(false)}><IoClose /> {t('deny')}</button><button type="button" className="allow" onClick={() => respondApproval(true)}><IoCheckmark /> {t('allowOnce')}</button></div></div>}
    <div className="ai-input"><textarea rows={3} placeholder={t('aiPlaceholder')} value={input} onChange={event => setInput(event.target.value)} onKeyDown={event => { if (event.key === 'Enter' && !event.shiftKey) { event.preventDefault(); send(); } }} disabled={isLoading || !hasKey} /><div className="ai-input-footer"><small>{t('inputHint')}</small><button type="button" className="ai-send-btn" onClick={send} disabled={isLoading || !input.trim() || !hasKey}>{isLoading ? '···' : t('aiSend')}</button></div></div>
    {output && <div className="output-overlay" onMouseDown={() => setOutput(null)}><div className="output-modal" onMouseDown={event => event.stopPropagation()}><div className="output-heading"><strong>{t('fullOutput')}</strong><button type="button" className="icon-button" onClick={() => setOutput(null)} aria-label={t('close')}><IoClose /></button></div><pre>{output.content}</pre><div className="output-footer"><small>{output.nextOffset} / {output.total} {t('characters')}</small>{output.nextOffset < output.total && <button type="button" onClick={loadMoreOutput}>{t('loadMore')}</button>}</div></div></div>}
  </>;
}
