import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

const temp = await fs.mkdtemp(path.join(os.tmpdir(), 'nac-hunter-test-'));
process.env.NAC_HUNTER_DATA_DIR = temp;
const { chat, buildInitialMessages } = await import('../server/ai.js');
const { createConversation, getConversation, readOutput } = await import('../server/history.js');
const { resolveApproval } = await import('../server/approvals.js');
const { createWithRetry } = await import('../server/key-pool.js');
after(() => fs.rm(temp, { recursive: true, force: true }));

function socket(id) {
  return { id, events: [], emit(name, data) { this.events.push({ name, data }); } };
}

test('full conversations are saved while model requests remain bounded', async () => {
  const conversation = await createConversation();
  const client = socket('long-chat');
  const requests = [];
  const fakeGroq = { chat: { completions: { async create(options) {
    requests.push(structuredClone(options));
    return { choices: [{ message: { role: 'assistant', content: 'Full answer ' + 'y'.repeat(5000) } }] };
  } } } };
  const terminalHistory = Array.from({ length: 100 }, () => 'terminal-data-'.repeat(100));

  for (let i = 0; i < 20; i++) {
    await chat({ socket: client, conversationId: conversation.id, content: `Question ${i}: ` + 'x'.repeat(5000), apiKey: 'test-key', permissionMode: 'chat_only', terminalHistory, runCommandCapture: async () => '', groqClient: fakeGroq });
  }
  const stored = await getConversation(conversation.id);
  assert.equal(stored.messages.length, 40);
  assert.equal(stored.messages[0].content.length, 5012);
  assert.ok(stored.messages.at(-1).content.length > 5000);
  for (const request of requests) {
    const chars = request.messages.reduce((sum, message) => sum + message.content.length, 0);
    assert.ok(chars < 8000, `request contained ${chars} content characters`);
  }
  assert.ok(requests.at(-1).messages[0].content.includes('search_history'));
  assert.ok(requests.at(-1).messages.at(-1).content.includes('Question 19'));
});

test('token-limited answers continue and are stored as one assistant message', async () => {
  const conversation = await createConversation();
  const client = socket('continuation-chat');
  const requests = [];
  const fakeGroq = { chat: { completions: { async create(options) {
    requests.push(structuredClone(options));
    return requests.length === 1
      ? { choices: [{ finish_reason: 'length', message: { role: 'assistant', content: 'First part. ' } }] }
      : { choices: [{ finish_reason: 'stop', message: { role: 'assistant', content: 'Second part.' } }] };
  } } } };
  await chat({ socket: client, conversationId: conversation.id, content: 'Explain', apiKey: 'test-key', permissionMode: 'chat_only', runCommandCapture: async () => '', groqClient: fakeGroq });
  const stored = await getConversation(conversation.id);
  assert.equal(stored.messages.length, 2);
  assert.equal(stored.messages[1].content, 'First part. Second part.');
  assert.equal(requests.length, 2);
  assert.ok(requests[1].messages.at(-1).content.includes('Continue'));
  const chunks = client.events.filter(event => event.name === 'ai:chunk');
  assert.equal(chunks.length, 2);
  assert.equal(chunks[0].data.id, chunks[1].data.id);
});

test('full command output stays on disk and the model receives a retrievable excerpt', async () => {
  const conversation = await createConversation();
  const client = socket('output-chat');
  const requests = [];
  const fakeGroq = { chat: { completions: { async create(options) {
    requests.push(structuredClone(options));
    if (requests.length === 1) return { choices: [{ message: { role: 'assistant', content: null, tool_calls: [{ id: 'call-1', type: 'function', function: { name: 'run_command', arguments: '{"command":"echo ok"}' } }] } }] };
    return { choices: [{ message: { role: 'assistant', content: 'Done.' } }] };
  } } } };
  const runCommandCapture = async (_socket, _command, options) => {
    options.onData('z'.repeat(100000));
    return 'z'.repeat(15000);
  };
  await chat({ socket: client, conversationId: conversation.id, content: 'Check status', apiKey: 'test-key', permissionMode: 'allow_all', runCommandCapture, groqClient: fakeGroq });
  const stored = await getConversation(conversation.id);
  const tool = stored.messages.find(message => message.type === 'tool');
  assert.ok(tool?.outputId);
  const output = await readOutput(conversation.id, tool.outputId, 0, 12000);
  assert.equal(output.total, 100000);
  const finalPage = await readOutput(conversation.id, tool.outputId, 99990, 12000);
  assert.equal(finalPage.nextOffset, 100000);
  assert.equal(finalPage.content.length, 10);
  assert.equal(requests.length, 2);
  assert.ok(requests[1].messages.find(message => message.role === 'tool').content.length < 2000);
  assert.ok(requests[1].messages.find(message => message.role === 'tool').content.includes(tool.outputId));
});

test('ask mode blocks command execution until the operator approves', async () => {
  const conversation = await createConversation();
  const client = socket('approval-chat');
  let calls = 0;
  let executions = 0;
  const fakeGroq = { chat: { completions: { async create() {
    calls++;
    if (calls === 1) return { choices: [{ message: { role: 'assistant', content: null, tool_calls: [{ id: 'call-2', type: 'function', function: { name: 'run_command', arguments: '{"command":"echo ok"}' } }] } }] };
    return { choices: [{ message: { role: 'assistant', content: 'Denied.' } }] };
  } } } };
  const running = chat({ socket: client, conversationId: conversation.id, content: 'Check', apiKey: 'test-key', permissionMode: 'ask', runCommandCapture: async () => { executions++; return 'ok'; }, groqClient: fakeGroq });
  for (let i = 0; i < 30 && !client.events.some(event => event.name === 'ai:approval-request'); i++) await new Promise(resolve => setTimeout(resolve, 10));
  const request = client.events.find(event => event.name === 'ai:approval-request');
  assert.ok(request);
  assert.equal(executions, 0);
  resolveApproval(client.id, request.data.id, false);
  await running;
  assert.equal(executions, 0);
  assert.equal((await getConversation(conversation.id)).messages.find(message => message.type === 'tool').status, 'denied');
});

test('only the requesting socket can approve a command', async () => {
  const conversation = await createConversation();
  const client = socket('approve-chat');
  let calls = 0;
  let executions = 0;
  const fakeGroq = { chat: { completions: { async create() {
    calls++;
    if (calls === 1) return { choices: [{ message: { role: 'assistant', content: null, tool_calls: [{ id: 'call-approve', type: 'function', function: { name: 'run_command', arguments: '{"command":"echo ok"}' } }] } }] };
    return { choices: [{ message: { role: 'assistant', content: 'Approved.' } }] };
  } } } };
  const running = chat({ socket: client, conversationId: conversation.id, content: 'Check', apiKey: 'test-key', permissionMode: 'ask', runCommandCapture: async () => { executions++; return 'ok'; }, groqClient: fakeGroq });
  for (let i = 0; i < 30 && !client.events.some(event => event.name === 'ai:approval-request'); i++) await new Promise(resolve => setTimeout(resolve, 10));
  const request = client.events.find(event => event.name === 'ai:approval-request');
  assert.ok(request);
  assert.equal(resolveApproval('another-socket', request.data.id, true), false);
  assert.equal(executions, 0);
  assert.equal(resolveApproval(client.id, request.data.id, true), true);
  await running;
  assert.equal(executions, 1);
  assert.equal((await getConversation(conversation.id)).messages.find(message => message.type === 'tool').status, 'done');
});

test('OpenRouter requests use its fixed endpoint and the selected key', async () => {
  const conversation = await createConversation();
  const client = socket('openrouter-chat');
  const originalFetch = globalThis.fetch;
  let request;
  globalThis.fetch = async (url, options) => {
    request = { url, options };
    return { ok: true, async json() { return { choices: [{ finish_reason: 'stop', message: { role: 'assistant', content: 'Ready.' } }] }; } };
  };
  try {
    await chat({ socket: client, conversationId: conversation.id, content: 'Hello', apiKeys: ['example-openrouter-key'], provider: 'openrouter', baseUrl: 'https://wrong.example/v1', model: 'openrouter/free', permissionMode: 'chat_only', runCommandCapture: async () => '' });
  } finally {
    globalThis.fetch = originalFetch;
  }
  assert.equal(request.url, 'https://openrouter.ai/api/v1/chat/completions');
  assert.equal(request.options.headers.Authorization, 'Bearer example-openrouter-key');
  assert.equal(JSON.parse(request.options.body).model, 'openrouter/free');
  assert.equal((await getConversation(conversation.id)).messages.at(-1).content, 'Ready.');
});

test('rate limited key falls through to another key', async () => {
  const used = [];
  const source = ['key-a', 'key-b'];
  const factory = key => ({ chat: { completions: { async create() {
    used.push(key);
    if (used.length === 1) throw { status: 413, error: { error: { code: 'rate_limit_exceeded' } }, message: 'ITPM limit' };
    return { choices: [] };
  } } } });
  await createWithRetry(source, {}, socket('key-pool'), async () => {}, factory);
  assert.equal(used.length, 2);
  assert.notEqual(used[0], used[1]);
});

test('older messages remain discoverable when only recent turns fit in context', () => {
  const history = Array.from({ length: 30 }, (_, index) => ({ role: index % 2 ? 'assistant' : 'user', content: `Topic ${index} ` + 'x'.repeat(1000) }));
  const messages = buildInitialMessages(history, []);
  assert.ok(messages[0].content.includes('search_history'));
  assert.ok(messages.at(-1).content.includes('Topic 29'));
});
