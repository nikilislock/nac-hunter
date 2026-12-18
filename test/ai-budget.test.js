import test from 'node:test';
import assert from 'node:assert/strict';
import { buildInitialMessages, chat, clearHistory, createWithRetry } from '../server/ai.js';

test('large chat and terminal histories stay within the request budget', async () => {
  const socket = { id: 'budget-test', events: [], emit(name, data) { this.events.push({ name, data }); } };
  const requests = [];
  const fakeGroq = {
    chat: { completions: { async create(options) {
      requests.push(structuredClone(options));
      return { choices: [{ message: { role: 'assistant', content: 'Tamam.' } }] };
    } } }
  };

  try {
    const terminal = Array.from({ length: 100 }, () => 'terminal-data-'.repeat(100));
    for (let i = 0; i < 20; i++) {
      await chat(socket, `Question ${i}: ` + 'x'.repeat(5000), 'test-key', 'openai/gpt-oss-120b', terminal, async () => '', fakeGroq);
    }
    assert.equal(requests.length, 20);
    for (const request of requests) {
      const contentChars = request.messages.reduce((sum, message) => sum + message.content.length, 0);
      assert.ok(contentChars <= 5000, `request contained ${contentChars} content characters`);
      assert.ok(request.messages.length <= 9);
    }
    assert.ok(requests.at(-1).messages.at(-1).content.includes('Question 19'));
  } finally {
    clearHistory(socket.id);
  }
});

test('large tool output is shortened before the next model call', async () => {
  const socket = { id: 'tool-budget-test', events: [], emit(name, data) { this.events.push({ name, data }); } };
  const requests = [];
  const fakeGroq = {
    chat: { completions: { async create(options) {
      requests.push(structuredClone(options));
      if (requests.length === 1) {
        return { choices: [{ message: {
          role: 'assistant',
          content: null,
          tool_calls: [{ id: 'call-1', type: 'function', function: { name: 'run_command', arguments: JSON.stringify({ command: 'echo ok' }) } }]
        } }] };
      }
      return { choices: [{ message: { role: 'assistant', content: 'Done.' } }] };
    } } }
  };

  try {
    await chat(socket, 'Check status', 'test-key', 'openai/gpt-oss-120b', [], async () => 'z'.repeat(100000), fakeGroq);
    assert.equal(requests.length, 2);
    const toolResult = requests[1].messages.find(message => message.role === 'tool');
    assert.ok(toolResult);
    assert.ok(toolResult.content.length <= 1000);
    assert.ok(toolResult.content.includes('shortened'));
    assert.ok(socket.events.some(event => event.name === 'ai:done'));
  } finally {
    clearHistory(socket.id);
  }
});

test('input token rate limit waits and retries', async () => {
  const waits = [];
  const statuses = [];
  let calls = 0;
  const groq = { chat: { completions: { async create() {
    calls++;
    if (calls === 1) {
      throw { status: 413, error: { error: { code: 'rate_limit_exceeded' } }, message: 'ITPM limit reached' };
    }
    return { choices: [] };
  } } } };
  await createWithRetry(groq, {}, { emit: (name, data) => statuses.push({ name, data }) }, async ms => waits.push(ms));
  assert.equal(calls, 2);
  assert.deepEqual(waits, [20000]);
  assert.equal(statuses[0].data.status, 'rate_limit');
});

test('new request includes only recent terminal output', () => {
  const messages = buildInitialMessages([{ role: 'user', content: 'Hello' }], ['old'.repeat(1000), 'new'.repeat(1000)]);
  assert.ok(messages[0].content.includes('new'));
  assert.ok(!messages[0].content.includes('oldoldold'));
});
