import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { randomUUID } from 'node:crypto';

const root = process.env.NAC_HUNTER_DATA_DIR || path.join(
  process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local'),
  'NacHunter'
);
const chatsDir = path.join(root, 'conversations');
const outputsDir = path.join(root, 'outputs');
const locks = new Map();
const ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAX_OUTPUT_BYTES = 20 * 1024 * 1024;

export const dataDirectory = root;

function validId(id) {
  if (!ID_PATTERN.test(id || '')) {
    const error = new Error('Invalid conversation ID');
    error.status = 400;
    throw error;
  }
  return id;
}

function chatPath(id) {
  return path.join(chatsDir, `${validId(id)}.json`);
}

async function withLock(id, action) {
  const previous = locks.get(id) || Promise.resolve();
  const next = previous.catch(() => {}).then(action);
  locks.set(id, next);
  try {
    return await next;
  } finally {
    if (locks.get(id) === next) locks.delete(id);
  }
}

async function writeChat(chat) {
  await fs.mkdir(chatsDir, { recursive: true });
  const destination = chatPath(chat.id);
  const temporary = `${destination}.${randomUUID()}.tmp`;
  try {
    await fs.writeFile(temporary, JSON.stringify(chat, null, 2), 'utf8');
    await fs.rename(temporary, destination);
  } finally {
    await fs.rm(temporary, { force: true }).catch(() => {});
  }
}

export async function getConversation(id) {
  try {
    return JSON.parse(await fs.readFile(chatPath(id), 'utf8'));
  } catch (error) {
    if (error.code === 'ENOENT') {
      const missing = new Error('Conversation not found');
      missing.status = 404;
      throw missing;
    }
    throw error;
  }
}

export async function createConversation() {
  const now = new Date().toISOString();
  const chat = { id: randomUUID(), title: 'New conversation', createdAt: now, updatedAt: now, messages: [] };
  await writeChat(chat);
  return chat;
}

export async function listConversations() {
  await fs.mkdir(chatsDir, { recursive: true });
  const files = (await fs.readdir(chatsDir)).filter(name => name.endsWith('.json'));
  const chats = await Promise.all(files.map(async name => {
    try {
      const chat = JSON.parse(await fs.readFile(path.join(chatsDir, name), 'utf8'));
      return { id: chat.id, title: chat.title, createdAt: chat.createdAt, updatedAt: chat.updatedAt, messageCount: chat.messages.length };
    } catch { return null; }
  }));
  return chats.filter(Boolean).sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
}

export async function appendMessage(id, message) {
  return withLock(validId(id), async () => {
    const chat = await getConversation(id);
    const entry = { id: message.id || randomUUID(), timestamp: new Date().toISOString(), ...message };
    chat.messages.push(entry);
    if (chat.title === 'New conversation' && entry.role === 'user' && entry.content) {
      chat.title = entry.content.trim().replace(/\s+/g, ' ').slice(0, 64) || chat.title;
    }
    chat.updatedAt = entry.timestamp;
    await writeChat(chat);
    return entry;
  });
}

export async function appendToMessage(conversationId, messageId, content) {
  validId(messageId);
  return withLock(validId(conversationId), async () => {
    const chat = await getConversation(conversationId);
    const entry = chat.messages.find(message => message.id === messageId && message.role === 'assistant' && message.type === 'text');
    if (!entry) {
      const error = new Error('Assistant message not found');
      error.status = 404;
      throw error;
    }
    entry.content += String(content);
    chat.updatedAt = new Date().toISOString();
    await writeChat(chat);
    return entry;
  });
}

export async function deleteConversation(id) {
  validId(id);
  await withLock(id, () => fs.rm(chatPath(id), { force: true }));
  await fs.rm(path.join(outputsDir, id), { recursive: true, force: true });
}

export async function saveOutput(conversationId, content) {
  validId(conversationId);
  const id = randomUUID();
  const dir = path.join(outputsDir, conversationId);
  await fs.mkdir(dir, { recursive: true });
  await fs.writeFile(path.join(dir, `${id}.txt`), String(content), 'utf8');
  return id;
}

export async function createOutputWriter(conversationId) {
  validId(conversationId);
  const id = randomUUID();
  const dir = path.join(outputsDir, conversationId);
  await fs.mkdir(dir, { recursive: true });
  const handle = await fs.open(path.join(dir, `${id}.txt`), 'w');
  let bytes = 0;
  let queue = Promise.resolve();
  let closed = false;
  return {
    id,
    write(chunk) {
      if (closed) return;
      queue = queue.then(async () => {
        const buffer = Buffer.from(String(chunk), 'utf8');
        if (bytes >= MAX_OUTPUT_BYTES) return;
        const part = buffer.subarray(0, MAX_OUTPUT_BYTES - bytes);
        await handle.write(part);
        bytes += part.length;
        if (part.length < buffer.length) {
          await handle.write('\n[Output capped at 20 MB]\n');
          bytes = MAX_OUTPUT_BYTES;
        }
      });
    },
    async close() {
      closed = true;
      try { await queue; } finally { await handle.close(); }
    }
  };
}

export async function readOutput(conversationId, outputId, offset = 0, limit = 6000) {
  validId(conversationId);
  validId(outputId);
  const text = await fs.readFile(path.join(outputsDir, conversationId, `${outputId}.txt`), 'utf8');
  const start = Math.max(0, Math.min(Number(offset) || 0, text.length));
  const count = Math.max(1, Math.min(Number(limit) || 6000, 12000));
  const nextOffset = Math.min(start + count, text.length);
  return { content: text.slice(start, nextOffset), offset: start, nextOffset, total: text.length };
}
