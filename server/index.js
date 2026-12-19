import 'dotenv/config';
import express from 'express';
import { createServer } from 'http';
import { Server } from 'socket.io';
import cors from 'cors';
import path from 'path';
import { fileURLToPath } from 'url';
import { getModules, getModule } from './modules.js';
import { runCommand, runModule, killProcess, getActiveProcesses, runCommandCapture } from './terminal.js';
import { chat } from './ai.js';
import { dataDirectory, listConversations, createConversation, getConversation, deleteConversation, readOutput } from './history.js';
import { resolveApproval, cancelApprovals } from './approvals.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const server = createServer(app);
const devOrigins = ['http://localhost:5173', 'http://127.0.0.1:5173'];
const io = new Server(server, {
  cors: { origin: devOrigins, methods: ['GET', 'POST'] },
  allowRequest: (req, callback) => {
    if (!req.headers.origin) return callback(null, true);
    try {
      const origin = new URL(req.headers.origin);
      const sameOrigin = origin.host === req.headers.host;
      const localDev = devOrigins.includes(origin.origin) &&
        /^(localhost|127\.0\.0\.1):\d+$/.test(req.headers.host || '');
      callback(null, sameOrigin || localDev);
    } catch {
      callback(null, false);
    }
  }
});

app.use(cors({ origin: devOrigins }));
app.use(express.json({ limit: '1mb' }));
app.use('/api', (req, res, next) => {
  const host = req.headers.host || '';
  const origin = req.headers.origin;
  if (!/^(localhost|127\.0\.0\.1):\d+$/.test(host) ||
      (origin && origin !== `http://${host}` && !devOrigins.includes(origin))) {
    return res.status(403).json({ error: 'Local access only' });
  }
  next();
});

const clientDist = path.join(__dirname, '..', 'client', 'dist');
app.use(express.static(clientDist));

app.get('/api/modules', (_req, res) => {
  res.json({ modules: getModules() });
});

app.get('/api/status', (_req, res) => {
  res.json({ activeProcesses: getActiveProcesses() });
});

function apiError(res, error) {
  res.status(error.status || 500).json({ error: error.message || 'Request failed' });
}

app.get('/api/conversations', async (_req, res) => {
  try { res.json({ conversations: await listConversations(), dataDirectory, hasServerKey: Boolean(process.env.OPENROUTER_API_KEY?.trim()) }); }
  catch (error) { apiError(res, error); }
});

app.post('/api/conversations', async (_req, res) => {
  try { res.status(201).json(await createConversation()); }
  catch (error) { apiError(res, error); }
});

app.get('/api/conversations/:id', async (req, res) => {
  try { res.json(await getConversation(req.params.id)); }
  catch (error) { apiError(res, error); }
});

app.delete('/api/conversations/:id', async (req, res) => {
  try { await deleteConversation(req.params.id); res.status(204).end(); }
  catch (error) { apiError(res, error); }
});

app.get('/api/conversations/:id/outputs/:outputId', async (req, res) => {
  try { res.json(await readOutput(req.params.id, req.params.outputId, req.query.offset, req.query.limit)); }
  catch (error) { apiError(res, error); }
});

const terminalHistory = new Map();
const MAX_HISTORY_LINES = 100;
const busySockets = new Set();

function appendHistory(socketId, line) {
  if (!terminalHistory.has(socketId)) terminalHistory.set(socketId, []);
  const hist = terminalHistory.get(socketId);
  hist.push(line);
  if (hist.length > MAX_HISTORY_LINES) hist.splice(0, hist.length - MAX_HISTORY_LINES);
}

io.on('connection', (socket) => {
  console.log(`[+] Client connected: ${socket.id}`);
  terminalHistory.set(socket.id, []);

  const originalEmit = socket.emit.bind(socket);
  socket.emit = (event, ...args) => {
    if (event === 'terminal:data' && args[0]?.data) {
      appendHistory(socket.id, args[0].data);
    }
    return originalEmit(event, ...args);
  };

  socket.on('terminal:run', ({ command }) => {
    if (!command) return;
    runCommand(socket, command);
  });

  socket.on('terminal:run-module', ({ moduleId }) => {
    const mod = getModule(moduleId);
    if (!mod) {
      socket.emit('terminal:data', { pid: 0, data: `[!] Module not found: ${moduleId}\r\n` });
      return;
    }
    runModule(socket, mod);
  });

  socket.on('terminal:kill', ({ pid }) => {
    killProcess(pid);
  });

  socket.on('terminal:kill-module', ({ moduleId }) => {
    const process = getActiveProcesses().find(item => item.moduleId === moduleId);
    if (process) killProcess(process.pid);
  });

  socket.on('ai:message', async (payload = {}) => {
    if (busySockets.has(socket.id)) return;
    busySockets.add(socket.id);
    try {
      await chat({
        ...payload,
        socket,
        terminalHistory: terminalHistory.get(socket.id) || [],
        runCommandCapture
      });
    } finally {
      busySockets.delete(socket.id);
    }
  });

  socket.on('ai:approval-response', ({ id, allowed } = {}) => {
    resolveApproval(socket.id, id, allowed);
  });

  socket.on('disconnect', () => {
    console.log(`[-] Client disconnected: ${socket.id}`);
    terminalHistory.delete(socket.id);
    cancelApprovals(socket.id);
    busySockets.delete(socket.id);
  });
});

app.get('*', (_req, res) => {
  res.sendFile(path.join(clientDist, 'index.html'));
});

const PORT = parseInt(process.env.PORT || '3000', 10);
const HOST = process.env.HOST || '127.0.0.1';

server.listen(PORT, HOST, () => {
  console.log(`
  ╔══════════════════════════════════════════╗
  ║           NAC HUNTER v1.2                ║
  ║──────────────────────────────────────────║
  ║  http://${HOST}:${PORT}                      ║
  ║  Ready for network security testing      ║
  ╚══════════════════════════════════════════╝
  `);
});
