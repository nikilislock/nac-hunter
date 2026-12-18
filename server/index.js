import 'dotenv/config';
import express from 'express';
import { createServer } from 'http';
import { Server } from 'socket.io';
import cors from 'cors';
import path from 'path';
import { fileURLToPath } from 'url';
import { getModules, getModule } from './modules.js';
import { runCommand, runModule, killProcess, getActiveProcesses, runCommandCapture } from './terminal.js';
import { chat, clearHistory } from './ai.js';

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
app.use(express.json());

const clientDist = path.join(__dirname, '..', 'client', 'dist');
app.use(express.static(clientDist));

app.get('/api/modules', (_req, res) => {
  res.json({ modules: getModules() });
});

app.get('/api/status', (_req, res) => {
  res.json({ activeProcesses: getActiveProcesses() });
});

const terminalHistory = new Map();
const MAX_HISTORY_LINES = 100;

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

  socket.on('ai:message', ({ content, apiKey, model }) => {
    const history = terminalHistory.get(socket.id) || [];
    chat(socket, content, apiKey, model, history, runCommandCapture);
  });

  socket.on('ai:clear', () => {
    clearHistory(socket.id);
  });

  socket.on('disconnect', () => {
    console.log(`[-] Client disconnected: ${socket.id}`);
    terminalHistory.delete(socket.id);
    clearHistory(socket.id);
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
  ║           NAC HUNTER v1.0                ║
  ║──────────────────────────────────────────║
  ║  http://${HOST}:${PORT}                      ║
  ║  Ready for network security testing      ║
  ╚══════════════════════════════════════════╝
  `);
});
