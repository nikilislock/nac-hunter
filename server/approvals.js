import { randomUUID } from 'node:crypto';

const pending = new Map();

export function normalizePermissionMode(mode) {
  return mode === 'allow_all' || mode === 'chat_only' ? mode : 'ask';
}

export function requestApproval(socket, mode, name, args) {
  const selected = normalizePermissionMode(mode);
  if (selected === 'allow_all') return Promise.resolve(true);
  if (selected === 'chat_only') return Promise.resolve(false);

  return new Promise(resolve => {
    const id = randomUUID();
    const timer = setTimeout(() => finish(false), 120000);
    function finish(allowed) {
      clearTimeout(timer);
      pending.delete(id);
      resolve(Boolean(allowed));
    }
    pending.set(id, { socketId: socket.id, finish });
    socket.emit('ai:approval-request', { id, name, args });
  });
}

export function resolveApproval(socketId, id, allowed) {
  const request = pending.get(id);
  if (!request || request.socketId !== socketId) return false;
  request.finish(allowed === true);
  return true;
}

export function cancelApprovals(socketId) {
  for (const request of pending.values()) {
    if (request.socketId === socketId) request.finish(false);
  }
}
