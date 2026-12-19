import { spawn, execSync } from 'child_process';
import path from 'path';
import iconv from 'iconv-lite';

const activeProcesses = new Map();
const pythonExecutable = process.env.NAC_PYTHON || 'python';

const oemCodepage = (() => {
  try {
    const out = execSync('chcp', { encoding: 'ascii' });
    const cp = out.match(/:\s*(\d+)/)?.[1];
    return cp ? `cp${cp}` : 'cp857';
  } catch { return 'cp857'; }
})();

function decodeOutput(buffer) {
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(buffer);
    return text;
  } catch {
    return iconv.decode(buffer, oemCodepage);
  }
}

const PS_UTF8 = 'chcp 65001 | Out-Null; $OutputEncoding = [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; ';

export function runCommand(socket, command) {
  const proc = spawn('powershell.exe', [
    '-NoProfile', '-NonInteractive', '-Command', PS_UTF8 + command
  ], {
    env: { ...process.env, PYTHONIOENCODING: 'utf-8' },
    windowsHide: true
  });

  const pid = proc.pid;
  const entry = { pid, command, startTime: Date.now(), process: proc };
  activeProcesses.set(pid, entry);

  socket.emit('terminal:started', { pid, command });
  socket.emit('terminal:data', { pid, data: `PS> ${command}\r\n` });

  proc.stdout.on('data', (data) => {
    socket.emit('terminal:data', { pid, data: decodeOutput(data) });
  });

  proc.stderr.on('data', (data) => {
    socket.emit('terminal:data', { pid, data: decodeOutput(data) });
  });

  proc.on('close', (code) => {
    activeProcesses.delete(pid);
    socket.emit('terminal:data', { pid, data: `\r\n[Process exited with code ${code}]\r\n` });
    socket.emit('terminal:exited', { pid, code });
  });

  proc.on('error', (err) => {
    activeProcesses.delete(pid);
    socket.emit('terminal:data', { pid, data: `\r\n[Error: ${err.message}]\r\n` });
    socket.emit('terminal:exited', { pid, code: -1 });
  });

  return pid;
}

export function runModule(socket, moduleDef) {
  const scriptPath = moduleDef.scriptPath;
  const scriptType = moduleDef.type || (scriptPath.endsWith('.ps1') ? 'powershell' : 'python');

  let proc;
  let displayCommand;

  if (scriptType === 'powershell') {
    displayCommand = `powershell -ExecutionPolicy Bypass -File "${scriptPath}"`;
    proc = spawn('powershell.exe', [
      '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command',
      PS_UTF8 + `& '${scriptPath.replace(/'/g, "''")}'`
    ], {
      env: { ...process.env },
      windowsHide: true
    });
  } else {
    displayCommand = `python "${scriptPath}"`;
    proc = spawn(pythonExecutable, [scriptPath], {
      env: { ...process.env, PYTHONIOENCODING: 'utf-8' },
      windowsHide: true
    });
  }

  const pid = proc.pid;
  const entry = { pid, command: displayCommand, module: moduleDef.id, startTime: Date.now(), process: proc };
  activeProcesses.set(pid, entry);

  socket.emit('terminal:started', { pid, command: displayCommand, moduleId: moduleDef.id });
  socket.emit('terminal:data', { pid, data: `[*] Running module: ${moduleDef.name}\r\n` });
  socket.emit('terminal:data', { pid, data: `[*] ${displayCommand}\r\n\r\n` });

  proc.stdout.on('data', (data) => {
    socket.emit('terminal:data', { pid, data: decodeOutput(data) });
  });

  proc.stderr.on('data', (data) => {
    socket.emit('terminal:data', { pid, data: decodeOutput(data) });
  });

  proc.on('close', (code) => {
    activeProcesses.delete(pid);
    socket.emit('terminal:data', { pid, data: `\r\n[Module "${moduleDef.name}" exited with code ${code}]\r\n` });
    socket.emit('terminal:exited', { pid, code, moduleId: moduleDef.id });
  });

  proc.on('error', (err) => {
    activeProcesses.delete(pid);
    socket.emit('terminal:data', { pid, data: `\r\n[Error: ${err.message}]\r\n` });
    socket.emit('terminal:exited', { pid, code: -1, moduleId: moduleDef.id });
  });

  return pid;
}

export function killProcess(pid) {
  const entry = activeProcesses.get(pid);
  if (!entry) return false;
  try {
    spawn('taskkill', ['/pid', String(pid), '/t', '/f'], { windowsHide: true });
    activeProcesses.delete(pid);
    return true;
  } catch {
    return false;
  }
}

export function getActiveProcesses() {
  return Array.from(activeProcesses.values()).map(({ pid, command, module: mod, startTime }) => ({
    pid, command, moduleId: mod || null, startTime, elapsed: Date.now() - startTime
  }));
}

export function runCommandCapture(socket, command, { timeout = 120000, type = 'command', onData } = {}) {
  return new Promise((resolve) => {
    let output = '';
    const record = (text) => {
      if (output.length < 15000) output += text.slice(0, 15000 - output.length);
      onData?.(text);
    };
    let proc;

    if (type === 'command') {
      proc = spawn('powershell.exe', [
        '-NoProfile', '-NonInteractive', '-Command', PS_UTF8 + command
      ], { env: { ...process.env, PYTHONIOENCODING: 'utf-8' }, windowsHide: true });
    } else if (type === 'python-file') {
      proc = spawn(pythonExecutable, ['-u', command], {
        env: { ...process.env, PYTHONIOENCODING: 'utf-8' }, windowsHide: true
      });
    } else if (type === 'powershell-file') {
      proc = spawn('powershell.exe', [
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command',
        PS_UTF8 + `& '${command.replace(/'/g, "''")}'`
      ], { env: { ...process.env }, windowsHide: true });
    }

    const pid = proc.pid;
    activeProcesses.set(pid, { pid, command, startTime: Date.now(), process: proc });

    socket.emit('terminal:started', { pid, command: `[AI] ${type === 'command' ? command : path.basename(command)}` });
    socket.emit('terminal:data', { pid, data: `\x1b[35m[AI]\x1b[0m > ${type === 'command' ? command : path.basename(command)}\r\n` });

    proc.stdout.on('data', (data) => {
      const text = decodeOutput(data);
      record(text);
      socket.emit('terminal:data', { pid, data: text });
    });

    proc.stderr.on('data', (data) => {
      const text = decodeOutput(data);
      record(text);
      socket.emit('terminal:data', { pid, data: text });
    });

    const timer = setTimeout(() => {
      killProcess(pid);
      record('\n[TIMEOUT]\n');
      resolve(output);
    }, timeout);

    proc.on('close', (code) => {
      clearTimeout(timer);
      activeProcesses.delete(pid);
      socket.emit('terminal:data', { pid, data: `\r\n\x1b[35m[AI]\x1b[0m Exited: ${code}\r\n` });
      socket.emit('terminal:exited', { pid, code });
      resolve(output);
    });

    proc.on('error', (err) => {
      clearTimeout(timer);
      activeProcesses.delete(pid);
      record(`\nError: ${err.message}\n`);
      resolve(output);
    });
  });
}
