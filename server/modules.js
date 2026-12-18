import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const modulesDir = path.join(__dirname, '..', 'modules');
const configPath = path.join(modulesDir, 'modules.json');

let modulesList = [];

function loadModules() {
  try {
    const raw = fs.readFileSync(configPath, 'utf-8');
    const config = JSON.parse(raw);
    modulesList = config.modules.map((mod) => {
      const scriptPath = path.resolve(modulesDir, mod.script);
      const exists = fs.existsSync(scriptPath);
      if (!exists) {
        console.warn(`[!] Module script not found: ${mod.script} (${scriptPath})`);
      }
      return { ...mod, scriptPath, available: exists };
    });
    console.log(`[+] Loaded ${modulesList.length} modules (${modulesList.filter(m => m.available).length} available)`);
  } catch (err) {
    console.error(`[!] Failed to load modules config: ${err.message}`);
    modulesList = [];
  }
}

loadModules();

export function getModules() {
  return modulesList.map(({ process: _p, ...rest }) => rest);
}

export function getModule(id) {
  return modulesList.find((m) => m.id === id) || null;
}
