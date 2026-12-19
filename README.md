# NAC Hunter

Web-based Network Access Control (NAC) penetration testing platform with real-time terminal, agentic AI assistant, and a modular test framework.

> **Turkce / Turkish:** NAC (Ag Erisim Kontrolu) penetrasyon test platformu. Gercek zamanli terminal, otonom yapay zeka asistani ve moduler test altyapisi.

---

## Features / Ozellikler

- **Real-time Terminal** — Execute tests and see output live via WebSocket (xterm.js)
- **Modular Test Framework** — 13 pre-built NAC bypass test modules (Layer 2, Recon, Exploitation)
- **Agentic AI Assistant** — OpenRouter by default, with per-action approval, automatic execution, and chat-only modes
- **Long conversations** — Full chats and command output remain on disk; the AI can search and reopen older details when needed
- **Multiple API keys** — Up to eight keys with rotation, invalid-key skipping, and retry after rate limits
- **Readable output** — Markdown chat, code blocks, command previews, and full saved output viewer
- **Local Web UI** — Browser interface binds to localhost by default
- **Extensible** — Add new test modules with a simple JSON + script pattern
- **Bilingual** — Turkish (default) and English interface via i18n system

### AI Capabilities

The AI assistant is not just a chatbot — it's an autonomous agent that can:
- **Run commands** directly on the terminal
- **Write and execute exploit scripts** (Python, PowerShell)
- **Research CVEs** via NVD API
- **Fetch web pages** for vulnerability research
- **Chain operations**: scan → identify CVEs → write exploit → execute → analyze → report

### Test Modules / Test Modulleri

| # | Module | Category | Risk |
|---|--------|----------|------|
| 1 | MAC Spoof Test | Layer 2 | Low |
| 2 | Active Network Probe (DHCP/ARP/EAPOL) | Recon | Medium |
| 3 | Static IP Assignment | Layer 2 | Low |
| 4 | CDP/LLDP Deep Probe | Recon | Low |
| 5 | Rogue IPv6 Router Advertisement | Exploit | High |
| 6 | SMB/RDP Reconnaissance | Recon | Low |
| 7 | Management Surface Scan | Recon | Low |
| 8 | CVE Surface Scan (Smart Install, Dropbear) | Exploit | Medium |
| 9 | SNMP/LLMNR/mDNS Recon | Recon | Medium |
| 10 | Responder Lite (LLMNR/NBT-NS spoof) | Exploit | High |
| 11 | Responder Full (NTLMv2 hash capture) | Exploit | High |
| 12 | ARP Cache Poisoning (DAI test) | Exploit | High |
| 13 | SNMP Write Test | Exploit | High |

---

## Prerequisites / Gereksinimler

- **Node.js** 20.19+, 22.12+, or 24+ and **Python** 3.8+ (the launcher can install or upgrade Node.js with winget)
- **Scapy** (installed automatically in a local Python virtual environment)
- **Npcap** driver (the launcher downloads the official installer and opens it when missing)
- **Windows 10/11** — PowerShell 5.1+ (test scripts use Windows-specific commands)
- **Administrator privileges** — most test modules require elevated permissions

---

## Quick Start / Hizli Baslangic

On Windows, double-click `start.cmd` or run `powershell -ExecutionPolicy Bypass -File .\start.ps1` from the repository directory. The launcher checks Node.js and Python, installs missing versions with winget, creates a Python virtual environment, installs Scapy and Node dependencies, builds the UI, starts the server, and opens `http://127.0.0.1:3000`. If Npcap is missing, its official interactive installer opens and may request administrator approval.

The first run creates `.env` from `.env.example`. Add `OPENROUTER_API_KEY` there or enter keys in Settings if you want the AI assistant. Terminal and test modules work without it. Press Ctrl+C in the launcher window to stop the server.

Module scripts contain example target addresses. Review and configure each module for your authorized test network before running it. The MAC spoofing module requires an explicit test MAC.

To install manually, run `npm run setup`, create a Python virtual environment and install `requirements.txt`, then run `npm start`. The server uses `NAC_PYTHON` for Python modules when set.

---

## Architecture / Mimari

```
nac-hunter/
├── server/                 # Express + Socket.IO backend
│   ├── index.js            # HTTP server + WebSocket
│   ├── terminal.js         # PowerShell/Python process manager
│   ├── ai.js               # AI provider integration (agentic)
│   └── modules.js          # Test module loader
├── client/                 # React + Vite frontend
│   ├── src/
│   │   ├── components/
│   │   │   ├── Sidebar.jsx     # Test module list
│   │   │   ├── Terminal.jsx    # xterm.js terminal
│   │   │   ├── AIChat.jsx      # AI chat panel
│   │   │   └── Settings.jsx    # Configuration modal
│   │   ├── i18n.js         # Internationalization (EN/TR)
│   │   ├── App.jsx         # Main 3-panel layout
│   │   └── socket.js       # Socket.IO client
│   └── vite.config.js
└── modules/                # Test scripts + config
    ├── modules.json        # Module definitions
    └── *.py / *.ps1        # Test scripts
```

### UI Layout

```
+------------------+----------------------------+------------------+
|   TEST MODULES   |      TERMINAL OUTPUT       |    AI CHAT       |
|   (sidebar)      |      (xterm.js)            |    (panel)       |
+------------------+----------------------------+------------------+
|                      STATUS BAR                                  |
+------------------------------------------------------------------+
```

---

## Adding New Modules / Yeni Modul Ekleme

1. Write your test script (`.py` or `.ps1`) and place it in `modules/`
2. Add an entry to `modules/modules.json`:

```json
{
  "id": "my-new-test",
  "name": "My New Test",
  "nametr": "Yeni Testim",
  "description": "What this test does",
  "descriptiontr": "Bu testin aciklamasi",
  "category": "recon",
  "script": "my_new_test.py",
  "type": "python",
  "risk": "medium",
  "requiresAdmin": true,
  "tags": ["keyword1", "keyword2"]
}
```

3. Restart the server — the module appears in the sidebar automatically.

---

## AI Configuration / Yapay Zeka Ayarlari

The AI assistant uses **OpenRouter** by default. To enable it:

1. Create an API key at [OpenRouter](https://openrouter.ai/keys)
2. Add it to your `.env` file or enter it in the Settings panel
3. Choose a model in Settings. The default is `nvidia/nemotron-3-ultra-550b-a55b:free`.
4. Choose a permission mode: **Ask before** (default), **Allow all**, or **Chat only**. The setting controls AI tools; commands you enter directly in the terminal run when submitted.

Settings also supports other OpenAI-compatible providers. Provider keys are stored separately in the browser. OpenRouter model availability and pricing can change; check the [model catalog](https://openrouter.ai/models) before selecting a paid model.

Full conversations are saved under `%LOCALAPPDATA%\NacHunter\conversations`; command output is saved under `%LOCALAPPDATA%\NacHunter\outputs` (up to 20 MB per output). The AI sends a bounded recent context to Groq, can retrieve older messages or output by ID, and continues automatically if one answer reaches the model's output limit. The UI can reopen or delete conversations. Keys entered in Settings are kept in this browser's local storage; `.env` remains an option for a server key.

The app rotates configured keys, skips invalid keys, and waits and retries on rate limits. Adding keys does not bypass a provider's account or model limits. Long or frequent requests can still require a pause.

---

## Security Warning / Guvenlik Uyarisi

> **This tool is designed for authorized penetration testing on networks you own or have explicit permission to test.**
>
> **Bu arac, yalnizca sahip oldugunuz veya test izniniz olan aglarda kullanilmak uzere tasarlanmistir.**

- Never use on production networks without authorization
- Keep the web UI on localhost: it can execute commands and has no authentication. Do not expose it to a network or the internet.
- Test scripts write results locally. Keep the AI assistant disabled when handling confidential test data unless you are authorized to share it with the selected AI provider.
- When you use the AI assistant, the selected provider receives a bounded recent chat context (up to 5,000 characters), up to 900 characters of recent terminal output, and shortened tool results (up to 1,800 characters each). If the AI calls its local history or output tools, the requested saved text is sent to that provider. Research tools may also send queries and requested URLs to their external services.
- Settings keys are stored in browser local storage. Protect your Windows account and browser profile, and avoid using a shared browser profile for private keys.

---

## License

MIT
