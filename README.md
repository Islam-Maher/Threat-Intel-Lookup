# 🎯 Threat Intel Lookup

<div align="center">

![React](https://img.shields.io/badge/React-18+-61DAFB?style=for-the-badge&logo=react&logoColor=black)
![JavaScript](https://img.shields.io/badge/JavaScript-ES2022-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black)
![No API Key](https://img.shields.io/badge/API%20Key-Not%20Required-brightgreen?style=for-the-badge)
![Privacy](https://img.shields.io/badge/Privacy-No%20Tracking-blueviolet?style=for-the-badge)

> **A browser-based threat intelligence dashboard for SOC analysts. Instantly look up IPs, domains, and file hashes against 128,000+ threat indicators — no API keys, no tracking, no backend.**

</div>

---

## 📖 What is this tool?

**Threat Intel Lookup** is a React-based single-page application designed for security analysts, threat hunters, and incident responders. You paste an indicator — an IP address, domain, or file hash — and the tool checks it against multiple aggregated threat feeds and simulates enriched intelligence cards from industry-standard sources like VirusTotal, Cisco Talos, AbuseIPDB, Shodan, and more.

Everything runs in the browser. No server. No account. No data leaves your machine.

---

## ✨ Features

| Feature | Description |
|---|---|
| 🔍 **IOC Lookup** | Auto-detects and scans IPs, domains (MD5/SHA-1/SHA-256), and file hashes |
| 🛡 **Multi-Source Intel Cards** | Simulated enrichment from VirusTotal, URLScan, Talos, AbuseIPDB, Shodan, Hybrid Analysis, ANY.RUN, MetaDefender, MalwareBazaar |
| 🔗 **Direct Source Links** | Every card links out to the real tool for live verification |
| ✂️ **Defang / Refang** | Convert between safe `evil[.]com` and live `evil.com` format instantly |
| #️⃣ **Hash Calculator** | Compute MD5, SHA-1, SHA-256 in-browser for any text string or uploaded file |
| 🌐 **Live Feed Checking** | Pulls 128,000+ real indicators from GitHub threat feeds (once per session, cached) |
| 🎨 **Dark SOC UI** | Terminal-aesthetic dark interface with color-coded threat severity |
| 🔒 **100% Private** | All hashing via browser SubtleCrypto API — nothing is ever uploaded |

---

## 🖼️ Interface Preview

```
┌───────────────────────────────────────────────────────────────────┐
│  🎯  THREAT INTEL LOOKUP                        v18 · SOC Toolkit │
├───────────────────────────────────────────────────────────────────┤
│                                                                   │
│  [ 192.168.1.105 / evil-domain.com / d41d8cd98f00b204... ]  SCAN  │
│                                                                   │
│  ┌─ TOOLS ──────────────────────────────────────────────────────┐ │
│  │  ✂️ DEFANG / REFANG   |   #️⃣ HASH CALCULATOR                │ │
│  └──────────────────────────────────────────────────────────────┘ │
│                                                                   │
│  ● MALICIOUS   192.168.1.105   [IP ADDRESS]                       │
│                                                                   │
│  ┌─ 🛡 VirusTotal ──┐  ┌─ 🚨 AbuseIPDB ──┐  ┌─ ⚡ Talos ──┐      │
│  │  Detected: 42/72 │  │  Score: 87/100  │  │  Rep: Poor  │       │
│  │  Tags: c2,botnet │  │  Reports: 143   │  │  BLists: 5  │       │
│  └──────────────────┘  └─────────────────┘  └─────────────┘       │
│  ┌─ 🔍 Shodan ─────────────────────────────────────────────┐     │
│  │  Ports: 22/SSH  3389/RDP  4444/C2                       │      │
│  │  CVEs: CVE-2021-4428  CVE-2022-1337                     │      │
│  └─────────────────────────────────────────────────────────┘      │
└───────────────────────────────────────────────────────────────────┘
```

---

## 🚀 Installation — Step by Step

### Step 1 — Install Node.js and npm

Node.js comes bundled with npm. Download and install it from the official site:

**Windows / macOS:**
👉 https://nodejs.org/en/download — download the **LTS** version

**Linux (Ubuntu/Debian):**
```bash
sudo apt update
sudo apt install nodejs npm -y
```

Verify installation:
```bash
node -v    # should print v18.x.x or higher
npm -v     # should print 9.x.x or higher
```

---

### Step 2 — Create a new React project

```bash
npx create-react-app threat-intel
cd threat-intel
```

> This sets up a full React project with a `src/` folder, dev server, and build pipeline.

---

### Step 3 — Place the component file

Copy `threat-intel-v18.jsx` into your project's `src/` folder:

```
threat-intel/
├── public/
├── src/
│   ├── App.js
│   ├── index.js
│   └── threat-intel-v18.jsx   ← place it here
└── package.json
```

---

### Step 4 — Wire it into App.js

Open `src/App.js` and replace its contents with:

```jsx
import ThreatIntel from './threat-intel-v18';

function App() {
  return <ThreatIntel />;
}

export default App;
```

---

### Step 5 — Start the development server

```bash
npm start
```

Your browser will open automatically at **http://localhost:3000** 🎉

---

### Step 6 — Build for production (optional)

```bash
npm run build
```

This creates an optimized static build in the `build/` folder that you can deploy to any web host (Netlify, Vercel, GitHub Pages, Nginx, etc.).

---

## 🔧 Troubleshooting

### ❌ `npm : File ... cannot be loaded because running scripts is disabled`

This happens on Windows when PowerShell blocks script execution. Run this in PowerShell **as Administrator**:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

Then retry `npm start`.

---

### ❌ `'react-scripts' is not recognized as an internal or external command`

Dependencies weren't installed. Run:

```bash
npm install
```

---

### ❌ `Error: EACCES: permission denied` (Linux/macOS)

Fix npm permissions or use a version manager:

```bash
# Option A — fix ownership
sudo chown -R $(whoami) ~/.npm

# Option B — use nvm (recommended)
curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.39.7/install.sh | bash
nvm install --lts
nvm use --lts
```

---

### ❌ `SyntaxError: Cannot use import statement outside a module`

Make sure your file is named `.jsx` (not `.js`) and that you're using `create-react-app` or a configured bundler like Vite.

---

### ❌ Port 3000 already in use

```bash
# Linux/macOS — kill the process on port 3000
kill -9 $(lsof -ti:3000)

# Windows PowerShell
netstat -ano | findstr :3000
taskkill /PID <PID_NUMBER> /F
```

Or start on a different port:

```bash
PORT=3001 npm start          # Linux/macOS
set PORT=3001 && npm start   # Windows CMD
$env:PORT=3001; npm start    # Windows PowerShell
```

---

### ❌ Threat feed not loading / blank results

The tool fetches live feeds from GitHub on first use. If you're behind a firewall or corporate proxy, the fetch may be blocked. Try:

```bash
# Check if you can reach the feed host
curl https://raw.githubusercontent.com/romainmarcoux/malicious-domains/main/full-domains-aa.txt
```

If it fails, configure your proxy settings or use a VPN.

---

## 🧠 How It Works

```
User Input
    │
    ▼
Auto-detect type ──── IP  →  checks malicious-ip feed
    │                ─── Domain  →  checks malicious-domains feed (3 parts)
    │                ─── Hash  →  checks malicious-hash feed (2 parts)
    │
    ▼
Feed lookup (GitHub raw, cached in memory per session)
    │
    ├── FOUND  →  MALICIOUS verdict
    └── NOT FOUND  →  CLEAN verdict
         │
         ▼
    Build enrichment cards
    (VirusTotal · AbuseIPDB · Talos · Shodan · URLScan · etc.)
         │
         ▼
    Render result with direct links to live sources
```

- **Domain matching** supports full domain, root domain, and subdomain wildcard matching
- **Feed caching** — each feed URL is loaded once per browser session and reused
- **Hashing** — MD5 (pure JS, RFC 1321), SHA-1, SHA-256 via browser SubtleCrypto API
- **Defang/Refang** — handles `[.]`, `(.)`, `[dot]`, `[at]`, `hxxp`, `[://]` formats

---

## 📦 Supported Indicator Types

| Type | Examples | Feeds Checked |
|---|---|---|
| **IPv4 Address** | `185.220.101.45`, `8.8.8.8` | malicious-ip |
| **Domain** | `evil.com`, `sub.malware.net` | malicious-domains (3 feeds) |
| **MD5 Hash** | `d41d8cd98f00b204e9800998ecf8427e` | malicious-hash (2 feeds) |
| **SHA-1 Hash** | `da39a3ee5e6b4b0d3255bfef95601890afd80709` | malicious-hash (2 feeds) |
| **SHA-256 Hash** | `e3b0c44298fc1c149afb...` | malicious-hash (2 feeds) |

---

## 🔗 Intelligence Sources

| Source | Type | Used For |
|---|---|---|
| 🛡 VirusTotal | Multi-engine AV scanner | IP · Domain · Hash |
| 🔬 URLScan.io | URL & page scanner | Domain |
| ⚡ Cisco Talos | Reputation intelligence | IP · Domain |
| 🔒 Google Safe Browsing | Phishing/malware detection | Domain |
| ⭕ URLVoid | Blacklist aggregator | Domain |
| 🚨 AbuseIPDB | IP abuse reports | IP |
| 🔍 Shodan | Internet-facing host scanner | IP |
| 🧪 Hybrid Analysis | Behavioral sandbox | Hash |
| ⚙ ANY.RUN | Interactive sandbox + MITRE ATT&CK | Hash |
| ☁ MetaDefender | Multi-engine file scanner | Hash |
| 🦠 MalwareBazaar | Malware sample repository | Hash |

---

## 📁 File Structure

```
threat-intel/
├── public/
│   └── index.html
├── src/
│   ├── App.js                    ← entry point (edit this)
│   ├── index.js
│   └── threat-intel-v18.jsx     ← main component (do not edit)
├── package.json
└── README.md
```

---

## 📄 License

MIT License — free to use, modify, and deploy.

---

<div align="center">

**Threat Intel Lookup v18 · SOC Toolkit**

*Built for defenders. No keys. No tracking. Just answers.*

</div>
