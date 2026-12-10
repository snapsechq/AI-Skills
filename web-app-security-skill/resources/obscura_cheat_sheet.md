# Obscura CLI & CDP Cheat Sheet

**Obscura** is a lightweight, Rust-based headless browser engine (V8 JS + Chrome DevTools Protocol) designed for AI agents and web security testing.

## 1. Global Flags (Place Before or After Subcommand)
- `--port <PORT>` / `-p` — CDP WebSocket port (default: `9222`)
- `--storage-dir <DIR>` — Persistent cookies and `localStorage` directory (e.g. `./session-<runId>/obscura_storage`)
- `--allow-private-network` — Required for `localhost`, `127.0.0.1`, or RFC1918 internal targets (SSRF protection blocks private IPs by default)
- `--stealth` — Enable consistent browser fingerprinting and tracker blocking
- `--proxy <URL>` — Route traffic through HTTP/SOCKS5 proxy (e.g. Burp/mitmproxy at `http://127.0.0.1:8080`)
- `--user-agent <UA>` — Custom User-Agent header
- `--verbose` / `-v` — Debug logging

## 2. Single-URL Inspection (`obscura fetch`)
```bash
# Dump rendered HTML after network settles
obscura fetch <URL> --dump html --wait-until networkidle2

# Dump visible text, all links, or sub-resource assets (NDJSON)
obscura fetch <URL> --dump text
obscura fetch <URL> --dump links
obscura fetch <URL> --dump assets

# Dump cookies (with flags)
obscura fetch <URL> --storage-dir ./session-<runId>/obscura_storage --dump cookies

# Evaluate JavaScript in page context (returns JSON)
obscura fetch <URL> --eval "document.title" --wait-until networkidle2

# Target localhost / internal staging app
obscura --allow-private-network fetch http://localhost:8080 --dump html
```

## 3. Parallel Multi-URL Recon (`obscura scrape`)
```bash
obscura scrape <URL1> <URL2> <URL3> --eval "document.location.href + ' | ' + document.title" --concurrency 10
```

## 4. Interactive Testing & Network Interception (`obscura serve` + CDP)
Start a persistent Obscura CDP server:
```bash
obscura serve --port 9222 --storage-dir ./session-<runId>/obscura_storage --allow-private-network
```
Then connect via **Playwright** (`playwright-core` / `playwright`) or **Puppeteer** at `ws://127.0.0.1:9222` to perform interactive logins, SPA clicks, form submissions, and full HTTP request/response header capture:
```javascript
import { chromium } from 'playwright-core';

const browser = await chromium.connectOverCDP({ endpointURL: 'ws://127.0.0.1:9222' });
const context = browser.contexts()[0] || await browser.newContext();
const page = await context.newPage();

// Capture all API requests and response headers
page.on('request', req => console.log('REQ:', req.method(), req.url()));
page.on('response', res => console.log('RES:', res.status(), res.url(), res.headers()));

await page.goto('https://target.example.com', { waitUntil: 'networkidle' });
// Interact with forms, buttons, and inspect DOM
```
