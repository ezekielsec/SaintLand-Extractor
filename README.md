# Saintland Extractor

An async, web-UI-driven crawler that scans a list of domains (that you own or are authorized to test) for leaked LLM-provider API keys. Built with `aiohttp` and a real-time WebSocket dashboard.

---

<img width="1920" height="1080" alt="after" src="https://github.com/user-attachments/assets/1c11f435-1f9c-4e02-bd22-c34afd79bddb" />


*Screenshot of the dashboard showing results and log panels.*

---

## What it does

- Crawls each domain in your list (HTTPS → HTTP fallback) with configurable depth.
- Follows same-domain links and scans inline `<script>` tags and external JS files.
- Applies regex + entropy + context filters to detect leaked API keys across 8 provider groups.
- Streams findings, per-domain status, and progress to a live browser dashboard over WebSockets.
- Respects HTTP 429 (marks domain *rate limited* and stops crawling it).

## Detected key types

| Group | Keys detected |
|---|---|
| **AWS Bedrock** | Access key IDs (`AKIA…`), Bedrock API keys (`ABSK…`), short-lived Bedrock tokens |
| **Anthropic Claude** | `sk-ant-api0…`, `sk-ant-admin01-…`, OAuth tokens (`sk-ant-oat01-…`) |
| **OpenAI GPT** | Project / service-account / admin keys (`sk-proj-…`, `sk-svcacct-…`, `sk-admin-…`) and legacy `sk-…T3BlbkFJ…` keys |
| **Azure OpenAI** | 32-char hex keys near Azure/OpenAI context words (`api_key`, `openai.azure.com`, etc.), noise-filtered |
| **Google Gemini / Vertex** | `AIza…` keys |
| **OpenRouter** | `sk-or-v1-…` |
| **Opencode** | `oc_sk_…` (native), legacy 64-char `sk-…` |
| **MiniMax / Azure GPT** | `sk-cp-…`, `sk-api-…` |

**Filters applied:**

- Shannon entropy check (rejects low-entropy placeholders)
- Example-key blacklist (`AKIAIOSFODNN7EXAMPLE`, etc.)
- Azure hex-32 keys require Azure/OpenAI context within ±80 chars and no noise keywords (`md5`, `etag`, `hash`, `uuid`, etc.) within ±40 chars

## Requirements

- Python **3.10+**
- [`aiohttp`](https://docs.aiohttp.org/) (only dependency)

```bash
pip install aiohttp
```

## Installation

```bash
git clone https://github.com/<you>/saintland-extractor.git
cd saintland-extractor
pip install aiohttp
```

## Usage

Create a `domains.txt` with one domain or URL per line:

```text
# domains.txt
example.com
https://www.example.org
mysite.io:8443
```

Run:

```bash
python3 se.py -d domains.txt
```

The web dashboard opens automatically at **http://127.0.0.1:8765**.

### CLI flags

| Flag | Default | Description |
|---|---|---|
| `-d`, `--domains` | *(required)* | File with one domain/URL per line |
| `-rs`, `--rps` | `1.0` | Requests per second per domain |
| `--concurrency` | `10` | Domains crawled in parallel |
| `--max-pages` | `5000` | Page cap per domain |
| `--domain-timeout` | `1800` | Seconds before a domain is abandoned |
| `--depth` | `4` | Link-follow depth |
| `--host` | `127.0.0.1` | Bind host |
| `--port` | `8765` | Bind port |
| `--no-open` | off | Don't auto-open the browser |

### Dashboard controls

All settings can be changed live in the left panel:

- **Requests / second** – per-domain rate limit
- **Concurrency** – parallel domains
- **Max pages / domain**
- **Domain timeout (s)**
- **API key types** – toggle provider groups on/off

Click **Apply & Run** to restart the crawl with new settings. The right panel streams status changes (`active`, `completed`, `unreachable`, `rate limited`) and the middle panel streams found keys with source URL.

## How it works

```text
domains.txt
    │
    ▼
asyncio.gather  ──►  crawl_domain()   (one task per domain, semaphore-bounded)
                        │
                        ├─ fetch → LinkExtractor (HTMLParser)
                        ├─ scan_content() ─► regex + entropy + context filters
                        ├─ scan_azure_context() ─► context-aware hex-32 check
                        ├─ enqueue same-domain links (BFS, depth-limited)
                        └─ broadcast results/status over WebSocket
```

- **Per-domain limiter** (`RateLimiter`) spaces requests evenly.
- **Binary extensions** (images, archives, fonts, docs) are skipped.
- **Response size** is capped at 5 MB per fetch.
- **429** responses throw `DomainRateLimited` → the whole domain stops.
- **Deduplication** keyed on `(domain, provider, key)`.
- **WebSocket** (`/ws`) pushes `snapshot`, `result`, `status`, `running`, `reset` events.

## Project layout

| Path / Symbol | Role |
|---|---|
| `PATTERNS` | Regex table with optional capture group |
| `PROVIDER_GROUPS` | UI grouping of provider keys |
| `AppState` | Shared state, WebSocket broadcast, result/log store |
| `crawl_domain` | Per-domain BFS crawler |
| `scan_content` / `scan_azure_context` | Key detection passes |
| `LinkExtractor` | Extracts `<a href>` and `<script src>` |
| `RateLimiter` | Per-domain request pacing |
| HTTP handlers | `/` (UI), `/ws` (stream), `/apply` (config) |
| `HTML_PAGE` | Embedded dashboard (HTML/CSS/JS) |

## Legal & ethical use

This tool is intended **only** for scanning assets you own or have **explicit written permission** to test — for example, your own infrastructure, clients under a signed engagement, or a bug-bounty scope that lists the domain. Unauthorized scanning of third-party systems is illegal in most jurisdictions and violates most providers' terms of service.

- Do **not** use keys you find to access any account or service you don't own.
- If you find a leaked key on a system you do not own, **report it responsibly** to that vendor's security contact.
- You are responsible for complying with all applicable laws (CFAA, Computer Misuse Act, GDPR, etc.) and with the target's terms of service.

## Limitations

- Regex-based detection will miss non-standard key formats and may flag false positives; always verify manually.
- No JS execution — only static text and linked JS files are scanned.
- Client-side rendered content (SPA data fetched at runtime) is not discovered.
- 5 MB response cap and binary-extension skip can miss large or embedded assets.

## License

Add your license here (e.g., MIT).
