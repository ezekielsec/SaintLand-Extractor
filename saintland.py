#!/usr/bin/env python3
"""
Saintland Extractor — LLM-provider API-key crawler web app.

Usage:
    python3 hell.py -d domains.txt
"""

import argparse
import asyncio
import json
import math
import re
import sys
import time
import webbrowser
from collections import Counter, deque
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

from aiohttp import (
    web, ClientSession, ClientTimeout, TCPConnector, ClientError,
)

# ---------------------------------------------------------------------------
# Detection patterns (unchanged from CLI version)
# ---------------------------------------------------------------------------
PATTERNS = [
    ("aws_bedrock_access_key",
     re.compile(
         r"\b(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA|ABIA|ACCA)"
         r"[A-Z0-9]{16}\b"),
     None),
    ("aws_bedrock_api_key",
     re.compile(r"\bABSK[A-Za-z0-9+/]{109,}=*"),
     None),
    ("aws_bedrock_short_lived",
     re.compile(r"\bbedrock-api-key-[-A-Za-z0-9+/=._~:]{20,}"),
     None),
    ("anthropic_claude",
     re.compile(r"\bsk-ant-api0\d-[A-Za-z0-9_-]{90,128}AA(?![A-Za-z0-9_-])"),
     None),
    ("anthropic_admin",
     re.compile(r"\bsk-ant-admin01-[A-Za-z0-9_-]{90,128}AA(?![A-Za-z0-9_-])"),
     None),
    ("anthropic_oauth",
     re.compile(r"\bsk-ant-oat01-[A-Za-z0-9_-]{40,}"),
     None),
    ("openai_gpt",
     re.compile(
         r"\bsk-(?:proj|svcacct|admin)-"
         r"(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58})"
         r"T3BlbkFJ"
         r"(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58})"
         r"(?![A-Za-z0-9_-])"),
     None),
    ("openai_legacy",
     re.compile(r"\bsk-[A-Za-z0-9]{20,}T3BlbkFJ[A-Za-z0-9]{20,}"),
     None),
    ("azure_openai",
     re.compile(
         r"(?i)(?:api[_.-]?key|openai[_.-]?key)\s*[:=]\s*[\"']?"
         r"([a-f0-9]{32})(?![A-Za-z0-9_-])"),
     1),
    ("google_gemini_vertex",
     re.compile(r"\bAIza(?:Sy[A-Za-z0-9_-]{33}|[A-Za-z0-9_-]{35})(?![A-Za-z0-9_-])"),
     None),
    ("openrouter_claude",
     re.compile(r"\bsk-or-v1-[a-f0-9]{64}(?![A-Za-z0-9_-])"),
     None),
    ("opencode_native",
     re.compile(r"\boc_sk_[A-Za-z0-9_]{10,}"),
     None),
    ("opencode_legacy",
     re.compile(r"\bsk-[A-Za-z0-9]{64}(?![A-Za-z0-9_-])"),
     None),
    ("minimax_coding_plan",
     re.compile(r"\bsk-cp-[A-Za-z0-9_-]{60,}"),
     None),
    ("minimax_api",
     re.compile(r"\bsk-api-[A-Za-z0-9_-]{20,}"),
     None),
]

PROVIDER_GROUPS = {
    "aws":       {"label": "AWS Bedrock",         "keys": ["aws_bedrock_access_key", "aws_bedrock_api_key", "aws_bedrock_short_lived"]},
    "anthropic": {"label": "Anthropic Claude",    "keys": ["anthropic_claude", "anthropic_admin", "anthropic_oauth"]},
    "openai":    {"label": "OpenAI GPT",          "keys": ["openai_gpt", "openai_legacy"]},
    "azure":     {"label": "Azure OpenAI",        "keys": ["azure_openai"]},
    "google":    {"label": "Google Gemini / Vertex", "keys": ["google_gemini_vertex"]},
    "openrouter":{"label": "OpenRouter",          "keys": ["openrouter_claude"]},
    "opencode":  {"label": "Opencode",            "keys": ["opencode_native", "opencode_legacy"]},
    "minimax":   {"label": "MiniMax / Azure GPT", "keys": ["minimax_coding_plan", "minimax_api"]},
}
ALL_PROVIDER_KEYS = [k for g in PROVIDER_GROUPS.values() for k in g["keys"]]

AZURE_CONTEXT = re.compile(
    r"(?i)\bazure\b|\baoai\b|\bcognitiveservices\b|"
    r"openai\.azure\.com|ocp-apim-subscription-key"
)
AZURE_HEX32 = re.compile(r"(?<![a-f0-9])([a-f0-9]{32})(?![a-f0-9])")
AZURE_NOISE = re.compile(
    r"(?i)(?:md5|sha1|sha256|sha-?\d|checksum|etag|integrity|"
    r"hash|digest|signature|fingerprint|uuid|guid|"
    r"correlation[_-]?id|request[_-]?id|trace[_-]?id|"
    r"nonce|salt|csrf)"
)
AZURE_CONTEXT_WINDOW = 80
AZURE_NOISE_WINDOW = 40

EXAMPLE_BLACKLIST = {
    "AKIAIOSFODNN7EXAMPLE", "AKIAI44QH8DHBEXAMPLE", "ASIAIOSFODNN7EXAMPLE",
}
BINARY_EXTS = (
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".ico", ".bmp",
    ".pdf", ".zip", ".tar", ".gz", ".rar", ".7z",
    ".mp3", ".mp4", ".avi", ".mov", ".wav", ".ogg",
    ".exe", ".dll", ".so", ".dylib",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
)
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
REQUEST_TIMEOUT = 15


class DomainRateLimited(Exception):
    """Raised on HTTP 429 → stop crawling the entire domain."""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def normalize_domain(raw: str) -> str:
    raw = raw.strip()
    if not raw or raw.startswith("#"):
        return ""
    if "://" not in raw:
        raw = "http://" + raw
    try:
        parsed = urlparse(raw)
        host = parsed.hostname
    except ValueError:
        return ""
    if not host:
        return ""
    try:
        port = parsed.port
    except ValueError:
        port = None
    return f"{host}:{port}" if port else host


def shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def looks_like_real_key(key: str, min_entropy: float = 3.0) -> bool:
    if key in EXAMPLE_BLACKLIST:
        return False
    if re.fullmatch(r"[a-f0-9]{32}", key):
        return shannon_entropy(key) >= 2.5
    if re.fullmatch(r"[A-Za-z0-9+/=_-]+", key):
        return shannon_entropy(key) >= min_entropy
    return True


def same_domain(url: str, domain: str) -> bool:
    try:
        netloc = urlparse(url).netloc.lower()
    except Exception:
        return False
    domain = domain.lower()
    return netloc == domain or netloc.endswith("." + domain)


def has_binary_ext(url: str) -> bool:
    path = urlparse(url).path.lower()
    return any(path.endswith(ext) for ext in BINARY_EXTS)


class LinkExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.scripts = [], []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a":
            href = a.get("href")
            if href and not href.startswith(("javascript:", "mailto:", "#")):
                self.links.append(href)
        elif tag == "script":
            src = a.get("src")
            if src:
                self.scripts.append(src)


class RateLimiter:
    def __init__(self, rps: float):
        self.interval = 1.0 / rps if rps > 0 else 0.0
        self.last = 0.0

    async def wait(self):
        if self.interval == 0:
            return
        loop = asyncio.get_running_loop()
        now = loop.time()
        sleep_for = self.last + self.interval - now
        if sleep_for > 0:
            await asyncio.sleep(sleep_for)
        self.last = loop.time()


# ---------------------------------------------------------------------------
# Application state
# ---------------------------------------------------------------------------
class AppState:
    def __init__(self):
        self.running = False
        self.rps = 1.0
        self.concurrency = 10
        self.max_pages = 5000
        self.domain_timeout = 1800
        self.depth = 4
        self.enabled_providers = set(ALL_PROVIDER_KEYS)
        self.domains = []
        self.results = []       # list of {domain, provider, key, url}
        self.log = []           # list of {domain, status, ts}
        self.domain_status = {}
        self.websockets = set()
        self.crawl_task = None

    async def broadcast(self, msg):
        if not self.websockets:
            return
        data = json.dumps(msg)
        dead = []
        for ws in list(self.websockets):
            try:
                await ws.send_str(data)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.websockets.discard(ws)

    async def set_status(self, domain, status):
        self.domain_status[domain] = status
        entry = {"domain": domain, "status": status, "ts": time.time()}
        self.log.append(entry)
        await self.broadcast({"type": "status", "domain": domain, "status": status})

    async def add_result(self, domain, provider, key, url):
        entry = {"domain": domain, "provider": provider, "key": key, "url": url}
        self.results.append(entry)
        await self.broadcast({"type": "result", "result": entry})

    def snapshot(self):
        return {
            "running": self.running,
            "rps": self.rps,
            "concurrency": self.concurrency,
            "max_pages": self.max_pages,
            "domain_timeout": self.domain_timeout,
            "depth": self.depth,
            "enabled_providers": sorted(self.enabled_providers),
            "provider_groups": PROVIDER_GROUPS,
            "results": self.results,
            "log": self.log,
        }


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------
async def scan_azure_context(state, text, url, domain, seen):
    azure_positions = [m.start() for m in AZURE_CONTEXT.finditer(text)]
    if not azure_positions:
        return
    for match in AZURE_HEX32.finditer(text):
        key = match.group(1)
        pos = match.start()
        if not any(abs(pos - ap) <= AZURE_CONTEXT_WINDOW for ap in azure_positions):
            continue
        w0 = max(0, pos - AZURE_NOISE_WINDOW)
        w1 = min(len(text), pos + len(key) + AZURE_NOISE_WINDOW)
        if AZURE_NOISE.search(text[w0:w1]):
            continue
        if not looks_like_real_key(key):
            continue
        dedup = (domain, "azure_openai", key)
        if dedup in seen:
            continue
        seen.add(dedup)
        await state.add_result(domain, "azure_openai", key, url)


async def scan_content(state, text, url, domain, seen):
    enabled = state.enabled_providers
    for provider, pattern, group_idx in PATTERNS:
        if provider not in enabled:
            continue
        for match in pattern.finditer(text):
            key = match.group(group_idx) if group_idx is not None else match.group(0)
            if not key or not looks_like_real_key(key):
                continue
            if provider == "opencode_legacy" and "T3BlbkFJ" in key:
                continue
            dedup = (domain, provider, key)
            if dedup in seen:
                continue
            seen.add(dedup)
            await state.add_result(domain, provider, key, url)
    if "azure_openai" in enabled:
        await scan_azure_context(state, text, url, domain, seen)


async def fetch_and_scan(state, session, url, domain, limiter, seen):
    await limiter.wait()
    try:
        async with session.get(
            url, timeout=ClientTimeout(total=REQUEST_TIMEOUT),
            allow_redirects=True,
        ) as resp:
            if resp.status == 429:
                raise DomainRateLimited()
            content_type = resp.headers.get("Content-Type", "").lower()
            raw = await resp.content.read(MAX_RESPONSE_BYTES)
            text = raw.decode("utf-8", errors="ignore")

            links, scripts = [], []
            if (not content_type
                    or "html" in content_type
                    or "xml" in content_type
                    or "text/plain" in content_type):
                parser = LinkExtractor()
                try:
                    parser.feed(text)
                except Exception:
                    pass
                links, scripts = parser.links, parser.scripts

            await scan_content(state, text, url, domain, seen)
            return text, links, scripts
    except DomainRateLimited:
        raise
    except (ClientError, asyncio.TimeoutError, OSError):
        return None


async def _process_page(state, result, page_url, domain, current_depth,
                        session, limiter, seen, visited, js_visited, queue):
    if result is None:
        return
    _, links, scripts = result

    for script_src in scripts:
        js_url = urljoin(page_url, script_src)
        if js_url in js_visited:
            continue
        if not same_domain(js_url, domain):
            continue
        if has_binary_ext(js_url):
            continue
        js_visited.add(js_url)
        await fetch_and_scan(state, session, js_url, domain, limiter, seen)

    if current_depth < state.depth:
        for href in links:
            link = urljoin(page_url, href).split("#")[0]
            if link in visited:
                continue
            if not same_domain(link, domain):
                continue
            if has_binary_ext(link):
                continue
            visited.add(link)
            queue.append((link, current_depth + 1))


async def crawl_domain(state, sem, domain):
    async with sem:
        domain = normalize_domain(domain)
        if not domain:
            return

        await state.set_status(domain, "active")

        loop = asyncio.get_running_loop()
        deadline = loop.time() + state.domain_timeout

        seen, visited, js_visited = set(), set(), set()
        limiter = RateLimiter(state.rps)
        page_count = 0

        connector = TCPConnector(limit=20, force_close=True)
        try:
            async with ClientSession(connector=connector) as session:
                queue = deque()
                base_established = False

                for scheme in ("https", "http"):
                    if page_count >= state.max_pages or loop.time() > deadline:
                        break
                    candidate = f"{scheme}://{domain}"
                    page_count += 1
                    result = await fetch_and_scan(
                        state, session, candidate, domain, limiter, seen
                    )
                    if result is not None:
                        visited.add(candidate)
                        await _process_page(
                            state, result, candidate, domain, 0,
                            session, limiter, seen, visited, js_visited, queue,
                        )
                        base_established = True
                        break

                if not base_established:
                    await state.set_status(domain, "unreachable")
                    return

                while queue and page_count < state.max_pages:
                    if loop.time() > deadline:
                        break
                    url, current_depth = queue.popleft()
                    page_count += 1
                    result = await fetch_and_scan(
                        state, session, url, domain, limiter, seen
                    )
                    await _process_page(
                        state, result, url, domain, current_depth,
                        session, limiter, seen, visited, js_visited, queue,
                    )

                await state.set_status(domain, "completed")
        except DomainRateLimited:
            await state.set_status(domain, "rate limited")
        except asyncio.CancelledError:
            raise
        except BaseException as e:
            print(f"[{domain}] unexpected error: {e}", file=sys.stderr)


async def run_scan(state):
    state.running = True
    await state.broadcast({"type": "running", "running": True})
    try:
        sem = asyncio.Semaphore(state.concurrency)
        tasks = [crawl_domain(state, sem, d) for d in state.domains]
        await asyncio.gather(*tasks, return_exceptions=True)
    finally:
        state.running = False
        try:
            await state.broadcast({"type": "running", "running": False})
        except BaseException:
            pass


# ---------------------------------------------------------------------------
# HTTP handlers
# ---------------------------------------------------------------------------
async def index_handler(request):
    return web.Response(text=HTML_PAGE, content_type="text/html")


async def ws_handler(request):
    ws = web.WebSocketResponse(heartbeat=30.0)
    await ws.prepare(request)
    state = request.app["state"]
    state.websockets.add(ws)
    try:
        await ws.send_str(json.dumps({"type": "snapshot", "data": state.snapshot()}))
        async for _ in ws:
            pass
    except Exception:
        pass
    finally:
        state.websockets.discard(ws)
    return ws


async def apply_handler(request):
    state = request.app["state"]
    try:
        data = await request.json()
    except Exception:
        return web.json_response({"error": "invalid json"}, status=400)

    try:
        rps = max(0.1, float(data.get("rps", 1.0)))
        concurrency = max(1, int(data.get("concurrency", 10)))
        max_pages = max(1, int(data.get("max_pages", 5000)))
        domain_timeout = max(30, int(data.get("domain_timeout", 1800)))
        enabled = set(data.get("enabled_providers", []))
    except (ValueError, TypeError) as e:
        return web.json_response({"error": str(e)}, status=400)

    if not enabled:
        return web.json_response({"error": "no providers enabled"}, status=400)

    # Stop any running crawl first
    if state.crawl_task and not state.crawl_task.done():
        state.crawl_task.cancel()
        try:
            await state.crawl_task
        except BaseException:
            pass

    state.rps = rps
    state.concurrency = concurrency
    state.max_pages = max_pages
    state.domain_timeout = domain_timeout
    state.enabled_providers = enabled
    state.results = []
    state.log = []
    state.domain_status = {}

    await state.broadcast({"type": "reset"})
    state.crawl_task = asyncio.create_task(run_scan(state))
    return web.json_response({"ok": True})


# ---------------------------------------------------------------------------
# HTML page (embedded)
# ---------------------------------------------------------------------------
HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Saintland Extractor</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  :root {
    --bg: #0d1117;
    --panel: #161b22;
    --panel-2: #1c2129;
    --border: #30363d;
    --text: #e6edf3;
    --muted: #8b949e;
    --accent: #58a6ff;
    --success: #3fb950;
    --warning: #d29922;
    --error: #f85149;
  }
  html, body { height: 100%; }
  body {
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    display: grid;
    grid-template-rows: 56px 1fr;
    overflow: hidden;
  }
  header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 20px;
    border-bottom: 1px solid var(--border);
    background: var(--panel);
  }
  h1 {
    font-size: 15px;
    font-weight: 600;
    letter-spacing: 0.4px;
    color: var(--text);
  }
  h1 span { color: var(--accent); }
  .status-pill {
    display: flex; align-items: center; gap: 8px;
    font-size: 13px; color: var(--muted);
  }
  .dot {
    width: 8px; height: 8px; border-radius: 50%;
    background: var(--error);
  }
  .dot.running { background: var(--success); animation: pulse 1.5s infinite; }
  @keyframes pulse { 0%,100% { opacity: 1; } 50% { opacity: 0.35; } }
  main {
    display: grid;
    grid-template-columns: 280px minmax(0,1fr) 340px;
    gap: 1px;
    background: var(--border);
    overflow: hidden;
    min-height: 0;
  }
  .panel {
    background: var(--bg);
    display: flex; flex-direction: column;
    overflow: hidden; min-height: 0;
  }
  .panel-header {
    padding: 12px 16px;
    border-bottom: 1px solid var(--border);
    font-size: 11px; font-weight: 600;
    text-transform: uppercase; letter-spacing: 0.6px;
    color: var(--muted);
    background: var(--panel);
    display: flex; justify-content: space-between; align-items: center;
  }
  .panel-body {
    flex: 1;
    overflow-y: auto;
    padding: 16px;
    min-height: 0;
  }
  .field { margin-bottom: 14px; }
  .field label {
    display: block; font-size: 12px; color: var(--muted); margin-bottom: 6px;
  }
  .field input[type="number"] {
    width: 100%;
    background: var(--panel-2);
    border: 1px solid var(--border);
    color: var(--text);
    padding: 8px 10px;
    border-radius: 6px;
    font-size: 13px;
    font-family: inherit;
  }
  .field input[type="number"]:focus {
    outline: none; border-color: var(--accent);
  }
  .divider { height: 1px; background: var(--border); margin: 16px 0; }
  .section-label {
    font-size: 11px; color: var(--muted);
    text-transform: uppercase; letter-spacing: 0.6px;
    margin-bottom: 10px;
  }
  .provider-list { display: flex; flex-direction: column; gap: 9px; }
  .provider-item {
    display: flex; align-items: center; gap: 10px;
    cursor: pointer; font-size: 13px; user-select: none;
  }
  .provider-item input { display: none; }
  .toggle {
    width: 30px; height: 17px;
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-radius: 9px; position: relative;
    transition: background .15s, border-color .15s;
    flex-shrink: 0;
  }
  .toggle::after {
    content: ''; position: absolute;
    top: 1px; left: 1px;
    width: 13px; height: 13px;
    background: var(--muted); border-radius: 50%;
    transition: transform .15s, background .15s;
  }
  .provider-item input:checked + .toggle {
    background: var(--accent); border-color: var(--accent);
  }
  .provider-item input:checked + .toggle::after {
    transform: translateX(13px); background: #fff;
  }
  .btn {
    width: 100%; padding: 10px;
    background: var(--accent); border: none; color: #fff;
    font-size: 13px; font-weight: 600; border-radius: 6px;
    cursor: pointer; font-family: inherit; margin-top: 14px;
    transition: opacity .15s;
  }
  .btn:hover { opacity: .9; }
  .btn:active { transform: translateY(1px); }
  table {
    width: 100%; border-collapse: collapse; font-size: 12px;
    font-family: ui-monospace, 'SF Mono', Consolas, monospace;
    table-layout: fixed;
  }
  th {
    text-align: left; padding: 9px 12px;
    border-bottom: 1px solid var(--border);
    color: var(--muted); font-size: 10px; font-weight: 600;
    text-transform: uppercase; letter-spacing: 0.5px;
    position: sticky; top: 0; background: var(--panel); z-index: 1;
  }
  td {
    padding: 8px 12px; border-bottom: 1px solid var(--border);
    word-break: break-all; overflow-wrap: anywhere;
  }
  tr:hover td { background: var(--panel-2); }
  th:nth-child(1), td:nth-child(1) { width: 14%; }
  th:nth-child(2), td:nth-child(2) { width: 33%; }
  th:nth-child(3), td:nth-child(3) { width: 18%; }
  th:nth-child(4), td:nth-child(4) { width: 35%; color: var(--muted); }
  .provider-tag {
    display: inline-block; padding: 2px 7px;
    border-radius: 4px; font-size: 10px; font-weight: 500;
    background: rgba(88,166,255,.12); color: var(--accent);
    font-family: -apple-system, sans-serif; white-space: nowrap;
  }
  .empty {
    text-align: center; color: var(--muted);
    padding: 40px 20px; font-size: 13px;
  }
  .log-list { display: flex; flex-direction: column; gap: 2px; }
  .log-entry {
    padding: 6px 10px;
    display: flex; justify-content: space-between; align-items: center;
    gap: 8px;
    font-size: 12px;
    font-family: ui-monospace, 'SF Mono', Consolas, monospace;
    border-radius: 4px;
  }
  .log-entry:hover { background: var(--panel-2); }
  .log-domain {
    color: var(--text);
    overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
    min-width: 0; flex: 1;
  }
  .log-status {
    padding: 2px 8px; border-radius: 4px;
    font-size: 9px; font-weight: 700;
    text-transform: uppercase; letter-spacing: 0.5px;
    white-space: nowrap;
  }
  .status-active      { background: rgba(88,166,255,.15);  color: var(--accent); }
  .status-completed   { background: rgba(63,185,80,.15);   color: var(--success); }
  .status-unreachable { background: rgba(139,148,158,.15); color: var(--muted); }
  .status-rate_limited{ background: rgba(210,153,34,.15);  color: var(--warning); }
  .stat-count {
    font-size: 11px; color: var(--muted);
    font-family: ui-monospace, 'SF Mono', Consolas, monospace;
    font-weight: 500; letter-spacing: 0;
    text-transform: none;
  }
  ::-webkit-scrollbar { width: 10px; height: 10px; }
  ::-webkit-scrollbar-track { background: transparent; }
  ::-webkit-scrollbar-thumb { background: var(--border); border-radius: 5px; }
  ::-webkit-scrollbar-thumb:hover { background: #484f58; }
</style>
</head>
<body>
  <header>
    <h1><span>Saintland</span> Extractor</h1>
    <div class="status-pill">
      <span class="dot" id="statusDot"></span>
      <span id="statusText">Idle</span>
    </div>
  </header>
  <main>
    <div class="panel">
      <div class="panel-header">Controls</div>
      <div class="panel-body">
        <div class="field">
          <label for="rps">Requests / second</label>
          <input type="number" id="rps" min="0.1" step="0.1" value="1">
        </div>
        <div class="field">
          <label for="concurrency">Concurrency</label>
          <input type="number" id="concurrency" min="1" value="10">
        </div>
        <div class="field">
          <label for="maxPages">Max pages / domain</label>
          <input type="number" id="maxPages" min="1" value="5000">
        </div>
        <div class="field">
          <label for="domainTimeout">Domain timeout (s)</label>
          <input type="number" id="domainTimeout" min="30" value="1800">
        </div>
        <div class="divider"></div>
        <div class="section-label">API key types</div>
        <div class="provider-list" id="providerList"></div>
        <button class="btn" id="applyBtn">Apply &amp; Run</button>
      </div>
    </div>
    <div class="panel">
      <div class="panel-header">
        <span>Results</span>
        <span class="stat-count" id="resultCount">0</span>
      </div>
      <div class="panel-body" id="resultsBody">
        <div class="empty">No API keys found yet.</div>
      </div>
    </div>
    <div class="panel">
      <div class="panel-header">
        <span>Log</span>
        <span class="stat-count" id="logCount">0</span>
      </div>
      <div class="panel-body">
        <div class="log-list" id="logList"></div>
      </div>
    </div>
  </main>

<script>
let ws = null;
let reconnectTimer = null;
let providerGroups = {};
let enabledKeys = new Set();
let resultCount = 0;
let logCount = 0;

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c =>
    ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function buildProviderList(groups, enabled) {
  providerGroups = groups;
  enabledKeys = new Set(enabled);
  const list = document.getElementById('providerList');
  list.innerHTML = '';
  for (const gkey of Object.keys(groups)) {
    const group = groups[gkey];
    const checked = group.keys.every(k => enabledKeys.has(k));
    const label = document.createElement('label');
    label.className = 'provider-item';
    label.innerHTML =
      '<input type="checkbox" data-group="' + gkey + '"' + (checked ? ' checked' : '') + '>' +
      '<span class="toggle"></span>' +
      '<span></span>';
    label.querySelector('span:last-child').textContent = group.label;
    list.appendChild(label);
  }
}

function getSelectedProviders() {
  const selected = [];
  document.querySelectorAll('#providerList input[type="checkbox"]').forEach(cb => {
    if (cb.checked) {
      const group = providerGroups[cb.dataset.group];
      if (group) group.keys.forEach(k => selected.push(k));
    }
  });
  return selected;
}

function addResult(entry) {
  const body = document.getElementById('resultsBody');
  const empty = body.querySelector('.empty');
  if (empty) empty.remove();
  let table = body.querySelector('table');
  if (!table) {
    table = document.createElement('table');
    table.innerHTML = '<thead><tr><th>Type</th><th>Key</th><th>Domain</th><th>Source</th></tr></thead><tbody></tbody>';
    body.appendChild(table);
  }
  const tbody = table.querySelector('tbody');
  const tr = document.createElement('tr');
  const typeTd = document.createElement('td');
  const tag = document.createElement('span');
  tag.className = 'provider-tag';
  tag.textContent = entry.provider;
  typeTd.appendChild(tag);
  const keyTd = document.createElement('td');
  keyTd.textContent = entry.key;
  const domainTd = document.createElement('td');
  domainTd.textContent = entry.domain;
  const urlTd = document.createElement('td');
  urlTd.textContent = entry.url;
  tr.appendChild(typeTd); tr.appendChild(keyTd);
  tr.appendChild(domainTd); tr.appendChild(urlTd);
  tbody.insertBefore(tr, tbody.firstChild);
  resultCount++;
  document.getElementById('resultCount').textContent = resultCount;
}

function addLog(entry) {
  const list = document.getElementById('logList');
  const div = document.createElement('div');
  div.className = 'log-entry';
  const statusClass = 'status-' + entry.status.replace(/ /g, '_');
  const dom = document.createElement('span');
  dom.className = 'log-domain';
  dom.textContent = entry.domain;
  dom.title = entry.domain;
  const badge = document.createElement('span');
  badge.className = 'log-status ' + statusClass;
  badge.textContent = entry.status.replace('_', ' ');
  div.appendChild(dom);
  div.appendChild(badge);
  list.insertBefore(div, list.firstChild);
  logCount++;
  document.getElementById('logCount').textContent = logCount;
}

function resetUI() {
  document.getElementById('resultsBody').innerHTML = '<div class="empty">No API keys found yet.</div>';
  document.getElementById('logList').innerHTML = '';
  resultCount = 0; logCount = 0;
  document.getElementById('resultCount').textContent = '0';
  document.getElementById('logCount').textContent = '0';
}

function setRunning(running) {
  const dot = document.getElementById('statusDot');
  const text = document.getElementById('statusText');
  const btn = document.getElementById('applyBtn');
  if (running) {
    dot.classList.add('running');
    text.textContent = 'Running';
    btn.textContent = 'Apply & Restart';
  } else {
    dot.classList.remove('running');
    text.textContent = 'Idle';
    btn.textContent = 'Apply & Run';
  }
}

function connect() {
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  ws = new WebSocket(proto + '//' + location.host + '/ws');
  ws.onopen = () => { if (reconnectTimer) { clearTimeout(reconnectTimer); reconnectTimer = null; } };
  ws.onmessage = (evt) => {
    let msg;
    try { msg = JSON.parse(evt.data); } catch { return; }
    if (msg.type === 'snapshot') {
      const s = msg.data;
      document.getElementById('rps').value = s.rps;
      document.getElementById('concurrency').value = s.concurrency;
      document.getElementById('maxPages').value = s.max_pages;
      document.getElementById('domainTimeout').value = s.domain_timeout;
      buildProviderList(s.provider_groups, s.enabled_providers);
      resetUI();
      s.results.forEach(addResult);
      s.log.forEach(addLog);
      setRunning(s.running);
    } else if (msg.type === 'result') {
      addResult(msg.result);
    } else if (msg.type === 'status') {
      addLog({ domain: msg.domain, status: msg.status });
    } else if (msg.type === 'reset') {
      resetUI();
    } else if (msg.type === 'running') {
      setRunning(msg.running);
    }
  };
  ws.onclose = () => {
    ws = null;
    if (!reconnectTimer) {
      reconnectTimer = setTimeout(() => { reconnectTimer = null; connect(); }, 2000);
    }
  };
  ws.onerror = () => { if (ws) ws.close(); };
}

document.getElementById('applyBtn').addEventListener('click', async () => {
  const payload = {
    rps: parseFloat(document.getElementById('rps').value),
    concurrency: parseInt(document.getElementById('concurrency').value, 10),
    max_pages: parseInt(document.getElementById('maxPages').value, 10),
    domain_timeout: parseInt(document.getElementById('domainTimeout').value, 10),
    enabled_providers: getSelectedProviders(),
  };
  if (!payload.enabled_providers.length) {
    alert('Enable at least one API key type.');
    return;
  }
  try {
    const resp = await fetch('/apply', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(payload),
    });
    if (!resp.ok) {
      const err = await resp.text();
      alert('Error: ' + err);
    }
  } catch (e) {
    alert('Failed to apply: ' + e);
  }
});

connect();
</script>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# Server bootstrap
# ---------------------------------------------------------------------------
def load_domains(path):
    with open(path, "r", encoding="utf-8") as f:
        raw = [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]
    return [d for d in (normalize_domain(r) for r in raw) if d]


def parse_args():
    p = argparse.ArgumentParser(
        description="Saintland Extractor — LLM-provider API-key crawler web app.")
    p.add_argument("-d", "--domains", required=True,
                   help="File with one domain or URL per line.")
    p.add_argument("-rs", "--rps", type=float, default=1.0,
                   help="Initial requests/second per domain (default: 1).")
    p.add_argument("--concurrency", type=int, default=10)
    p.add_argument("--max-pages", type=int, default=5000)
    p.add_argument("--domain-timeout", type=int, default=1800)
    p.add_argument("--depth", type=int, default=4)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--no-open", action="store_true",
                   help="Do not auto-open the browser.")
    return p.parse_args()


async def main_async(args):
    try:
        domains = load_domains(args.domains)
    except FileNotFoundError:
        print(f"Error: domains file not found: {args.domains}", file=sys.stderr)
        sys.exit(1)
    except OSError as e:
        print(f"Error reading domains file: {e}", file=sys.stderr)
        sys.exit(1)

    if not domains:
        print("No valid domains found in file.", file=sys.stderr)
        sys.exit(1)

    state = AppState()
    state.domains = domains
    state.rps = max(0.1, args.rps)
    state.concurrency = max(1, args.concurrency)
    state.max_pages = max(1, args.max_pages)
    state.domain_timeout = max(30, args.domain_timeout)
    state.depth = max(0, args.depth)

    app = web.Application()
    app["state"] = state
    app.router.add_get("/", index_handler)
    app.router.add_get("/ws", ws_handler)
    app.router.add_post("/apply", apply_handler)

    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, args.host, args.port)
    try:
        await site.start()
    except OSError as e:
        print(f"Error binding {args.host}:{args.port}: {e}", file=sys.stderr)
        print("Try --port <number> with a different port.", file=sys.stderr)
        await runner.cleanup()
        sys.exit(1)

    url = f"http://{args.host}:{args.port}"
    print(f"Saintland Extractor running at {url}")
    print(f"Loaded {len(domains)} domain(s) from {args.domains}")
    print("Press Ctrl+C to stop.\n")

    if not args.no_open:
        try:
            webbrowser.open(url)
        except Exception:
            pass

    try:
        await asyncio.Event().wait()
    finally:
        if state.crawl_task and not state.crawl_task.done():
            state.crawl_task.cancel()
            try:
                await state.crawl_task
            except BaseException:
                pass
        try:
            await runner.cleanup()
        except BaseException:
            pass


def main():
    args = parse_args()
    try:
        asyncio.run(main_async(args))
    except KeyboardInterrupt:
        print("\nSaintland Extractor stopped.")


if __name__ == "__main__":
    main()