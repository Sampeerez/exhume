"""Web source: fetches a live host (or every live host from a ``surface`` JSON
report) into a temp dir so the rest of exhume's pipeline can scan it like any
other file.

Deliberately bounded, not a crawler: the base page, its same-origin
script/link assets (and any source maps they reference), and a small bundled
list of commonly-exposed sensitive paths. A single dead URL fails silently
(returns no files), matching how the rest of exhume treats a source that
simply has nothing to offer.
"""
from __future__ import annotations

import json
import os
import random
import re
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin, urlparse

from ..extractors.archives import safe_join

UA = "Mozilla/5.0 (compatible; exhume/1.0; +security-audit)"

COMMON_SENSITIVE_PATHS = [
    ".env", ".env.local", ".env.production", ".env.bak",
    ".git/HEAD", ".git/config", ".git/index",
    "config.json", "config.php.bak", "config.bak",
    "wp-config.php.bak", "wp-config.php~",
    "backup.zip", "backup.sql", "backup.tar.gz", "dump.sql",
    "docker-compose.yml", "docker-compose.override.yml",
    ".aws/credentials", ".npmrc", "composer.json",
    "web.config", "appsettings.json", "appsettings.Development.json",
    "swagger.json", "openapi.json", "api-docs.json",
    "id_rsa", "credentials.json", "secrets.yml", "secrets.json",
    ".htpasswd", "server.key", ".DS_Store",
]

_SCRIPT_SRC_RE = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.IGNORECASE)
_LINK_HREF_RE = re.compile(r'<link[^>]+href=["\']([^"\']+)["\']', re.IGNORECASE)
_SOURCEMAP_RE = re.compile(r'//[#@]\s*sourceMappingURL=(\S+)')


def is_web_target(target: str) -> bool:
    return target.startswith(("http://", "https://"))


def is_surface_report_target(target: str) -> bool:
    if not target.endswith(".json") or not os.path.isfile(target):
        return False
    try:
        with open(target, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return False
    return isinstance(data, dict) and "hosts" in data and "target" in data


def live_urls_from_report(path: str) -> list[str]:
    """Collect every probed-live URL from a surface JSON report (main hosts
    and reverse-IP/shared-infra related_infrastructure alike)."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    urls: set[str] = set()
    for h in data.get("hosts") or []:
        live = h.get("live")
        if live and live.get("url"):
            urls.add(live["url"])
    for r in data.get("related_infrastructure") or []:
        live = r.get("live")
        if live and live.get("url"):
            urls.add(live["url"])
    return sorted(urls)


def _opener():
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _fetch_via_curl(url: str, timeout: int, max_bytes: int) -> tuple[int, bytes] | None:
    """Fallback for TLS-intercepting networks where Python's bundled CA bundle rejects a cert
    curl (using the OS trust store) accepts fine — same issue and fix as surface/http_fetch.py."""
    if not shutil.which("curl"):
        return None
    try:
        out = subprocess.run(
            ["curl", "-sL", "--http1.1", "--max-time", str(timeout), "-A", UA,
             "-o", "-", "-w", "\n__EXHUME_STATUS__%{http_code}", url],
            capture_output=True, timeout=timeout + 2,
        )
    except Exception:
        return None
    if out.returncode != 0:
        return None
    body, _, status = out.stdout.rpartition(b"\n__EXHUME_STATUS__")
    try:
        return int(status), body[:max_bytes]
    except ValueError:
        return None


def _fetch(url: str, timeout: int, max_bytes: int) -> tuple[int, bytes] | None:
    """GET *url*. Returns (status_code, body) or None on connection failure."""
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with _opener().open(req, timeout=timeout) as r:
            status = getattr(r, "status", 200) or 200
            data = r.read(max_bytes + 1)
    except urllib.error.HTTPError as e:
        try:
            data = e.read(max_bytes + 1)
        except Exception:
            data = b""
        status = e.code
    except urllib.error.URLError as e:
        if isinstance(e.reason, Exception) and "CERTIFICATE_VERIFY_FAILED" in str(e.reason):
            return _fetch_via_curl(url, timeout, max_bytes)
        return None
    except Exception:
        return None
    return status, data[:max_bytes]


def _extract_asset_urls(html: str, base_url: str, limit: int = 20) -> list[str]:
    base_host = urlparse(base_url).netloc
    seen: set[str] = set()
    urls: list[str] = []
    for rx in (_SCRIPT_SRC_RE, _LINK_HREF_RE):
        for m in rx.finditer(html):
            raw = m.group(1).strip()
            if not raw or raw.startswith("data:"):
                continue
            full = urljoin(base_url, raw)
            if urlparse(full).netloc != base_host or full in seen:
                continue
            seen.add(full)
            urls.append(full)
            if len(urls) >= limit:
                return urls
    return urls


def _extract_sourcemap_urls(js_text: str, base_url: str) -> list[str]:
    urls = []
    for m in _SOURCEMAP_RE.finditer(js_text):
        raw = m.group(1).strip()
        if raw and not raw.startswith("data:"):
            urls.append(urljoin(base_url, raw))
    return urls


def _soft_404_signature(base_url: str, timeout: int, max_bytes: int) -> tuple[int, int] | None:
    """Fetch one random nonexistent path to learn a catch-all's (status, length). Must use the
    same *max_bytes* cap as the real probes, or a truncated vs. untruncated body of otherwise
    identical content looks like a length mismatch and the catch-all goes undetected."""
    probe_path = f"/__exhume_probe_{random.randint(10**9, 10**10 - 1)}__"
    result = _fetch(urljoin(base_url, probe_path), timeout, max_bytes)
    if result is None:
        return None
    status, body = result
    return status, len(body)


def _is_soft_404(status: int, body: bytes, signature: tuple[int, int] | None) -> bool:
    if signature is None:
        return False
    sig_status, sig_len = signature
    return status == sig_status and abs(len(body) - sig_len) <= 32


def _flat_name(url_path: str) -> str:
    path = url_path.split("?", 1)[0].split("#", 1)[0].strip("/")
    if not path:
        return "index.html"
    parts = [p for p in path.split("/") if p not in ("", ".", "..")]
    name = "__".join(parts) or "index.html"
    return name[:200]


def _sanitize_host(host: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", host) or "host"


def _save(tmp_root: str, host: str, url: str, body: bytes) -> str | None:
    host_dir = os.path.join(tmp_root, _sanitize_host(host))
    os.makedirs(host_dir, exist_ok=True)
    dest = safe_join(host_dir, _flat_name(urlparse(url).path))
    if not dest:
        return None
    base_dest, i = dest, 1
    while os.path.exists(dest):
        dest = f"{base_dest}.{i}"
        i += 1
    with open(dest, "wb") as f:
        f.write(body)
    return dest


def _fetch_host(url: str, tmp_root: str, cfg) -> list[str]:
    saved: list[str] = []
    host = urlparse(url).netloc
    max_bytes = cfg.max_bytes or (5 * 1024 * 1024)
    timeout = cfg.web_timeout
    cap = cfg.web_max_resources

    base = _fetch(url, timeout, max_bytes)
    html_text = None
    if base is not None:
        status, body = base
        if status < 400:
            dest = _save(tmp_root, host, url, body)
            if dest:
                saved.append(dest)
            try:
                html_text = body.decode("utf-8", errors="ignore")
            except Exception:
                html_text = None

    # Computed once, reused for assets, source maps and the common-path probe below: many hosts
    # (CDN/static-site catch-alls) return 200-with-the-homepage for ANY unknown path, including
    # legitimately-linked-but-missing assets — without this, every such path looks like a find.
    sig = None
    for _attempt in range(3):
        sig = _soft_404_signature(url, timeout, max_bytes)
        if sig is not None:
            break

    asset_urls = _extract_asset_urls(html_text, url) if html_text else []
    fetched_js: dict[str, bytes] = {}

    def _fetch_one(u: str):
        return u, _fetch(u, timeout, max_bytes)

    if asset_urls:
        with ThreadPoolExecutor(max_workers=min(5, len(asset_urls))) as ex:
            for u, r in ex.map(_fetch_one, asset_urls):
                if len(saved) >= cap or r is None:
                    continue
                st, b = r
                if st >= 400 or _is_soft_404(st, b, sig):
                    continue
                dest = _save(tmp_root, host, u, b)
                if dest:
                    saved.append(dest)
                if u.endswith(".js"):
                    fetched_js[u] = b

    map_urls: list[str] = []
    for u, b in fetched_js.items():
        try:
            map_urls.extend(_extract_sourcemap_urls(b.decode("utf-8", errors="ignore"), u))
        except Exception:
            continue

    for u in map_urls:
        if len(saved) >= cap:
            break
        r = _fetch(u, timeout, max_bytes)
        if r is None:
            continue
        st, b = r
        if st >= 400 or _is_soft_404(st, b, sig):
            continue
        dest = _save(tmp_root, host, u, b)
        if dest:
            saved.append(dest)

    if cfg.web_probe_common_paths and len(saved) < cap:
        if sig is None:
            # Can't tell a real find from the host's catch-all page without a baseline — skip
            # rather than risk treating every soft-404 as a genuine secret (fail closed, not open).
            return saved

        def _probe_one(path: str):
            full = urljoin(url, path)
            return full, _fetch(full, timeout, max_bytes)

        # Modest concurrency: a burst of simultaneous requests against one host's WAF/CDN can
        # itself trigger rate-limiting/challenge responses that look like "new" content relative
        # to the single baseline probe above, producing false positives under high concurrency.
        with ThreadPoolExecutor(max_workers=5) as ex:
            for full, r in ex.map(_probe_one, COMMON_SENSITIVE_PATHS):
                if len(saved) >= cap or r is None:
                    continue
                st, b = r
                if st >= 400 or _is_soft_404(st, b, sig):
                    continue
                dest = _save(tmp_root, host, full, b)
                if dest:
                    saved.append(dest)

    return saved


def download(target: str, cfg) -> tuple[str, str]:
    """Fetch *target* (a live URL, or a surface report's live hosts) into a
    temp dir. Returns (temp_dir, visual_prefix)."""
    tmp = tempfile.mkdtemp(prefix="exhume_web_")
    if is_surface_report_target(target):
        urls = live_urls_from_report(target)
        if urls:
            with ThreadPoolExecutor(max_workers=min(cfg.web_concurrency, len(urls))) as ex:
                list(ex.map(lambda u: _fetch_host(u, tmp, cfg), urls))
        visual = f"surface-report:{os.path.basename(target)}"
    else:
        _fetch_host(target, tmp, cfg)
        visual = f"web:{urlparse(target).netloc}"
    return tmp, visual
