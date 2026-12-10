import json
import os

from exhume.sources import web


class FakeCfg:
    def __init__(self, **kw):
        self.web_timeout = kw.get("web_timeout", 5)
        self.web_max_resources = kw.get("web_max_resources", 60)
        self.web_concurrency = kw.get("web_concurrency", 10)
        self.web_probe_common_paths = kw.get("web_probe_common_paths", True)
        self.max_bytes = kw.get("max_bytes", None)


def test_is_web_target():
    assert web.is_web_target("https://example.com")
    assert web.is_web_target("http://example.com")
    assert not web.is_web_target("/some/folder")
    assert not web.is_web_target("s3://bucket")


def test_is_surface_report_target(tmp_path):
    good = tmp_path / "report.json"
    good.write_text(json.dumps({"target": "example.com", "hosts": []}))
    assert web.is_surface_report_target(str(good))

    not_json_ext = tmp_path / "report.txt"
    not_json_ext.write_text("{}")
    assert not web.is_surface_report_target(str(not_json_ext))

    missing_keys = tmp_path / "other.json"
    missing_keys.write_text(json.dumps({"foo": "bar"}))
    assert not web.is_surface_report_target(str(missing_keys))

    broken = tmp_path / "broken.json"
    broken.write_text("not json")
    assert not web.is_surface_report_target(str(broken))

    assert not web.is_surface_report_target(str(tmp_path / "missing.json"))


def test_live_urls_from_report(tmp_path):
    report = tmp_path / "report.json"
    data = {
        "target": "example.com",
        "hosts": [
            {"host": "a.example.com", "live": {"url": "https://a.example.com"}},
            {"host": "b.example.com", "live": None},
        ],
        "related_infrastructure": [
            {"host": "c.other.com", "live": {"url": "https://c.other.com"}},
        ],
    }
    report.write_text(json.dumps(data))
    urls = web.live_urls_from_report(str(report))
    assert urls == sorted(["https://a.example.com", "https://c.other.com"])


def test_extract_asset_urls_same_origin_only():
    html = """
    <html><head>
    <script src="/app.js"></script>
    <link href="/style.css" rel="stylesheet">
    <script src="https://cdn.other.com/lib.js"></script>
    <script src="data:text/javascript,alert(1)"></script>
    </head></html>
    """
    urls = web._extract_asset_urls(html, "https://target.example.com/page")
    assert "https://target.example.com/app.js" in urls
    assert "https://target.example.com/style.css" in urls
    assert not any("cdn.other.com" in u for u in urls)
    assert not any(u.startswith("data:") for u in urls)


def test_extract_asset_urls_respects_limit():
    html = "".join(f'<script src="/a{i}.js"></script>' for i in range(30))
    urls = web._extract_asset_urls(html, "https://target.example.com", limit=5)
    assert len(urls) == 5


def test_extract_sourcemap_urls():
    js = "console.log(1);\n//# sourceMappingURL=app.js.map\n"
    urls = web._extract_sourcemap_urls(js, "https://target.example.com/static/app.js")
    assert urls == ["https://target.example.com/static/app.js.map"]


def test_extract_sourcemap_urls_ignores_data_uri():
    js = "//# sourceMappingURL=data:application/json;base64,abc\n"
    assert web._extract_sourcemap_urls(js, "https://target.example.com") == []


def test_flat_name():
    assert web._flat_name("/") == "index.html"
    assert web._flat_name("") == "index.html"
    assert web._flat_name("/.git/config") == ".git__config"
    assert web._flat_name("/../../etc/passwd") == "etc__passwd"


def test_is_soft_404():
    sig = (404, 120)
    assert web._is_soft_404(404, b"x" * 115, sig)
    assert not web._is_soft_404(200, b"x" * 115, sig)
    assert not web._is_soft_404(404, b"x" * 10, sig)
    assert not web._is_soft_404(404, b"x", None)


def test_fetch_host_saves_base_page_and_finds_planted_env(tmp_path, monkeypatch):
    responses = {
        "https://target.example.com": (200, b"<html><body>hi</body></html>"),
        "https://target.example.com/.env": (200, b"AWS_SECRET_ACCESS_KEY=fake"),
    }

    def fake_fetch(url, timeout, max_bytes):
        if url in responses:
            return responses[url]
        return (404, b"not found")

    monkeypatch.setattr(web, "_fetch", fake_fetch)
    cfg = FakeCfg()
    saved = web._fetch_host("https://target.example.com", str(tmp_path), cfg)
    assert any(p.endswith(".env") for p in saved)
    assert any("index.html" in p for p in saved)
    env_file = next(p for p in saved if p.endswith(".env"))
    assert open(env_file, "rb").read() == b"AWS_SECRET_ACCESS_KEY=fake"


def test_fetch_host_skips_soft_404_catch_all(tmp_path, monkeypatch):
    soft_404_body = b"<html>not found, sorry</html>"

    def fake_fetch(url, timeout, max_bytes):
        if url == "https://target.example.com":
            return (200, b"<html></html>")
        return (200, soft_404_body)

    monkeypatch.setattr(web, "_fetch", fake_fetch)
    cfg = FakeCfg()
    saved = web._fetch_host("https://target.example.com", str(tmp_path), cfg)
    assert len(saved) == 1


def test_fetch_host_filters_soft_404_assets_too(tmp_path, monkeypatch):
    soft_404_body = b"<html>catch-all page served for anything unknown</html>"

    def fake_fetch(url, timeout, max_bytes):
        if url == "https://target.example.com":
            return (200, b'<html><script src="/app.js"></script></html>')
        if url == "https://target.example.com/app.js":
            # the "asset" doesn't really exist either — same catch-all comes back
            return (200, soft_404_body)
        return (200, soft_404_body)

    monkeypatch.setattr(web, "_fetch", fake_fetch)
    cfg = FakeCfg()
    saved = web._fetch_host("https://target.example.com", str(tmp_path), cfg)
    assert not any("app.js" in p for p in saved)


def test_fetch_host_skips_common_path_probe_when_signature_unavailable(tmp_path, monkeypatch):
    calls = []

    def fake_fetch(url, timeout, max_bytes):
        calls.append(url)
        if url == "https://target.example.com":
            return (200, b"<html></html>")
        return None  # every probe, including the soft-404 signature itself, fails

    monkeypatch.setattr(web, "_fetch", fake_fetch)
    cfg = FakeCfg()
    saved = web._fetch_host("https://target.example.com", str(tmp_path), cfg)
    assert len(saved) == 1  # only the base page — never trusts common-path hits without a baseline
    probe_calls = [c for c in calls if any(p in c for p in web.COMMON_SENSITIVE_PATHS)]
    assert probe_calls == []


def test_fetch_host_respects_probe_toggle(tmp_path, monkeypatch):
    calls = []

    def fake_fetch(url, timeout, max_bytes):
        calls.append(url)
        if url == "https://target.example.com":
            return (200, b"<html></html>")
        return None

    monkeypatch.setattr(web, "_fetch", fake_fetch)
    cfg = FakeCfg(web_probe_common_paths=False)
    web._fetch_host("https://target.example.com", str(tmp_path), cfg)
    assert not any(any(p in c for p in web.COMMON_SENSITIVE_PATHS) for c in calls)


def test_fetch_host_respects_resource_cap(tmp_path, monkeypatch):
    def fake_fetch(url, timeout, max_bytes):
        return (200, b"ok-" + url.encode())

    monkeypatch.setattr(web, "_fetch", fake_fetch)
    cfg = FakeCfg(web_max_resources=2)
    saved = web._fetch_host("https://target.example.com", str(tmp_path), cfg)
    assert len(saved) <= 2


def test_download_single_url(tmp_path, monkeypatch):
    def fake_fetch(url, timeout, max_bytes):
        return (200, b"<html>hi</html>")

    monkeypatch.setattr(web, "_fetch", fake_fetch)
    cfg = FakeCfg()
    tmp, visual = web.download("https://target.example.com", cfg)
    assert visual == "web:target.example.com"
    assert os.path.isdir(tmp)
    found = [f for _, _, files in os.walk(tmp) for f in files]
    assert found


def test_download_surface_report(tmp_path, monkeypatch):
    report = tmp_path / "report.json"
    data = {
        "target": "example.com",
        "hosts": [
            {"host": "a.example.com", "live": {"url": "https://a.example.com"}},
            {"host": "b.example.com", "live": {"url": "https://b.example.com"}},
        ],
    }
    report.write_text(json.dumps(data))

    def fake_fetch(url, timeout, max_bytes):
        return (200, f"<html>{url}</html>".encode())

    monkeypatch.setattr(web, "_fetch", fake_fetch)
    cfg = FakeCfg()
    tmp, visual = web.download(str(report), cfg)
    assert visual == "surface-report:report.json"
    hosts_seen = set(os.listdir(tmp))
    assert hosts_seen == {"a.example.com", "b.example.com"}


def test_download_surface_report_no_live_hosts(tmp_path, monkeypatch):
    report = tmp_path / "report.json"
    report.write_text(json.dumps({"target": "example.com", "hosts": []}))

    def fake_fetch(url, timeout, max_bytes):
        raise AssertionError("should not fetch anything when there are no live hosts")

    monkeypatch.setattr(web, "_fetch", fake_fetch)
    cfg = FakeCfg()
    tmp, visual = web.download(str(report), cfg)
    assert visual == "surface-report:report.json"
    assert os.listdir(tmp) == []
