"""Tests for the optional local-AI triage."""
from __future__ import annotations

import json

from exhume import ai
from exhume.models import FileResult, Finding, Severity, Verified


def _results():
    f = Finding(detector="AWS Access Key ID", severity=Severity.CRITICAL, line=1,
                redacted="AKIA...MPLE", context="KEY=AKIA...MPLE", path="a.env",
                verified=Verified.LIVE, secret="AKIAIOSFODNN7EXAMPLE")
    return [FileResult(path="a.env", name="a.env", ext=".env", size=10, findings=[f])]


def test_unreachable_returns_none():
    # Nothing listening on this port -> graceful None, no exception.
    assert ai.triage(_results(), "http://127.0.0.1:1", "") is None
    assert ai.available("http://127.0.0.1:1") == []


def test_prompt_is_masked_and_structured():
    prompt = ai._build_prompt(_results())
    assert "Executive summary" in prompt
    assert "AKIA...MPLE" in prompt          # masked value is used
    assert "AKIAIOSFODNN7EXAMPLE" not in prompt  # never the plaintext secret
    assert "VERIFIED-LIVE" in prompt


def test_short_path_keeps_filename_and_near_parents():
    long_path = ("/Users/sperez/Desktop/DISA/copia_shares/10.158.14.102_DIGA-CO-00005246-General-"
                "Agencias_Propias_TFE-Icod$/GAPO - ICOD (TF003)/9. FACTURAS AUTORIZADAS/APROLIS/2023/"
                "ABONO BOCINA CARRETILLA 1.pdf")
    short = ai._short_path(long_path)
    assert short == ".../2023/ABONO BOCINA CARRETILLA 1.pdf"
    assert ai._short_path("a.env") == "a.env"
    assert ai._short_path("dir/a.env") == "dir/a.env"


def test_build_prompt_path_is_shortened_not_full_absolute():
    results = _results()
    results[0].path = results[0].findings[0].path = (
        "/very/deeply/nested/audit/share/structure/with/many/folders/secret.env")
    prompt = ai._build_prompt(results)
    assert "/very/deeply/nested" not in prompt
    assert "folders/secret.env" in prompt


def test_triage_retries_with_fewer_findings_when_prompt_overflows_context():
    """A scan with many long, deeply-nested paths can still build a triage prompt bigger than
    the model's context window even after shortening paths — reported as "no AI summary at all"
    on a real ~75k-file scan, caused by this exact overflow being silently swallowed. triage()
    must retry with progressively fewer findings instead of giving up on the first failure."""

    class OverflowThenOkEngine:
        name = "fake"
        calls = []

        def generate(self, system, user, max_tokens=380):
            # Count how many finding lines made it into this attempt's prompt.
            n = user.count("value=")
            self.calls.append(n)
            if n > 10:
                raise ValueError(f"Requested tokens exceed context window ({n} findings)")
            return "## Executive summary\nSmaller prompt accepted.\n"

    results = []
    for i in range(50):
        f = Finding(detector="Public IPv4", severity=Severity.MEDIUM, line=1,
                    redacted=f"1.2.3.{i}", context=f"ip={i}", path=f"/a/b/c/d/e/f{i}.txt")
        results.append(FileResult(path=f"/a/b/c/d/e/f{i}.txt", name=f"f{i}.txt", ext=".txt",
                                  size=10, findings=[f]))
    eng = OverflowThenOkEngine()
    res = ai.triage(results, "http://localhost:11434", engine=eng)
    assert res is not None
    assert "Smaller prompt accepted" in res["summary"]
    assert eng.calls[0] == 50          # first attempt used the full set and overflowed
    assert eng.calls[-1] <= 10         # eventually retried small enough to succeed


def test_triage_retries_when_engine_returns_empty_without_raising():
    """A smaller/local model can fail "quietly" on an oversized prompt — returning an empty
    string instead of raising — and the retry ladder must still kick in for that case, not
    just for an outright exception (the bug: the loop used to `break` on ANY non-exception
    return, even "", so an empty-but-not-raising first attempt silently gave up with no
    summary at all instead of ever trying a smaller prompt)."""

    class SilentlyEmptyThenOkEngine:
        name = "fake"
        calls = []

        def generate(self, system, user, max_tokens=380):
            n = user.count("value=")
            self.calls.append(n)
            return "" if n > 10 else "## Executive summary\nSmaller prompt accepted.\n"

    results = []
    for i in range(50):
        f = Finding(detector="Public IPv4", severity=Severity.MEDIUM, line=1,
                    redacted=f"1.2.3.{i}", context=f"ip={i}", path=f"/a/b/c/d/e/f{i}.txt")
        results.append(FileResult(path=f"/a/b/c/d/e/f{i}.txt", name=f"f{i}.txt", ext=".txt",
                                  size=10, findings=[f]))
    eng = SilentlyEmptyThenOkEngine()
    res = ai.triage(results, "http://localhost:11434", engine=eng)
    assert res is not None
    assert "Smaller prompt accepted" in res["summary"]
    assert eng.calls[0] == 50
    assert eng.calls[-1] <= 10


def test_triage_with_mocked_ollama(monkeypatch):
    def fake_available(url):
        return ["llama3.2"]

    def fake_post(url, body, timeout):
        return 200, json.dumps({"response": "## Executive summary\nOne live AWS key."}).encode()

    monkeypatch.setattr(ai, "available", fake_available)
    monkeypatch.setattr(ai, "_post", fake_post)
    res = ai.triage(_results(), "http://localhost:11434", "")
    assert res and res["model"] == "llama3.2"
    assert "Executive summary" in res["summary"]


def test_prompt_dedupes_repeated_value_and_mentions_spread():
    f1 = Finding(detector="Credential assignment", severity=Severity.HIGH, line=1,
                redacted="hu...!!", context="password=hunter2hunter2!!", path="a.txt",
                secret="hunter2hunter2!!")
    f2 = Finding(detector="Credential assignment", severity=Severity.HIGH, line=1,
                redacted="hu...!!", context="password=hunter2hunter2!!", path="b.txt",
                secret="hunter2hunter2!!")
    results = [FileResult(path="a.txt", name="a.txt", ext=".txt", size=5, findings=[f1]),
              FileResult(path="b.txt", name="b.txt", ext=".txt", size=5, findings=[f2])]
    prompt = ai._build_prompt(results)
    assert "hunter2hunter2!!" not in prompt       # the real secret never appears, even in context
    assert prompt.count("a.txt:1") == 1 and "b.txt" not in prompt  # reported once, not per occurrence
    assert "seen in 2 places" in prompt
    assert "2 occurrence" in prompt or "2 occurrence(s)" in prompt


def test_prompt_includes_sensitive_database_insight():
    r = FileResult(path="clientes.db", name="clientes.db", ext=".db", size=100, tags=["database"],
                  db_info={"tables": [{"name": "users", "rows": 3, "columns": ["email", "password"]}],
                          "sensitive_columns": ["users.email", "users.password"],
                          "ai_insight": "customer records with plaintext passwords"})
    prompt = ai._build_prompt([r])
    assert "customer records with plaintext passwords" in prompt
    assert "clientes.db" in prompt


def test_judge_db_insights_writes_one_sentence(monkeypatch):
    from exhume import ai_filter

    class FakeEngine:
        name = "fake"

        def generate(self, system, user, max_tokens=60):
            return "Customer PII with plaintext passwords — high risk.\n"

    r = FileResult(path="clientes.db", name="clientes.db", ext=".db", size=100, tags=["database"],
                  db_info={"tables": [{"name": "users", "rows": 3, "columns": ["email", "password"]}],
                          "sensitive_columns": ["users.email", "users.password"]})
    n = ai_filter.judge_db_insights([r], FakeEngine())
    assert n == 1
    assert r.db_info["ai_insight"] == "Customer PII with plaintext passwords — high risk."


def test_judge_db_insights_skips_non_sensitive_and_already_judged():
    from exhume import ai_filter

    class CountingEngine:
        name = "fake"
        calls = 0

        def generate(self, system, user, max_tokens=60):
            CountingEngine.calls += 1
            return "insight"

    plain = FileResult(path="lookup.db", name="lookup.db", ext=".db", size=10, tags=["database"],
                       db_info={"tables": [{"name": "codes", "rows": 3, "columns": ["id", "name"]}]})
    already = FileResult(path="x.db", name="x.db", ext=".db", size=10, tags=["database"],
                         db_info={"sensitive_columns": ["email"], "ai_insight": "already done"})
    n = ai_filter.judge_db_insights([plain, already], CountingEngine())
    assert n == 0
    assert CountingEngine.calls == 0


def test_no_findings_guard_overrides_hallucinated_section():
    results = []  # no FileResult at all -> definitely no findings
    hallucinated = ("## Executive summary\nSomething.\n\n"
                    "## Fastest paths to access\n- Made-up credential nobody reported.\n\n"
                    "## Recommended next steps\n- Do things.\n")
    fixed = ai._no_findings_guard(hallucinated, results)
    assert "Made-up credential" not in fixed
    assert "No credential findings." in fixed
    assert "## Recommended next steps" in fixed  # later sections survive untouched


def test_no_findings_guard_leaves_real_findings_alone():
    f = Finding(detector="GitHub token", severity=Severity.CRITICAL, line=1,
                redacted="ghp_...cd", context="x", path="a.txt", secret="ghp_REALSECRET")
    results = [FileResult(path="a.txt", name="a.txt", ext=".txt", size=5, findings=[f])]
    text = "## Fastest paths to access\n- The real GitHub token.\n"
    assert ai._no_findings_guard(text, results) == text


def test_context_is_masked_in_triage_prompt():
    """The context line can contain the plaintext secret inline (e.g. "password=..."), so masking
    only the standalone value= field would leak it right back through ctx=; both must be masked."""
    f = Finding(detector="Credential assignment", severity=Severity.HIGH, line=1,
                redacted="Su...24", context="db_password = 'Sup3rS3cret!2024' # prod",
                path="app.config", secret="Sup3rS3cret!2024")
    results = [FileResult(path="app.config", name="app.config", ext=".config", size=5, findings=[f])]
    prompt = ai._build_prompt(results)
    assert "Sup3rS3cret!2024" not in prompt
    assert "Su...24" in prompt
    assert "# prod" in prompt  # the rest of the line (non-secret) is preserved


def test_is_local_url_accepts_only_loopback(monkeypatch):
    assert ai.is_local_url("http://127.0.0.1:11434")
    assert ai.is_local_url("http://localhost:11434")
    assert ai.is_local_url("http://[::1]:11434")
    assert not ai.is_local_url("http://10.0.0.5:11434")
    assert not ai.is_local_url("http://ollama.example.com:11434")
    assert not ai.is_local_url("not a url at all")
    assert not ai.is_local_url("")


def test_is_local_url_rejects_hostname_resolving_elsewhere(monkeypatch):
    monkeypatch.setattr(ai.socket, "getaddrinfo",
                        lambda host, port: [(None, None, None, None, ("93.184.216.34", 0))])
    assert not ai.is_local_url("http://sneaky.example.com")


def test_is_local_url_handles_dns_failure(monkeypatch):
    def boom(host, port):
        raise OSError("no such host")
    monkeypatch.setattr(ai.socket, "getaddrinfo", boom)
    assert not ai.is_local_url("http://doesnotresolve.invalid")


def test_available_refuses_non_local_url_without_any_network_call(monkeypatch):
    def boom(url, timeout):
        raise AssertionError("must never contact a non-local URL")

    monkeypatch.setattr(ai, "_get", boom)
    assert ai.available("http://10.0.0.5:11434") == []


def test_triage_refuses_non_local_ollama_url(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("must never contact a non-local URL")

    monkeypatch.setattr(ai, "_get", boom)
    monkeypatch.setattr(ai, "_post", boom)
    assert ai.triage(_results(), "http://attacker.example.com:11434", "") is None


def test_verified_live_guard_strips_false_claim_when_nothing_is_live():
    f = Finding(detector="AWS Access Key ID", severity=Severity.CRITICAL, line=1,
                redacted="AKIA...MPLE", context="x", path="a.env", secret="AKIAIOSFODNN7EXAMPLE")
    results = [FileResult(path="a.env", name="a.env", ext=".env", size=10, findings=[f])]
    text = "- [VERIFIED-LIVE] AWS Access Key ID in a.env\n- Verified-live credential found elsewhere"
    fixed = ai._verified_live_guard(text, results)
    assert "VERIFIED-LIVE" not in fixed.upper().replace("UNVERIFIED", "")
    assert fixed.count("UNVERIFIED") == 2


def test_verified_live_guard_leaves_text_alone_when_something_is_actually_live():
    f = Finding(detector="AWS Access Key ID", severity=Severity.CRITICAL, line=1,
                redacted="AKIA...MPLE", context="x", path="a.env", secret="AKIAIOSFODNN7EXAMPLE",
                verified=Verified.LIVE)
    results = [FileResult(path="a.env", name="a.env", ext=".env", size=10, findings=[f])]
    text = "- [VERIFIED-LIVE] AWS Access Key ID in a.env"
    assert ai._verified_live_guard(text, results) == text


def test_trim_incomplete_tail_drops_a_dangling_sentence():
    """Reported from a real scan: the executive summary stopped mid-sentence after "...posing
    significant privacy" with no closing punctuation — confirmed via finish_reason=="length"
    that generation was cut off by the token budget, not naturally finished."""
    text = ("The scan revealed high-risk credentials and sensitive data across various documents "
           "and logs. The most concerning data includes widely-repeated IBANs and private IP "
           "addresses, posing significant privacy")
    trimmed = ai._trim_incomplete_tail(text)
    assert trimmed == ("The scan revealed high-risk credentials and sensitive data across various "
                       "documents and logs.")
    assert trimmed[-1] == "."


def test_trim_incomplete_tail_leaves_complete_text_alone():
    text = "## Executive summary\nEverything here is a complete sentence."
    assert ai._trim_incomplete_tail(text) == text


def test_trim_incomplete_tail_drops_a_dangling_bullet():
    text = "- bullet one\n- bullet two\n- an incomplete third bul"
    assert ai._trim_incomplete_tail(text) == "- bullet one\n- bullet two"


def test_trim_incomplete_tail_keeps_short_text_with_no_good_cut_point():
    assert ai._trim_incomplete_tail("short") == "short"
    assert ai._trim_incomplete_tail("") == ""
