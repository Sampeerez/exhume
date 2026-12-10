"""Exhume command-line interface."""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import time

from . import __version__
from .config import Config
from .console import Colors, eprint
from .deps import install_system_tool, resolve
from .extractors.mdb_peek import available as mdb_available
from .extractors.ocr import tesseract_available
from .reporting import print_report, write_outputs
from .scanner import Scanner
from .sources import web as web_src

_BANNER = "  exhume · secrets discovery & verification\n"

_REMOTE_SCHEMES = ("smb://", "docker://", "s3://")


def derive_output_prefix(target: str) -> str:
    """Name the report after what was actually scanned, e.g. ``copia_shares_exhume_report.html``
    instead of a plain ``exhume_report.html`` that gives no hint which of several scans it is."""
    t = target.rstrip("/\\")
    for scheme in _REMOTE_SCHEMES:
        if t.startswith(scheme):
            t = t[len(scheme):]
            break
    else:
        if os.path.exists(t):
            t = os.path.abspath(t)
    base, _ext = os.path.splitext(os.path.basename(t.rstrip("/\\")) or t)
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", base).strip("_.")
    return f"{safe}_exhume_report" if safe else "exhume_report"

_EPILOG = """\
Examples:
  exhume /mnt/share                        # scans + verifies live credentials by default
  exhume . --git --only-verified           # repo + history, show only live creds
  exhume smb://10.0.0.5/Finance --smb-user audit --smb-pass '***'
  exhume docker://myapp:latest --sarif
  exhume s3://my-bucket/logs
  exhume https://target.example.com        # fetches the page, its assets and common leak paths
  exhume surface_report.json               # scans every live host from a `surface --json-out` run
  exhume backup.zip --rules client_rules.yaml
  exhume . --quick                         # fast, limited pass instead of the exhaustive default
  exhume . --baseline known.json           # only show NEW findings
  exhume . --mask                          # client-safe: hide secret values
  exhume . --no-verify                     # don't touch provider APIs

The default is already exhaustive: any file size, strings in every binary, OCR when available.
--quick trades that for speed on a first pass; --no-strings/--no-ocr/--max-size turn off one piece.

For AUTHORIZED audits only. Verification (on by default) authenticates using the
discovered credentials; findings that can't be verified are still reported.
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="exhume",
        description=f"Exhume v{__version__} — sensitive-data discovery and verification.",
        formatter_class=argparse.RawDescriptionHelpFormatter, epilog=_EPILOG,
    )
    p.add_argument("target", nargs="?", default=None,
                   help="Folder, SMB (mounted or smb://), docker://img, s3://bucket, "
                        "https://host, a surface --json-out report, file or git repo "
                        "(not needed with --update)")
    p.add_argument("-o", "--output", default=None,
                   help="Output file prefix (default: named after the scanned file/folder)")
    p.add_argument("--version", action="version", version=f"exhume {__version__}")

    out = p.add_argument_group("output")
    out.add_argument("--json", action="store_true")
    out.add_argument("--sarif", action="store_true")
    out.add_argument("--csv", action="store_true", help=argparse.SUPPRESS)  # CSV is on by default
    out.add_argument("--no-csv", action="store_true", help="Do not write the CSV with every finding")
    out.add_argument("--no-html", action="store_true")
    out.add_argument("--open", action="store_true", help=argparse.SUPPRESS)  # open is on by default
    out.add_argument("--no-open", action="store_true", help="Do not open the HTML report when done")
    out.add_argument("--show", type=int, default=8, help="Examples per type in console output")
    out.add_argument("--min-sev", choices=["all", "medium", "high", "critical"], default="all")
    out.add_argument("--context", type=int, default=64,
                     help="Context chars on each side of the match (def 64; 0 = value only)")
    out.add_argument("--mask", action="store_true",
                     help="Mask secret values (client-safe report). Default shows REAL values.")
    out.add_argument("--no-color", action="store_true")

    scope = p.add_argument_group("scope")
    scope.add_argument("--max-size", type=int, default=0,
                      help="Max MB per file (def 0 = no limit, scan files of any size)")
    scope.add_argument("--min-entropy", type=float, default=3.8)
    scope.add_argument("--max-depth", type=int, default=6, help="Nested-archive depth (def 6)")
    scope.add_argument("--archive-max-mb", type=int, default=1024)
    scope.add_argument("--archive-max-files", type=int, default=20000)
    # legacy flag, on by default now:
    scope.add_argument("--strings", dest="scan_strings", action="store_true", help=argparse.SUPPRESS)
    scope.add_argument("--no-strings", dest="scan_strings", action="store_false",
                       help="Don't string-scan binaries beyond executables/key material "
                            "(on by default: strings are scanned everywhere)")
    scope.add_argument("--no-ocr", dest="ocr", action="store_false",
                       help="Disable image OCR (on by default when tesseract is available)")
    scope.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                       help="Path glob to skip (repeatable), e.g. '*.min.js'")
    scope.add_argument("--include", action="append", default=[], metavar="GLOB",
                       help="If set, only scan paths matching these globs (repeatable)")
    scope.add_argument("--no-db-peek", dest="db_peek", action="store_false",
                       help="Don't open databases to list tables or scan row data for secrets")
    scope.add_argument("--db-max-rows", type=int, default=5000,
                       help="Rows sampled per table when scanning database content (def 5000)")
    scope.add_argument("--follow-links", action="store_true")
    scope.add_argument("--quick", action="store_true",
                      help="Fast, limited profile (small files only, no strings/OCR) — "
                           "the default is already maximal/exhaustive")
    scope.add_argument("--deep", action="store_true", help=argparse.SUPPRESS)  # kept: already the default

    git = p.add_argument_group("git")
    git.add_argument("--git", action="store_true", help="Force git-history scan")
    git.add_argument("--no-git-history", dest="git_history", action="store_false")

    ver = p.add_argument_group("verification")
    ver.add_argument("--no-verify", dest="verify", action="store_false",
                     help="Disable live verification (on by default; unverifiable findings are still reported)")
    ver.add_argument("--no-ip-probe", dest="probe_ips", action="store_false",
                     help="Do not TCP-probe / reverse-resolve discovered IPs to check they are real hosts")
    ver.add_argument("--only-verified", action="store_true", help="Show only LIVE credentials")

    rules = p.add_argument_group("rules & baseline")
    rules.add_argument("--rules", action="append", default=[], metavar="FILE",
                       help="YAML/JSON rules file (repeatable)")
    rules.add_argument("--allowlist", default="", help="File with regexes to ignore")
    rules.add_argument("--no-default-rules", action="store_true", help="Use only custom rules")
    rules.add_argument("--baseline", default="", metavar="FILE",
                       help="Suppress findings already present in this baseline")
    rules.add_argument("--write-baseline", default="", metavar="FILE",
                       help="Write current fingerprints to this baseline file")

    ai = p.add_argument_group("local AI (bundled model, Ollama fallback)")
    ai.add_argument("--no-ai", dest="ai", action="store_false",
                    help="Disable the local AI (match judging, asset filtering and triage summary)")
    ai.add_argument("--ai-model", default="", help="Ollama model to use (default: first available)")
    ai.add_argument("--ai-gguf", default="", help="Use this .gguf model file for the bundled AI")
    ai.add_argument("--ai-max-calls", type=int, default=4000,
                    help="Max model calls spent judging ambiguous matches (default 4000)")
    ai.add_argument("--ai-url", default="http://localhost:11434", help="Ollama base URL")

    p.add_argument("--html-max", type=int, default=50000,
                   help="Max findings embedded in the HTML report, highest severity first (0=all; "
                        "extra findings go to an auto-written CSV)")
    perf = p.add_argument_group("performance")
    perf.add_argument("--workers", type=int, default=0, help="Worker count (0=auto)")
    perf.add_argument("--file-timeout", type=int, default=120,
                      help="Max seconds per file before skipping it (0=no limit)")
    perf.add_argument("--threads", action="store_true", help="Use threads instead of processes")
    perf.add_argument("--no-autoinstall", dest="autoinstall", action="store_false")

    smb = p.add_argument_group("smb")
    smb.add_argument("--smb-user", default="")
    smb.add_argument("--smb-pass", default="")
    smb.add_argument("--smb-domain", default="")
    smb.add_argument("--smb-port", type=int, default=445)
    smb.add_argument("--smb-all", action="store_true", help="Also download large files")

    s3 = p.add_argument_group("s3")
    s3.add_argument("--s3-region", default="")
    s3.add_argument("--s3-all", action="store_true")

    web = p.add_argument_group("web")
    web.add_argument("--web-timeout", type=int, default=10,
                     help="Per-request timeout in seconds for a web target (def 10)")
    web.add_argument("--web-max-resources", type=int, default=60,
                     help="Max fetched resources per live host (def 60)")
    web.add_argument("--web-concurrency", type=int, default=4,
                     help="Hosts fetched in parallel from a surface report (def 4)")
    web.add_argument("--no-web-probe-common-paths", dest="web_probe_common_paths",
                     action="store_false",
                     help="Don't probe common sensitive paths (.env, .git/config, ...) "
                          "on a web target, only fetch the page and its linked assets")

    p.add_argument("--no-prompt", action="store_true",
                   help="don't interactively ask how thorough a web scan should be — just use "
                        "the flags given (default behavior is used automatically anyway when "
                        "not run from a terminal, e.g. in scripts/CI)")
    p.add_argument("--update", action="store_true",
                   help="pull the latest commits into this editable install right now and exit "
                        "(works from anywhere exhume is on PATH; no target needed)")

    p.set_defaults(db_peek=True, git_history=True, autoinstall=True, ocr=True, ai=True, verify=True,
                   scan_strings=True, web_probe_common_paths=True)
    return p


def _find_repo_root(start_file: str) -> str | None:
    d = os.path.dirname(os.path.abspath(start_file))
    for _ in range(6):
        if os.path.isdir(os.path.join(d, ".git")):
            return d
        parent = os.path.dirname(d)
        if parent == d:
            return None
        d = parent
    return None


def _run_update() -> int:
    """`exhume --update`: pull the latest commits right now, regardless of the once-a-day
    check's cache or whether this is an interactive terminal — the explicit, on-demand escape
    hatch for "I'm on PATH via pipx, I don't remember/care where the repo lives, just update"."""
    repo_root = _find_repo_root(__file__)
    if repo_root is None:
        eprint(f"{Colors.R}Not an editable git install — nothing to pull. Reinstall with "
               f"`pipx install --force git+https://github.com/Sampeerez/exhume` instead.{Colors.END}")
        return 1
    eprint(f"{Colors.CY}Pulling latest changes into {repo_root} ...{Colors.END}")
    result = subprocess.run(["git", "-C", repo_root, "pull", "--ff-only"])
    return result.returncode


def _check_for_updates(no_prompt: bool) -> None:
    """An editable install (``pipx install -e`` / ``pip install -e``) runs straight off this git
    clone, so pulling is the entire update story — no reinstall needed. Checks origin's default
    branch HEAD against the local one, at most once a day, and offers to pull if they differ.
    Silently skipped for frozen (non-git) installs, non-interactive runs, or when offline."""
    if no_prompt or not (sys.stdin.isatty() and sys.stdout.isatty()):
        return
    repo_root = _find_repo_root(__file__)
    if repo_root is None:
        return
    cache_file = os.path.join(repo_root, ".git", ".last_update_check")
    try:
        if os.path.exists(cache_file) and time.time() - os.path.getmtime(cache_file) < 86400:
            return
        with open(cache_file, "w", encoding="utf-8"):
            pass
    except OSError:
        pass
    try:
        local = subprocess.run(["git", "-C", repo_root, "rev-parse", "HEAD"],
                                capture_output=True, text=True, timeout=3, check=True).stdout.strip()
        remote_out = subprocess.run(["git", "-C", repo_root, "ls-remote", "origin", "HEAD"],
                                     capture_output=True, text=True, timeout=5, check=True).stdout
        remote = remote_out.split()[0] if remote_out.split() else ""
    except (subprocess.SubprocessError, OSError):
        return
    if not local or not remote or local == remote:
        return
    eprint(f"{Colors.Y}A newer version of exhume is available upstream — this install tracks "
           f"the git repo directly, so a pull is the whole update.{Colors.END}")
    try:
        choice = input(f"{Colors.BOLD}Pull it now? [y/N] > {Colors.END}").strip().lower()
    except (EOFError, KeyboardInterrupt):
        choice = ""
    if choice == "y":
        subprocess.run(["git", "-C", repo_root, "pull", "--ff-only"])
        eprint(f"{Colors.GR}Updated. Re-run the command to use the new version.{Colors.END}\n")


def _interactive_web_prompt(args: argparse.Namespace, raw_argv: list[str]) -> None:
    """When scanning a web target or a surface report from a real terminal, with none of the
    web-thoroughness flags given explicitly, ask once instead of silently picking a side.
    Skipped for non-web targets and any non-interactive invocation (scripts/CI get today's
    plain defaults, same as always)."""
    if not (web_src.is_web_target(args.target) or web_src.is_surface_report_target(args.target)):
        return
    explicit_flags = ("--web-timeout", "--web-max-resources", "--web-concurrency")
    if args.no_prompt or any(f in raw_argv for f in explicit_flags):
        return
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return

    eprint(f"\n{Colors.CY}{Colors.BOLD}How thorough should this web scan be?{Colors.END}")
    eprint(f"  {Colors.BOLD}[1]{Colors.END} Standard (default) — up to 60 resources per live "
           f"host, 4 hosts fetched in parallel.")
    eprint(f"  {Colors.BOLD}[2]{Colors.END} Maximum — up to 300 resources per live host, 10 "
           f"hosts fetched in parallel (slower, more complete).")
    try:
        choice = input(f"{Colors.BOLD}[1/2, Enter=1] > {Colors.END}").strip()
    except (EOFError, KeyboardInterrupt):
        choice = ""
    if choice == "2":
        args.web_max_resources = 300
        args.web_concurrency = 10
        eprint(f"{Colors.GR}Maximum mode.{Colors.END}\n")
    else:
        eprint(f"{Colors.GR}Standard mode.{Colors.END}\n")


def args_to_config(a: argparse.Namespace) -> Config:
    output_prefix = a.output if a.output else derive_output_prefix(a.target)
    cfg = Config(
        target=a.target, output_prefix=output_prefix,
        want_html=not a.no_html, want_json=a.json, want_sarif=a.sarif, want_csv=not a.no_csv,
        open_report=not a.no_open, max_size_mb=a.max_size, min_entropy=a.min_entropy,
        max_depth=a.max_depth, archive_max_mb=a.archive_max_mb, archive_max_files=a.archive_max_files,
        follow_links=a.follow_links, scan_strings=a.scan_strings, ocr=a.ocr, db_peek=a.db_peek,
        db_max_rows=a.db_max_rows,
        git_history=a.git_history, force_git=a.git, exclude=list(a.exclude), include=list(a.include),
        verify=a.verify, probe_ips=a.probe_ips, only_verified=a.only_verified,
        rules_files=list(a.rules), allowlist_file=a.allowlist, no_default_rules=a.no_default_rules,
        baseline_file=a.baseline, write_baseline_file=a.write_baseline,
        ai=a.ai, ai_model=a.ai_model, ai_url=a.ai_url,
        ai_gguf=a.ai_gguf, ai_max_calls=a.ai_max_calls,
        workers=a.workers, file_timeout=a.file_timeout, html_max=a.html_max, use_processes=not a.threads,
        show_per_type=a.show, min_sev=a.min_sev,
        no_color=a.no_color, context_width=a.context, mask=a.mask, autoinstall=a.autoinstall,
        smb_user=a.smb_user, smb_pass=a.smb_pass, smb_domain=a.smb_domain,
        smb_port=a.smb_port, smb_all=a.smb_all, s3_region=a.s3_region, s3_all=a.s3_all,
        web_timeout=a.web_timeout, web_max_resources=a.web_max_resources,
        web_concurrency=a.web_concurrency, web_probe_common_paths=a.web_probe_common_paths,
    )
    cfg.apply_profile(quick=a.quick, deep=a.deep)
    return cfg


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    Colors.auto(args.no_color)
    if args.update:
        return _run_update()
    if args.target is None:
        parser.error("the following arguments are required: target")
    _check_for_updates(args.no_prompt)
    _interactive_web_prompt(args, sys.argv[1:] if argv is None else argv)
    cfg = args_to_config(args)

    if not cfg.no_color:
        eprint(f"{Colors.CY}{_BANNER}{Colors.END}")

    eprint(f"{Colors.CY}Preparing dependencies...{Colors.END}")
    have = resolve(cfg.autoinstall, cfg.ocr, quiet=not sys.stderr.isatty())
    missing = [k for k, v in have.items() if not v]
    if missing:
        eprint(f"{Colors.Y}Optional extras unavailable:{Colors.END} {', '.join(sorted(missing))}")
    if cfg.ocr and have.get("pytesseract") and not tesseract_available():
        if cfg.autoinstall and shutil.which("brew"):
            eprint(f"{Colors.CY}  installing tesseract (brew)...{Colors.END}")
        if cfg.autoinstall and install_system_tool("tesseract", lambda: tesseract_available(True)):
            eprint(f"{Colors.GR}OCR ready: tesseract installed.{Colors.END}")
        else:
            eprint(f"{Colors.Y}OCR unavailable: the Python package is installed but the `tesseract` "
                   f"system program isn't — images will be skipped (not text-searched). Install it "
                   f"with `brew install tesseract` (macOS) or `apt install tesseract-ocr` (Linux), "
                   f"pip can't install this one for you.{Colors.END}")
    if cfg.db_peek and not mdb_available():
        if cfg.autoinstall and shutil.which("brew"):
            eprint(f"{Colors.CY}  installing mdbtools (brew)...{Colors.END}")
            install_system_tool("mdbtools", mdb_available)
        if not mdb_available():
            eprint(f"{Colors.Y}Microsoft Access (.mdb/.accdb) files will be string-scanned instead "
                   f"of read structurally — install `mdbtools` (`brew install mdbtools` / "
                   f"`apt install mdbtools`) to also list their tables and columns.{Colors.END}")
    if cfg.verify:
        eprint(f"{Colors.Y}Live verification ON: discovered credentials will be tested against "
               f"provider APIs, and discovered IPs are probed to confirm they are real hosts. "
               f"Authorized audits only (--no-verify / --no-ip-probe to disable).{Colors.END}")

    scanner = Scanner(cfg)
    try:
        results = scanner.run()
    except (FileNotFoundError, RuntimeError) as exc:
        eprint(f"{Colors.R}Error: {exc}{Colors.END}")
        return 2
    except KeyboardInterrupt:
        eprint(f"\n{Colors.Y}Interrupted.{Colors.END}")
        return 130

    if not cfg.mask:
        eprint(f"{Colors.Y}Report shows REAL secret values (default). Use --mask for client-facing output.{Colors.END}")

    print_report(results, scanner.stats, cfg)
    for path in write_outputs(results, scanner.stats, cfg):
        label = path.rsplit(".", 1)[-1].upper()
        eprint(f"{Colors.G}{label}:{Colors.END} {path}")

    critical = sum(1 for r in results for f in r.findings if int(f.severity) >= 2 and not f.hidden)
    return 1 if critical else 0


if __name__ == "__main__":
    sys.exit(main())
