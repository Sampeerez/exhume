"""Scan configuration. Picklable dataclass (safe for multiprocessing).

Holds no non-serializable objects (no compiled regex, no file handles); rule
paths are passed as strings and each worker loads/compiles on demand.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field


@dataclass
class Config:
    # --- Target & output ---
    target: str = "."
    output_prefix: str = "exhume_report"
    want_html: bool = True
    want_json: bool = False
    want_sarif: bool = False
    want_csv: bool = True
    open_report: bool = True

    # --- Scan scope ---
    # The defaults are already maximal/exhaustive (no size cap, strings everywhere, OCR when
    # available) — --quick is the opt-in trade-off for speed, not the other way around.
    max_size_mb: int = 0        # 0 = no limit
    min_entropy: float = 3.8
    max_depth: int = 6
    archive_max_mb: int = 1024
    archive_max_files: int = 20000
    follow_links: bool = False
    scan_strings: bool = True
    ocr: bool = True            # OCR images when tesseract is available (auto-skips if not)
    db_peek: bool = True
    db_max_rows: int = 5000     # rows sampled per table when scanning database CONTENT for secrets
    git_history: bool = True
    force_git: bool = False
    exclude: list[str] = field(default_factory=list)   # path globs to skip
    include: list[str] = field(default_factory=list)   # if set, only matching paths

    # --- Active verification ---
    probe_ips: bool = True      # with verify on: TCP-probe/reverse-DNS every discovered IP
    verify: bool = True         # verify credentials against provider APIs when possible
    only_verified: bool = False

    # --- Rules & allowlist ---
    rules_files: list[str] = field(default_factory=list)
    allowlist_file: str = ""
    no_default_rules: bool = False

    # --- Baseline (re-audit diffing) ---
    baseline_file: str = ""        # suppress findings already present here
    write_baseline_file: str = ""  # write current fingerprints here

    # --- Local AI triage (Ollama) ---
    ai: bool = True                # attempt local-AI triage if a model is reachable
    ai_model: str = ""             # specific model (blank = first available)
    ai_url: str = "http://localhost:11434"
    ai_gguf: str = ""              # custom .gguf model file for the bundled engine
    ai_max_calls: int = 4000       # cap on model calls for judging matches

    # --- Performance ---
    workers: int = 0            # 0 => auto
    use_processes: bool = True  # true multi-core
    file_timeout: int = 120     # seconds per entry (0 = no limit); avoids hangs on pathological files

    # --- Presentation ---
    show_per_type: int = 8
    min_sev: str = "all"        # all|medium|high|critical
    no_color: bool = False
    context_width: int = 64     # chars on each side of the match in the context
    html_max: int = 50000       # max findings embedded in the HTML report (0 = all)
    mask: bool = False          # mask secret values (for client-facing reports)

    # --- Dependencies ---
    autoinstall: bool = True

    # --- SMB ---
    smb_user: str = ""
    smb_pass: str = ""
    smb_domain: str = ""
    smb_port: int = 445
    smb_all: bool = False

    # --- S3 ---
    s3_region: str = ""
    s3_all: bool = False

    # --- Web (live URL / surface report) ---
    web_timeout: int = 10
    web_max_resources: int = 60        # per host, keeps this best-effort, not an aggressive spider
    web_concurrency: int = 4           # hosts fetched in parallel from a surface report; each
                                        # host already runs its own small per-host fetch pool, so
                                        # this stays modest to avoid overloading one target/WAF
    web_probe_common_paths: bool = True

    def resolved_workers(self) -> int:
        if self.workers and self.workers > 0:
            return self.workers
        cpu = os.cpu_count() or 4
        return cpu if self.use_processes else min(32, cpu * 4)

    @property
    def max_bytes(self) -> int | None:
        # 0 means "no limit" (--max-size 0 / the --deep profile) -> None, not some huge
        # sentinel int: file.read(N) for an enormous N can itself raise MemoryError trying to
        # size a buffer up front, even when the real file is tiny. file.read() with no argument
        # reads to EOF efficiently instead, so every caller must treat None as "no cap".
        return self.max_size_mb * 1024 * 1024 if self.max_size_mb > 0 else None

    def apply_profile(self, quick: bool = False, deep: bool = False) -> None:
        if quick:
            self.max_depth = min(self.max_depth, 2)
            self.scan_strings = False
            self.ocr = False
            if self.max_size_mb == 0 or self.max_size_mb > 25:
                self.max_size_mb = 25
        if deep:
            self.scan_strings = True
            self.ocr = True
            self.max_depth = max(self.max_depth, 6)
            # "Exhaustive" means exhaustive: no size cap, unless the user explicitly asked
            # for a bigger one than the old 300MB floor (then their number wins, same as before).
            if self.max_size_mb != 0 and self.max_size_mb < 300:
                self.max_size_mb = 0
