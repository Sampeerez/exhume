"""Tests for the CLI's argument handling."""
from __future__ import annotations

import argparse

import pytest

from exhume import cli
from exhume.cli import args_to_config, build_parser, derive_output_prefix


def test_derive_output_prefix_from_folder(tmp_path):
    share = tmp_path / "copia_shares"
    share.mkdir()
    assert derive_output_prefix(str(share)) == "copia_shares_exhume_report"
    assert derive_output_prefix(str(share) + "/") == "copia_shares_exhume_report"


def test_derive_output_prefix_from_file(tmp_path):
    f = tmp_path / "backup.zip"
    f.write_text("x")
    assert derive_output_prefix(str(f)) == "backup_exhume_report"


def test_derive_output_prefix_sanitizes_unsafe_characters():
    assert derive_output_prefix("/abs/path/My Share!!") == "My_Share_exhume_report"


def test_derive_output_prefix_strips_remote_schemes():
    assert derive_output_prefix("smb://10.0.0.5/Finance") == "Finance_exhume_report"
    assert derive_output_prefix("docker://myapp:latest") == "myapp_latest_exhume_report"
    assert derive_output_prefix("s3://my-bucket/logs") == "logs_exhume_report"


def test_derive_output_prefix_falls_back_when_nothing_usable():
    assert derive_output_prefix("///") == "exhume_report"


def test_cli_uses_derived_prefix_by_default(tmp_path):
    share = tmp_path / "copia_shares"
    share.mkdir()
    parser = build_parser()
    cfg = args_to_config(parser.parse_args([str(share)]))
    assert cfg.output_prefix == "copia_shares_exhume_report"


def _web_prompt_args(target, **overrides):
    base = dict(target=target, no_prompt=False, web_max_resources=60, web_concurrency=4)
    base.update(overrides)
    return argparse.Namespace(**base)


def test_interactive_web_prompt_skipped_for_non_web_target(tmp_path, monkeypatch):
    monkeypatch.setattr("builtins.input", lambda *a: pytest.fail("should not prompt"))
    share = tmp_path / "copia_shares"
    share.mkdir()
    args = _web_prompt_args(str(share))
    cli._interactive_web_prompt(args, [str(share)])


def test_interactive_web_prompt_skipped_when_not_a_tty(monkeypatch):
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    args = _web_prompt_args("https://example.com")
    cli._interactive_web_prompt(args, ["https://example.com"])
    assert args.web_max_resources == 60 and args.web_concurrency == 4


def test_interactive_web_prompt_skipped_with_no_prompt_flag(monkeypatch):
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda *a: pytest.fail("should not prompt"))
    args = _web_prompt_args("https://example.com", no_prompt=True)
    cli._interactive_web_prompt(args, ["https://example.com", "--no-prompt"])


def test_interactive_web_prompt_skipped_when_tunable_already_given(monkeypatch):
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda *a: pytest.fail("should not prompt"))
    args = _web_prompt_args("https://example.com", web_concurrency=8)
    cli._interactive_web_prompt(args, ["https://example.com", "--web-concurrency", "8"])


def test_interactive_web_prompt_choice_2_raises_limits(monkeypatch):
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda *a: "2")
    args = _web_prompt_args("https://example.com")
    cli._interactive_web_prompt(args, ["https://example.com"])
    assert args.web_max_resources == 300 and args.web_concurrency == 10


def test_interactive_web_prompt_default_enter_keeps_standard(monkeypatch):
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda *a: "")
    args = _web_prompt_args("https://example.com")
    cli._interactive_web_prompt(args, ["https://example.com"])
    assert args.web_max_resources == 60 and args.web_concurrency == 4


def test_cli_respects_explicit_output_flag(tmp_path):
    share = tmp_path / "copia_shares"
    share.mkdir()
    parser = build_parser()
    cfg = args_to_config(parser.parse_args([str(share), "-o", "custom_name"]))
    assert cfg.output_prefix == "custom_name"
