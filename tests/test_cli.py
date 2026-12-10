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


def test_find_repo_root_locates_git_dir(tmp_path):
    (tmp_path / ".git").mkdir()
    nested = tmp_path / "pkg" / "sub"
    nested.mkdir(parents=True)
    assert cli._find_repo_root(str(nested / "cli.py")) == str(tmp_path)


def test_find_repo_root_returns_none_without_a_git_dir(tmp_path):
    nested = tmp_path / "pkg" / "sub"
    nested.mkdir(parents=True)
    assert cli._find_repo_root(str(nested / "cli.py")) is None


def test_check_for_updates_skipped_with_no_prompt(monkeypatch):
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(cli, "_find_repo_root", lambda f: pytest.fail("should not look"))
    cli._check_for_updates(no_prompt=True)


def test_check_for_updates_skipped_when_not_a_tty(monkeypatch):
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False)
    monkeypatch.setattr(cli, "_find_repo_root", lambda f: pytest.fail("should not look"))
    cli._check_for_updates(no_prompt=False)


def test_check_for_updates_skipped_without_a_git_root(monkeypatch):
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(cli, "_find_repo_root", lambda f: None)
    monkeypatch.setattr(cli.subprocess, "run", lambda *a, **k: pytest.fail("should not run git"))
    cli._check_for_updates(no_prompt=False)


def test_check_for_updates_offers_pull_when_commits_differ(monkeypatch, tmp_path):
    (tmp_path / ".git").mkdir()
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(cli, "_find_repo_root", lambda f: str(tmp_path))

    pulled = []

    def fake_run(cmd, **kwargs):
        if cmd[3] == "ls-remote":
            return type("R", (), {"stdout": "deadbeef\tHEAD\n"})()
        if cmd[3] == "rev-parse":
            return type("R", (), {"stdout": "cafef00d\n"})()
        pulled.append(cmd)
        return type("R", (), {"stdout": ""})()

    monkeypatch.setattr(cli.subprocess, "run", fake_run)
    monkeypatch.setattr("builtins.input", lambda *a: "y")
    cli._check_for_updates(no_prompt=False)
    assert pulled and pulled[0][-2:] == ["pull", "--ff-only"]


def test_check_for_updates_skips_pull_when_commits_match(monkeypatch, tmp_path):
    (tmp_path / ".git").mkdir()
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(cli, "_find_repo_root", lambda f: str(tmp_path))

    def fake_run(cmd, **kwargs):
        if cmd[3] == "ls-remote":
            return type("R", (), {"stdout": "cafef00d\tHEAD\n"})()
        return type("R", (), {"stdout": "cafef00d\n"})()

    monkeypatch.setattr(cli.subprocess, "run", fake_run)
    monkeypatch.setattr("builtins.input", lambda *a: pytest.fail("should not prompt"))
    cli._check_for_updates(no_prompt=False)


def test_main_update_pulls_and_exits_without_scanning(monkeypatch, tmp_path):
    (tmp_path / ".git").mkdir()
    monkeypatch.setattr(cli, "_find_repo_root", lambda f: str(tmp_path))
    calls = []
    monkeypatch.setattr(cli.subprocess, "run", lambda cmd, **k: calls.append(cmd) or type(
        "R", (), {"returncode": 0})())
    monkeypatch.setattr(cli, "Scanner", lambda cfg: pytest.fail("should not scan"))
    rc = cli.main(["--update"])
    assert rc == 0
    assert calls and calls[0][-2:] == ["pull", "--ff-only"]


def test_main_update_without_a_git_root_errors(monkeypatch, capsys):
    monkeypatch.setattr(cli, "_find_repo_root", lambda f: None)
    rc = cli.main(["--update"])
    assert rc == 1
    assert "pipx install --force" in capsys.readouterr().err


def test_main_requires_target_without_update(capsys):
    with pytest.raises(SystemExit):
        cli.main([])
    assert "target" in capsys.readouterr().err
