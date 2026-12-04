"""Tests for scripts/check_client_data.py using synthetic patterns only."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check_client_data.py"

# Built from parts so this file never contains a realistic-looking host.
SUFFIX = ".xdr." + "us." + "paloaltonetworks" + ".com"
REAL_HOST = "api-" + "widgetsrus" + SUFFIX
PLACEHOLDER_HOST = "api-your-tenant" + SUFFIX


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    run(root, "git", "init", "-q", "-b", "main")
    run(root, "git", "config", "user.email", "t@example.test")
    run(root, "git", "config", "user.name", "t")
    run(root, "git", "config", "commit.gpgsign", "false")
    (root / "README.md").write_text("base\n")
    run(root, "git", "add", ".")
    run(root, "git", "commit", "-q", "-m", "base")
    return root


@pytest.fixture
def denylist(tmp_path: Path) -> Path:
    path = tmp_path / "denylist.txt"
    path.write_text(
        "# synthetic patterns\n"
        "\n"
        "examplecorp\n"
        r"(?-i:ACME)\d+" + "\n"
    )
    return path


def run(cwd: Path, *cmd: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=True)


def check(repo: Path, denylist: Path | None, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
    full_env = {k: v for k, v in os.environ.items() if not k.startswith("CLIENT_DATA_")}
    if denylist is not None:
        full_env["CLIENT_DATA_DENYLIST"] = str(denylist)
    full_env.update(env)
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        cwd=repo,
        env=full_env,
        capture_output=True,
        text=True,
        check=False,
    )


def stage(repo: Path, name: str, content: str | bytes) -> None:
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content)
    run(repo, "git", "add", name)


def test_staged_hit_blocks_and_reports_location(repo: Path, denylist: Path) -> None:
    stage(repo, "notes.txt", "line one\nmentions ExampleCorp here\n")
    result = check(repo, denylist, "--staged")
    assert result.returncode == 1
    assert "notes.txt:2" in result.stderr
    assert "private denylist line 3" in result.stderr


def test_clean_staged_passes(repo: Path, denylist: Path) -> None:
    stage(repo, "notes.txt", "nothing sensitive\n")
    assert check(repo, denylist, "--staged").returncode == 0


def test_only_added_lines_are_checked(repo: Path, denylist: Path) -> None:
    (repo / "old.txt").write_text("examplecorp\n")
    run(repo, "git", "add", "old.txt")
    run(repo, "git", "-c", "core.hooksPath=/dev/null", "commit", "-q", "-m", "old")
    (repo / "old.txt").write_text("examplecorp\nclean addition\n")
    run(repo, "git", "add", "old.txt")
    assert check(repo, denylist, "--staged").returncode == 0


def test_hit_in_file_name_blocks(repo: Path, denylist: Path) -> None:
    stage(repo, "examplecorp-notes.txt", "clean\n")
    result = check(repo, denylist, "--staged")
    assert result.returncode == 1
    assert "(file name)" in result.stderr


def test_commit_message_hit_blocks(repo: Path, denylist: Path, tmp_path: Path) -> None:
    msg = tmp_path / "MSG"
    msg.write_text("fix things for examplecorp\n")
    result = check(repo, denylist, "--commit-msg", str(msg))
    assert result.returncode == 1
    assert "commit message:1" in result.stderr


def test_clean_commit_message_passes_and_comments_ignored(repo: Path, denylist: Path, tmp_path: Path) -> None:
    msg = tmp_path / "MSG"
    msg.write_text("fix things\n# examplecorp in a git comment\n")
    assert check(repo, denylist, "--commit-msg", str(msg)).returncode == 0


def test_range_checks_diff_paths_and_messages(repo: Path, denylist: Path) -> None:
    run(repo, "git", "checkout", "-q", "-b", "feature")
    (repo / "a.txt").write_text("examplecorp\n")
    run(repo, "git", "add", "a.txt")
    run(repo, "git", "-c", "core.hooksPath=/dev/null", "commit", "-q", "-m", "add a")
    result = check(repo, denylist, "--range", "main..HEAD")
    assert result.returncode == 1
    assert "a.txt:1" in result.stderr

    run(repo, "git", "checkout", "-q", "main")
    run(repo, "git", "checkout", "-q", "-b", "msg")
    (repo / "b.txt").write_text("clean\n")
    run(repo, "git", "add", "b.txt")
    run(repo, "git", "-c", "core.hooksPath=/dev/null", "commit", "-q", "-m", "for examplecorp")
    result = check(repo, denylist, "--range", "main..HEAD")
    assert result.returncode == 1
    assert "message:1" in result.stderr


def test_range_clean_passes(repo: Path, denylist: Path) -> None:
    run(repo, "git", "checkout", "-q", "-b", "feature")
    (repo / "a.txt").write_text("fine\n")
    run(repo, "git", "add", "a.txt")
    run(repo, "git", "-c", "core.hooksPath=/dev/null", "commit", "-q", "-m", "add a")
    assert check(repo, denylist, "--range", "main..HEAD").returncode == 0


def test_all_scans_tracked_files_at_head(repo: Path, denylist: Path) -> None:
    assert check(repo, denylist, "--all").returncode == 0
    (repo / "x.txt").write_text("hello\nexamplecorp\n")
    run(repo, "git", "add", "x.txt")
    run(repo, "git", "-c", "core.hooksPath=/dev/null", "commit", "-q", "-m", "x")
    result = check(repo, denylist, "--all")
    assert result.returncode == 1
    assert "x.txt:2" in result.stderr


def test_case_insensitive_by_default_and_inline_case_sensitive(repo: Path, denylist: Path) -> None:
    stage(repo, "a.txt", "EXAMPLECORP\n")
    assert check(repo, denylist, "--staged").returncode == 1
    run(repo, "git", "reset", "-q")
    stage(repo, "b.txt", "acme42\n")
    assert check(repo, denylist, "--staged").returncode == 0
    stage(repo, "c.txt", "ACME42\n")
    assert check(repo, denylist, "--staged").returncode == 1


@pytest.mark.parametrize("ext", [".docx", ".xlsx", ".pptx", ".pdf", ".msg", ".eml", ".pcap", ".pcapng", ".evtx", ".PDF"])
def test_blocked_extension(repo: Path, denylist: Path, ext: str) -> None:
    stage(repo, f"files/report{ext}", b"\x00\x01binary")
    result = check(repo, denylist, "--staged")
    assert result.returncode == 1
    assert "blocked file type" in result.stderr


def test_placeholder_host_allowed_and_real_host_blocked(repo: Path, denylist: Path) -> None:
    stage(repo, "ok.md", f"https://{PLACEHOLDER_HOST}\n")
    assert check(repo, denylist, "--staged").returncode == 0
    stage(repo, "bad.md", f"https://{REAL_HOST}/public_api\n")
    result = check(repo, denylist, "--staged")
    assert result.returncode == 1
    assert "bad.md:1" in result.stderr
    assert "ok.md" not in result.stderr


def test_missing_denylist_fails_closed(repo: Path, tmp_path: Path) -> None:
    stage(repo, "a.txt", "clean\n")
    result = check(repo, tmp_path / "does-not-exist.txt", "--staged")
    assert result.returncode == 1
    assert "CLIENT_DATA_CHECK=off" in result.stderr


def test_empty_denylist_fails_closed(repo: Path, tmp_path: Path) -> None:
    empty = tmp_path / "empty.txt"
    empty.write_text("# only a comment\n\n")
    assert check(repo, empty, "--staged").returncode == 1


def test_invalid_regex_fails_with_line_number(repo: Path, tmp_path: Path) -> None:
    bad = tmp_path / "bad.txt"
    bad.write_text("fine\n(unclosed\n")
    result = check(repo, bad, "--staged")
    assert result.returncode == 1
    assert "line 2" in result.stderr


def test_check_off_skips_with_warning(repo: Path, tmp_path: Path) -> None:
    stage(repo, "a.txt", "examplecorp\n")
    result = check(repo, tmp_path / "missing.txt", "--staged", CLIENT_DATA_CHECK="off")
    assert result.returncode == 0
    assert "skipped" in result.stderr


def test_matched_text_never_printed(repo: Path, denylist: Path, tmp_path: Path) -> None:
    stage(repo, "a.txt", "see ExampleCorp and ACME99 and " + REAL_HOST + "\n")
    msg = tmp_path / "MSG"
    msg.write_text("examplecorp\n")
    outputs = [
        check(repo, denylist, "--staged"),
        check(repo, denylist, "--commit-msg", str(msg)),
    ]
    for result in outputs:
        assert result.returncode == 1
        combined = (result.stdout + result.stderr).lower()
        for secret in ("examplecorp", "acme99", "widgetsrus"):
            assert secret not in combined
