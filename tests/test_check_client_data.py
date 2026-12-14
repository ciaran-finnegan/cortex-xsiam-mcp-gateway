"""Tests for scripts/check_client_data.py using synthetic patterns only."""

from __future__ import annotations

import os
import shutil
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


def test_changed_file_is_checked_in_full(repo: Path, denylist: Path) -> None:
    (repo / "old.txt").write_text("examplecorp\n")
    run(repo, "git", "add", "old.txt")
    run(repo, "git", "-c", "core.hooksPath=/dev/null", "commit", "-q", "-m", "old")
    (repo / "old.txt").write_text("examplecorp\nclean addition\n")
    run(repo, "git", "add", "old.txt")
    # the whole post-image is scanned, so pre-existing text in a touched file is reported
    assert check(repo, denylist, "--staged").returncode == 1
    run(repo, "git", "reset", "-q")
    assert check(repo, denylist, "--staged").returncode == 0  # untouched files are not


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


def test_commit_message_comment_lines_are_scanned(repo: Path, denylist: Path, tmp_path: Path) -> None:
    msg = tmp_path / "MSG"
    msg.write_text("fix things\n\n# examplecorp in a comment line\n")
    result = check(repo, denylist, "--commit-msg", str(msg))
    assert result.returncode == 1
    assert "commit message:3" in result.stderr
    msg.write_text("fix things\n# generic comment\n")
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


# --- fix round: history, push refs, whole-file scanning, path redaction -------------


def commit(repo: Path, message: str = "c") -> str:
    run(repo, "git", "-c", "core.hooksPath=/dev/null", "commit", "-q", "-m", message)
    return run(repo, "git", "rev-parse", "HEAD").stdout.strip()


def add_commit(repo: Path, name: str, content: str | bytes, message: str = "c") -> str:
    stage(repo, name, content)
    return commit(repo, message)


def test_range_catches_text_added_then_removed(repo: Path, denylist: Path) -> None:
    run(repo, "git", "checkout", "-q", "-b", "feature")
    add_commit(repo, "a.txt", "examplecorp\n")
    run(repo, "git", "rm", "-q", "a.txt")
    commit(repo, "remove")
    assert run(repo, "git", "diff", "--stat", "main..HEAD").stdout == ""
    result = check(repo, denylist, "--range", "main..HEAD")
    assert result.returncode == 1
    assert "a.txt:1" in result.stderr


def test_range_catches_file_name_later_renamed(repo: Path, denylist: Path) -> None:
    run(repo, "git", "checkout", "-q", "-b", "feature")
    add_commit(repo, "examplecorp-plan.txt", "clean\n")
    run(repo, "git", "mv", "examplecorp-plan.txt", "plan.txt")
    commit(repo, "rename")
    result = check(repo, denylist, "--range", "main..HEAD")
    assert result.returncode == 1
    assert "(file name)" in result.stderr


def test_range_catches_blocked_file_added_then_deleted(repo: Path, denylist: Path) -> None:
    run(repo, "git", "checkout", "-q", "-b", "feature")
    add_commit(repo, "x.docx", b"PK\x00\x01")
    run(repo, "git", "rm", "-q", "x.docx")
    commit(repo, "drop")
    assert check(repo, denylist, "--range", "main..HEAD").returncode == 1


def test_range_scans_every_commit_message_including_comment_lines(repo: Path, denylist: Path) -> None:
    run(repo, "git", "checkout", "-q", "-b", "feature")
    add_commit(repo, "a.txt", "ok\n", "first\n\n#examplecorp")
    add_commit(repo, "b.txt", "ok\n", "second")
    result = check(repo, denylist, "--range", "main..HEAD")
    assert result.returncode == 1
    assert "message:3" in result.stderr


def test_range_catches_text_in_merged_side_branch(repo: Path, denylist: Path) -> None:
    run(repo, "git", "checkout", "-q", "-b", "side")
    add_commit(repo, "s.txt", "examplecorp\n")
    run(repo, "git", "checkout", "-q", "main")
    add_commit(repo, "m.txt", "ok\n")
    run(repo, "git", "-c", "core.hooksPath=/dev/null", "merge", "-q", "--no-ff", "-m", "merge", "side")
    assert check(repo, denylist, "--range", "main~1..HEAD").returncode == 1


@pytest.mark.parametrize(
    "content",
    [
        b"ok\rexamplecorp\r",
        b"ok\x0cexamplecorp\n",
        "ok\u2028examplecorp\n".encode(),
        "ok\u0085examplecorp\n".encode(),
        b"ok\x1cexamplecorp\n",
        b"++ /dev/null\nexamplecorp\n",
        b"++ b/x\n+examplecorp\n",
        b"\x00\x01 examplecorp \x02",
        "examplecorp\n".encode("utf-16"),
        "examplecorp\n".encode("utf-16-le"),
        "examplecorp\n".encode("utf-16-be"),
        "caf\xe9 examplecorp\n".encode("latin-1"),
        b"no trailing newline examplecorp",
    ],
)
def test_whole_file_scan_cannot_be_hidden(repo: Path, denylist: Path, content: bytes) -> None:
    stage(repo, "f.txt", content)
    assert check(repo, denylist, "--staged").returncode == 1
    commit(repo)
    assert check(repo, denylist, "--all").returncode == 1
    assert check(repo, denylist, "--range", "HEAD~1..HEAD").returncode == 1


def test_diff_attribute_and_binary_attribute_do_not_hide_text(repo: Path, denylist: Path) -> None:
    (repo / ".gitattributes").write_text("*.dat -diff\n*.bin binary\n*.txt diff=nope\n")
    run(repo, "git", "add", ".gitattributes")
    run(repo, "git", "config", "diff.nope.textconv", "true")
    commit(repo, "attrs")
    for name in ("a.dat", "b.bin", "c.txt"):
        stage(repo, name, "examplecorp\n")
        assert check(repo, denylist, "--staged").returncode == 1, name
        run(repo, "git", "reset", "-q")
        (repo / name).unlink()


def test_extra_blocked_extensions(repo: Path, denylist: Path) -> None:
    for ext in (".doc", ".xls", ".ppt", ".rtf", ".zip", ".7z", ".pst", ".har", ".sqlite"):
        stage(repo, f"f{ext}", b"x")
        assert "blocked file type" in check(repo, denylist, "--staged").stderr, ext
        run(repo, "git", "reset", "-q")


def test_matching_path_is_hashed_not_printed(repo: Path, denylist: Path) -> None:
    stage(repo, "examplecorp-notes.txt", "examplecorp inside\n")
    stage(repo, "examplecorp-report.pdf", b"x")
    result = check(repo, denylist, "--staged")
    assert result.returncode == 1
    assert "examplecorp" not in (result.stdout + result.stderr).lower()
    assert "<path sha256:" in result.stderr
    assert "private denylist line 3" in result.stderr
    commit(repo, "paths")
    for mode in (["--all"], ["--range", "HEAD~1..HEAD"]):
        out = check(repo, denylist, *mode)
        assert out.returncode == 1
        assert "examplecorp" not in (out.stdout + out.stderr).lower()
        assert "<path sha256:" in out.stderr


def test_non_matching_path_is_still_shown(repo: Path, denylist: Path) -> None:
    stage(repo, "dir/notes.txt", "examplecorp\n")
    assert "dir/notes.txt:1" in check(repo, denylist, "--staged").stderr


def test_non_utf8_denylist_fails_closed_without_traceback(repo: Path, tmp_path: Path) -> None:
    bad = tmp_path / "latin.txt"
    bad.write_bytes(b"caf\xe9corp\n")
    stage(repo, "a.txt", "clean\n")
    result = check(repo, bad, "--staged")
    assert result.returncode == 1
    assert "not valid UTF-8" in result.stderr
    assert "Traceback" not in result.stderr


def test_unreadable_denylist_fails_closed_without_traceback(repo: Path, tmp_path: Path) -> None:
    result = check(repo, tmp_path, "--staged")  # a directory
    assert result.returncode == 1
    assert "Traceback" not in result.stderr


# --- pre-push ------------------------------------------------------------------------

ZERO = "0" * 40


def push_check(repo: Path, denylist: Path, stdin: str = "", **env: str) -> subprocess.CompletedProcess[str]:
    full_env = {k: v for k, v in os.environ.items() if not k.startswith(("CLIENT_DATA_", "PRE_COMMIT_"))}
    full_env["CLIENT_DATA_DENYLIST"] = str(denylist)
    full_env.update(env)
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--pre-push"],
        cwd=repo,
        env=full_env,
        input=stdin,
        capture_output=True,
        text=True,
        check=False,
    )


def head(repo: Path, ref: str = "HEAD") -> str:
    return run(repo, "git", "rev-parse", ref).stdout.strip()


def test_pre_push_stdin_new_branch_checks_commits_no_remote_has(repo: Path, denylist: Path, tmp_path: Path) -> None:
    bare = tmp_path / "remote.git"
    run(tmp_path, "git", "init", "-q", "--bare", str(bare))
    run(repo, "git", "remote", "add", "origin", str(bare))
    run(repo, "git", "push", "-q", "origin", "main")
    run(repo, "git", "fetch", "-q", "origin")
    run(repo, "git", "checkout", "-q", "-b", "other")
    add_commit(repo, "a.txt", "examplecorp\n")
    run(repo, "git", "checkout", "-q", "main")  # clean branch checked out, other is pushed
    line = f"refs/heads/other {head(repo, 'other')} refs/heads/other {ZERO}\n"
    result = push_check(repo, denylist, line)
    assert result.returncode == 1
    assert "a.txt:1" in result.stderr


def test_pre_push_stdin_existing_branch_checks_remote_to_local(repo: Path, denylist: Path) -> None:
    base = head(repo)
    add_commit(repo, "a.txt", "fine\n")
    ok = f"refs/heads/main {head(repo)} refs/heads/main {base}\n"
    assert push_check(repo, denylist, ok).returncode == 0
    add_commit(repo, "b.txt", "examplecorp\n")
    bad = f"refs/heads/main {head(repo)} refs/heads/main {base}\n"
    assert push_check(repo, denylist, bad).returncode == 1
    only_new = f"refs/heads/main {head(repo)} refs/heads/main {head(repo, 'HEAD~1')}\n"
    assert push_check(repo, denylist, only_new).returncode == 1


def test_pre_push_checks_every_ref_and_skips_deletions(repo: Path, denylist: Path) -> None:
    base = head(repo)
    run(repo, "git", "checkout", "-q", "-b", "one")
    add_commit(repo, "a.txt", "fine\n")
    run(repo, "git", "checkout", "-q", "-b", "two", "main")
    add_commit(repo, "b.txt", "examplecorp\n")
    stdin = (
        f"refs/heads/one {head(repo, 'one')} refs/heads/one {base}\n"
        f"refs/heads/two {head(repo, 'two')} refs/heads/two {base}\n"
    )
    assert push_check(repo, denylist, stdin).returncode == 1
    deletion = f"(delete) {ZERO} refs/heads/gone {head(repo, 'two')}\n"
    assert push_check(repo, denylist, deletion).returncode == 0


def test_pre_push_catches_history_that_was_removed_again(repo: Path, denylist: Path) -> None:
    base = head(repo)
    add_commit(repo, "a.txt", "examplecorp\n")
    run(repo, "git", "rm", "-q", "a.txt")
    commit(repo, "remove")
    line = f"refs/heads/main {head(repo)} refs/heads/main {base}\n"
    assert push_check(repo, denylist, line).returncode == 1


def test_pre_push_env_vars_from_pre_commit(repo: Path, denylist: Path) -> None:
    base = head(repo)
    add_commit(repo, "a.txt", "examplecorp\n")
    result = push_check(repo, denylist, "", PRE_COMMIT_FROM_REF=base, PRE_COMMIT_TO_REF=head(repo))
    assert result.returncode == 1
    clean = push_check(repo, denylist, "", PRE_COMMIT_FROM_REF=head(repo), PRE_COMMIT_TO_REF=head(repo))
    assert clean.returncode == 0


def test_pre_push_with_nothing_to_send_passes(repo: Path, denylist: Path) -> None:
    # git passes no refs on stdin when there is nothing new to push.
    result = push_check(repo, denylist, "")
    assert result.returncode == 0
    assert "no refs" not in result.stderr


def test_pre_push_with_nothing_to_send_still_needs_the_denylist(repo: Path, tmp_path: Path) -> None:
    result = push_check(repo, tmp_path / "missing.txt", "")
    assert result.returncode == 1


def test_native_pre_push_hook_passes_an_up_to_date_push(repo: Path, denylist: Path, tmp_path: Path) -> None:
    bare = tmp_path / "remote.git"
    run(tmp_path, "git", "init", "-q", "--bare", str(bare))
    run(repo, "git", "remote", "add", "origin", str(bare))
    run(repo, "git", "push", "-q", "origin", "main")
    (repo / "scripts").mkdir()
    shutil.copy(SCRIPT, repo / "scripts" / "check_client_data.py")
    hook = repo / ".git" / "hooks" / "pre-push"
    shutil.copy(SCRIPT.parent / "git-hooks" / "pre-push", hook)
    hook.chmod(0o755)
    env = {**os.environ, "CLIENT_DATA_DENYLIST": str(denylist)}
    env.pop("CLIENT_DATA_CHECK", None)
    result = subprocess.run(["git", "push", "origin", "main"], cwd=repo, env=env, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert "no refs" not in result.stderr


def test_native_pre_push_hook_blocks_real_push(repo: Path, denylist: Path, tmp_path: Path) -> None:
    bare = tmp_path / "remote.git"
    run(tmp_path, "git", "init", "-q", "--bare", str(bare))
    run(repo, "git", "remote", "add", "origin", str(bare))
    run(repo, "git", "push", "-q", "origin", "main")
    (repo / "scripts").mkdir()
    shutil.copy(SCRIPT, repo / "scripts" / "check_client_data.py")
    hook = repo / ".git" / "hooks" / "pre-push"
    shutil.copy(SCRIPT.parent / "git-hooks" / "pre-push", hook)
    hook.chmod(0o755)
    run(repo, "git", "checkout", "-q", "-b", "other")
    add_commit(repo, "a.txt", "examplecorp\n")
    run(repo, "git", "checkout", "-q", "main")  # push a branch that is not checked out
    env = {**os.environ, "CLIENT_DATA_DENYLIST": str(denylist)}
    env.pop("CLIENT_DATA_CHECK", None)
    blocked = subprocess.run(
        ["git", "push", "origin", "other"], cwd=repo, env=env, capture_output=True, text=True, check=False
    )
    assert blocked.returncode != 0
    assert "possible client or tenant data" in blocked.stderr
    assert "examplecorp" not in blocked.stderr.lower().replace("examplecorp-", "")
    run(repo, "git", "checkout", "-q", "other")
    run(repo, "git", "rm", "-q", "a.txt")
    commit(repo, "remove")  # removed again, but history still holds it
    again = subprocess.run(
        ["git", "push", "origin", "other"], cwd=repo, env=env, capture_output=True, text=True, check=False
    )
    assert again.returncode != 0


# --- --paths: files on disk, such as a build that git does not track ---


def test_paths_reports_a_hit_in_a_file_on_disk(tmp_path: Path, denylist: Path) -> None:
    build = tmp_path / "build"
    (build / "nested").mkdir(parents=True)
    (build / "nested" / "notes.md").write_text("fine\nmentions ExampleCorp here\n")
    result = check(tmp_path, denylist, "--paths", str(build))
    assert result.returncode == 1
    assert "notes.md:2" in result.stderr
    assert "ExampleCorp" not in result.stderr and "examplecorp" not in result.stderr.lower()


def test_paths_passes_a_clean_tree(tmp_path: Path, denylist: Path) -> None:
    build = tmp_path / "build"
    build.mkdir()
    (build / "SKILL.md").write_text("placeholder host api-your-tenant" + SUFFIX + "\n")
    (build / "single.txt").write_text("nothing to see\n")
    result = check(tmp_path, denylist, "--paths", str(build), str(build / "single.txt"))
    assert result.returncode == 0, result.stderr


def test_paths_refuses_a_blocked_file_type(tmp_path: Path, denylist: Path) -> None:
    build = tmp_path / "build"
    build.mkdir()
    (build / "report.docx").write_bytes(b"not really a document")
    result = check(tmp_path, denylist, "--paths", str(build))
    assert result.returncode == 1
    assert "blocked file type" in result.stderr


def test_paths_scans_zip_members_instead_of_refusing_the_zip(tmp_path: Path, denylist: Path) -> None:
    import zipfile

    clean = tmp_path / "clean.zip"
    with zipfile.ZipFile(clean, "w") as archive:
        archive.writestr("skill/SKILL.md", "nothing to see\n")
    assert check(tmp_path, denylist, "--paths", str(clean)).returncode == 0

    dirty = tmp_path / "dirty.zip"
    with zipfile.ZipFile(dirty, "w") as archive:
        archive.writestr("skill/SKILL.md", "first\nhost " + REAL_HOST + "\n")
        archive.writestr("skill/attachment.pdf", b"%PDF")
    result = check(tmp_path, denylist, "--paths", str(dirty))
    assert result.returncode == 1
    assert "dirty.zip!skill/SKILL.md:2" in result.stderr
    assert "real-looking XSIAM API host" in result.stderr
    assert "dirty.zip!skill/attachment.pdf (file): generic rule: blocked file type" in result.stderr
    assert REAL_HOST not in result.stderr


def test_paths_treats_an_unreadable_zip_as_a_blocked_file(tmp_path: Path, denylist: Path) -> None:
    broken = tmp_path / "broken.zip"
    broken.write_bytes(b"not a zip")
    result = check(tmp_path, denylist, "--paths", str(broken))
    assert result.returncode == 1
    assert "blocked file type" in result.stderr


def test_paths_reports_an_oversized_zip_member_without_reading_it_whole(tmp_path: Path, denylist: Path, monkeypatch) -> None:
    import importlib.util
    import zipfile

    spec = importlib.util.spec_from_file_location("check_client_data_under_test", SCRIPT)
    assert spec and spec.loader
    ccd = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, ccd)  # dataclasses look their module up while loading
    spec.loader.exec_module(ccd)
    monkeypatch.setattr(ccd, "MAX_ZIP_MEMBER_BYTES", 16)
    archive_path = tmp_path / "big.zip"
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("skill/big.md", "x" * 1000)
        archive.writestr("skill/small.md", "ok\n")
    hits = ccd.check_paths([str(archive_path)], [])
    assert [hit.rule for hit in hits] == [ccd.RULE_TOO_LARGE]
    assert hits[0].location.endswith("big.zip!skill/big.md (file)")


def test_paths_does_not_follow_a_folder_link_out_of_the_tree(tmp_path: Path, denylist: Path) -> None:
    """Folders are walked without following links to folders, so a link out of the tree is not scanned."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "notes.md").write_text("mentions ExampleCorp here\n")
    build = tmp_path / "build"
    build.mkdir()
    (build / "SKILL.md").write_text("nothing to see\n")
    (build / "linked").symlink_to(outside, target_is_directory=True)
    result = check(tmp_path, denylist, "--paths", str(build))
    assert result.returncode == 0, result.stderr
    assert "notes.md" not in result.stderr
    # The same folder given directly is scanned.
    assert check(tmp_path, denylist, "--paths", str(outside)).returncode == 1


def test_paths_fails_on_a_missing_path(tmp_path: Path, denylist: Path) -> None:
    result = check(tmp_path, denylist, "--paths", str(tmp_path / "absent"))
    assert result.returncode == 1
    assert "path not found" in result.stderr
