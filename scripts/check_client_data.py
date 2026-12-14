#!/usr/bin/env python3
"""Block client or tenant data from being committed or pushed.

Client-specific patterns are private and live outside the repository, in a
file with one Python regular expression per line (``#`` starts a comment).
Patterns are matched case-insensitively; use ``(?-i:...)`` for a
case-sensitive part. The default location is
``~/.config/cortex-xsiam-mcp-gateway/client-denylist.txt`` and can be changed
with the ``CLIENT_DATA_DENYLIST`` environment variable.

A small set of generic checks is built in: office, document, mail and packet
capture file types, and real-looking Cortex XSIAM API hosts.

On a hit the script prints the location and the rule (the denylist line
number, or the generic rule name). It never prints the matched text.

Set ``CLIENT_DATA_CHECK=off`` to skip the check (for outside contributors who
hold no client data). A missing or empty denylist otherwise fails the check.

Modes (exactly one):
  --staged           the staged version of each changed file, and its path
  --commit-msg FILE  a commit message file (every line, comments included)
  --range A..B       every commit in the range: its message, the paths it adds
                     or changes and the full content of each of those files
  --pre-push         the ranges git is pushing, read from git's pre-push stdin
                     (``<local ref> <local sha> <remote ref> <remote sha>``)
                     or, with no stdin, ``PRE_COMMIT_FROM_REF`` and
                     ``PRE_COMMIT_TO_REF``; deletions are skipped and a new
                     branch is checked from the commits no remote has
  --all              every tracked file at HEAD
  --paths PATH...    files and folders on disk, walked recursively, such as a
                     build output that git does not track. A ``.zip`` is opened
                     and each member's name and content are checked instead of
                     refusing the file type; a file that is not a readable zip
                     still fails the blocked file type rule

Files are scanned as whole blobs (never parsed from diff text), decoded as
UTF-8, UTF-16 (with or without a BOM) and Latin-1, so binary files, odd line
endings and ``-diff`` attributes cannot hide text. A path that itself matches
the denylist is shown as a short hash, not as text.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import subprocess
import sys
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

DEFAULT_DENYLIST = "~/.config/cortex-xsiam-mcp-gateway/client-denylist.txt"

BLOCKED_EXTENSIONS = frozenset(
    {
        ".docx",
        ".xlsx",
        ".pptx",
        ".pdf",
        ".msg",
        ".eml",
        ".pcap",
        ".pcapng",
        ".evtx",
        ".doc",
        ".xls",
        ".ppt",
        ".rtf",
        ".odt",
        ".ods",
        ".odp",
        ".zip",
        ".7z",
        ".pst",
        ".ost",
        ".har",
        ".cap",
        ".sqlite",
        ".sqlite3",
    }
)

# <name>.xdr.<region>.paloaltonetworks.com, with an optional "api-" prefix.
XSIAM_HOST = re.compile(
    r"(?<![a-z0-9-])([a-z0-9][a-z0-9-]*)\.xdr\.[a-z0-9-]+\.paloaltonetworks\.com",
    re.IGNORECASE,
)
PLACEHOLDER_WORDS = frozenset(
    {
        "example",
        "examples",
        "your",
        "yourtenant",
        "tenant",
        "tenants",
        "test",
        "tests",
        "sample",
        "placeholder",
        "demo",
        "dummy",
        "fake",
        "unit",
        "acme",
        "changeme",
        "foo",
        "bar",
        "xxx",
        "name",
        "mytenant",
        "redacted",
        "host",
        "hostname",
    }
)

RULE_EXTENSION = "generic rule: blocked file type"
RULE_HOST = "generic rule: real-looking XSIAM API host"
RULE_TOO_LARGE = "generic rule: zip member too large to scan"

#: The largest zip member ``--paths`` reads. A bigger one (or one that inflates past this) is a
#: hit rather than read whole, so a hostile archive cannot exhaust memory.
MAX_ZIP_MEMBER_BYTES = 64 * 1024 * 1024


@dataclass(frozen=True)
class Pattern:
    line_no: int
    regex: re.Pattern[str]


@dataclass(frozen=True)
class Hit:
    location: str
    rule: str


class ConfigError(Exception):
    pass


def load_denylist(path: Path) -> list[Pattern]:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"private denylist not readable ({exc.strerror or 'error'})") from exc
    except UnicodeError as exc:
        raise ConfigError("private denylist is not valid UTF-8 text") from exc
    patterns: list[Pattern] = []
    for line_no, line in enumerate(raw.splitlines(), start=1):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        try:
            patterns.append(Pattern(line_no, re.compile(text, re.IGNORECASE)))
        except re.error as exc:
            raise ConfigError(f"private denylist line {line_no} is not a valid regex ({exc.msg})") from exc
    if not patterns:
        raise ConfigError("private denylist has no patterns")
    return patterns


def host_is_placeholder(name: str) -> bool:
    name = name.lower()
    if name.startswith("api-"):
        name = name[4:]
    return name in PLACEHOLDER_WORDS or any(part in PLACEHOLDER_WORDS for part in name.split("-"))


def check_text(text: str, location: str, patterns: list[Pattern]) -> list[Hit]:
    hits: list[Hit] = []
    for pattern in patterns:
        if pattern.regex.search(text):
            hits.append(Hit(location, f"private denylist line {pattern.line_no}"))
    for match in XSIAM_HOST.finditer(text):
        if not host_is_placeholder(match.group(1)):
            hits.append(Hit(location, RULE_HOST))
    return hits


ZEROS = "0" * 40
GITLINK_MODES = frozenset({"160000"})  # gitlinks (submodules) have no blob here


def path_label(path: str, patterns: list[Pattern]) -> str:
    """The path, or a short hash of it when the path itself would be a hit."""
    if check_text(path, "", patterns):
        digest = hashlib.sha256(path.encode("utf-8", errors="replace")).hexdigest()[:10]
        return f"<path sha256:{digest}>"
    return path


def check_path(path: str, patterns: list[Pattern], label: str | None = None) -> list[Hit]:
    label = label or path_label(path, patterns)
    hits = check_text(path, f"{label} (file name)", patterns)
    if PurePosixPath(path).suffix.lower() in BLOCKED_EXTENSIONS:
        hits.append(Hit(f"{label} (file)", RULE_EXTENSION))
    return hits


def decodings(data: bytes) -> list[str]:
    """Every plausible text reading of ``data``, without duplicates."""
    texts = [data.decode("utf-8", errors="replace")]
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        texts.append(data.decode("utf-16", errors="replace"))
    texts.append(data.decode("utf-16-le", errors="replace"))
    texts.append(data.decode("utf-16-be", errors="replace"))
    texts.append(data.decode("latin-1"))
    seen: set[str] = set()
    return [t for t in texts if not (t in seen or seen.add(t))]


def scan_blob(data: bytes, label: str, patterns: list[Pattern]) -> list[Hit]:
    """Check every line of ``data``. Lines split on LF only, so CR, form feed and
    Unicode separators stay inside the line that is checked."""
    hits: list[Hit] = []
    for text in decodings(data):
        for line_no, line in enumerate(text.split("\n"), start=1):
            if line:
                hits += check_text(line, f"{label}:{line_no}", patterns)
    return hits


def git(args: list[str], check: bool = True, stdin: bytes | None = None) -> bytes:
    result = subprocess.run(
        ["git", "-c", "core.quotepath=off", *args],
        capture_output=True,
        check=False,
        input=stdin,
    )
    if check and result.returncode != 0:
        raise ConfigError(f"git {args[0]} failed")
    return result.stdout


class Scanner:
    """Scans (path, blob sha) pairs, reading each blob once."""

    def __init__(self, patterns: list[Pattern]) -> None:
        self.patterns = patterns
        self.hits: list[Hit] = []
        self._blobs: dict[str, list[tuple[int, Hit]]] = {}

    def add_file(self, path: str, sha: str, mode: str = "100644") -> None:
        label = path_label(path, self.patterns)
        self.hits += check_path(path, self.patterns, label)
        if mode in GITLINK_MODES or set(sha) == {"0"}:
            return
        if sha not in self._blobs:
            data = git(["cat-file", "blob", sha])
            self._blobs[sha] = [(0, h) for h in scan_blob(data, "@", self.patterns)]
        for _, hit in self._blobs[sha]:
            self.hits.append(Hit(hit.location.replace("@", label, 1), hit.rule))

    def add_message(self, data: bytes, label: str) -> None:
        self.hits += scan_blob(data, label, self.patterns)


RAW = re.compile(rb"^:(\d+) (\d+) ([0-9a-f]+) ([0-9a-f]+) ([A-Z])\d*$")


def raw_files(raw: bytes) -> list[tuple[str, str, str]]:
    """Parse ``git diff --raw -z`` output into (path, new mode, new blob sha) for A, C, M, R, T."""
    parts = raw.split(b"\0")
    out: list[tuple[str, str, str]] = []
    i = 0
    while i < len(parts) and parts[i]:
        match = RAW.match(parts[i])
        if not match:
            raise ConfigError("unexpected git diff output")
        status = match.group(5).decode()
        npaths = 2 if status in "CR" else 1
        path = parts[i + npaths].decode("utf-8", errors="replace")
        if status != "D":
            out.append((path, match.group(2).decode(), match.group(4).decode()))
        i += 1 + npaths
    return out


def check_staged(patterns: list[Pattern]) -> list[Hit]:
    scanner = Scanner(patterns)
    raw = git(["diff", "--cached", "--raw", "-z", "--no-renames", "--no-ext-diff", "--no-abbrev", "--diff-filter=ACMRT"])
    for path, mode, sha in raw_files(raw):
        scanner.add_file(path, sha, mode)
    return scanner.hits


def check_commits(shas: list[str], patterns: list[Pattern]) -> list[Hit]:
    """Check each commit on its own: its message, and every file it adds or changes."""
    scanner = Scanner(patterns)
    for sha in shas:
        scanner.add_message(git(["log", "-1", "--format=%B", sha]), f"commit {sha[:10]} message")
        parents = git(["rev-list", "--parents", "-n", "1", sha]).decode().split()[1:]
        base = [parents[0]] if parents else ["--root"]
        raw = git(
            ["diff-tree", "-r", "--raw", "-z", "--no-renames", "--no-ext-diff", "--no-abbrev", "--diff-filter=ACMRT", *base, sha]
        )
        for path, mode, blob in raw_files(raw):
            scanner.add_file(path, blob, mode)
    return scanner.hits


def rev_list(args: list[str]) -> list[str]:
    return git(["rev-list", "--reverse", *args]).decode().split()


def check_range(rev_range: str, patterns: list[Pattern]) -> list[Hit]:
    return check_commits(rev_list([rev_range, "--"]), patterns)


def object_exists(sha: str) -> bool:
    return subprocess.run(["git", "cat-file", "-e", f"{sha}^{{commit}}"], capture_output=True, check=False).returncode == 0


def push_commits(local_sha: str, remote_sha: str) -> list[str]:
    """Commits being pushed for one ref: new branches use what no remote has."""
    if set(local_sha) == {"0"}:
        return []  # deletion
    if set(remote_sha or "0") != {"0"} and object_exists(remote_sha):
        return rev_list([f"{remote_sha}..{local_sha}", "--"])
    return rev_list([local_sha, "--not", "--remotes", "--"])


def check_pre_push(stdin_text: str, patterns: list[Pattern]) -> list[Hit]:
    shas: list[str] = []
    lines = [ln.split() for ln in stdin_text.splitlines() if ln.strip()]
    if lines:
        for fields in lines:
            if len(fields) != 4:
                raise ConfigError("unexpected pre-push input")
            shas += push_commits(fields[1], fields[3])
    else:
        to_ref = os.environ.get("PRE_COMMIT_TO_REF", "")
        if not to_ref:
            # git sends no refs when there is nothing new to push ("Everything up-to-date").
            print("check_client_data: nothing to push, no commits scanned", file=sys.stderr)
            return []
        shas += push_commits(to_ref, os.environ.get("PRE_COMMIT_FROM_REF", ""))
    return check_commits(list(dict.fromkeys(shas)), patterns)


def check_all(patterns: list[Pattern]) -> list[Hit]:
    scanner = Scanner(patterns)
    listing = git(["ls-tree", "-r", "-z", "HEAD"]).split(b"\0")
    for entry in filter(None, listing):
        meta, _, path = entry.partition(b"\t")
        mode, _kind, sha = meta.decode().split()
        scanner.add_file(path.decode("utf-8", errors="replace"), sha, mode)
    return scanner.hits


def _zip_hits(path: Path, label: str, patterns: list[Pattern]) -> list[Hit]:
    """Check a zip's name, then each member's name, file type and content. An unreadable zip is a hit."""
    hits = check_text(path.as_posix(), f"{label} (file name)", patterns)
    try:
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                member = f"{label}!{path_label(info.filename, patterns)}"
                hits += check_path(info.filename, patterns, member)
                if info.file_size > MAX_ZIP_MEMBER_BYTES:
                    hits.append(Hit(f"{member} (file)", RULE_TOO_LARGE))
                    continue
                with archive.open(info) as stream:
                    data = stream.read(MAX_ZIP_MEMBER_BYTES + 1)
                if len(data) > MAX_ZIP_MEMBER_BYTES:
                    hits.append(Hit(f"{member} (file)", RULE_TOO_LARGE))
                    continue
                hits += scan_blob(data, member, patterns)
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError):
        hits.append(Hit(f"{label} (file)", RULE_EXTENSION))
    return hits


def check_paths(paths: list[str], patterns: list[Pattern]) -> list[Hit]:
    """Check files and folders on disk: every file's path, file type and content.

    Folders are walked recursively without following symbolic links to folders. A ``.zip`` is
    opened and checked member by member, so a build's own archive can be scanned rather than
    refused for its type; its members still meet the blocked file type rule, and a member larger
    than :data:`MAX_ZIP_MEMBER_BYTES` is a hit rather than read whole. Nothing is extracted.
    """
    hits: list[Hit] = []
    for raw in paths:
        root = Path(raw)
        if not root.exists():
            raise ConfigError(f"path not found: {path_label(raw, patterns)}")
        files = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file())
        for file in files:
            name = file.as_posix()
            label = path_label(name, patterns)
            if file.suffix.lower() == ".zip":
                hits += _zip_hits(file, label, patterns)
                continue
            hits += check_path(name, patterns, label)
            try:
                data = file.read_bytes()
            except OSError as exc:
                raise ConfigError(f"{label} not readable ({exc.strerror or 'error'})") from exc
            hits += scan_blob(data, label, patterns)
    return hits


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--staged", action="store_true")
    mode.add_argument("--commit-msg", metavar="FILE")
    mode.add_argument("--range", metavar="A..B", dest="rev_range")
    mode.add_argument("--pre-push", action="store_true", dest="pre_push")
    mode.add_argument("--all", action="store_true")
    mode.add_argument("--paths", nargs="+", metavar="PATH")
    args = parser.parse_args(argv)

    if os.environ.get("CLIENT_DATA_CHECK", "").strip().lower() == "off":
        print("check_client_data: skipped because CLIENT_DATA_CHECK=off", file=sys.stderr)
        return 0

    denylist = Path(os.environ.get("CLIENT_DATA_DENYLIST") or DEFAULT_DENYLIST).expanduser()
    try:
        patterns = load_denylist(denylist)
        if args.staged:
            hits = check_staged(patterns)
        elif args.commit_msg:
            try:
                data = Path(args.commit_msg).read_bytes()
            except OSError as exc:
                raise ConfigError(f"commit message not readable ({exc.strerror or 'error'})") from exc
            hits = scan_blob(data, "commit message", patterns)
        elif args.pre_push:
            stdin_text = "" if sys.stdin is None or sys.stdin.isatty() else sys.stdin.read()
            hits = check_pre_push(stdin_text, patterns)
        elif args.rev_range:
            hits = check_range(args.rev_range, patterns)
        elif args.paths:
            hits = check_paths(args.paths, patterns)
        else:
            hits = check_all(patterns)
    except ConfigError as exc:
        hint = (
            f" Create the private denylist at {denylist} (one regex per line),"
            " or set CLIENT_DATA_CHECK=off if you hold no client data."
            if "denylist" in str(exc)
            else ""
        )
        print(f"check_client_data: {exc}.{hint}", file=sys.stderr)
        return 1

    if hits:
        seen: set[tuple[str, str]] = set()
        print("check_client_data: possible client or tenant data found (matched text not shown):", file=sys.stderr)
        for hit in hits:
            if (hit.location, hit.rule) not in seen:
                seen.add((hit.location, hit.rule))
                print(f"  {hit.location}: {hit.rule}", file=sys.stderr)
        print("Remove it, or fix the pattern if it is a false positive.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
