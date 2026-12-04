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
  --staged           added lines and paths in ``git diff --cached``
  --commit-msg FILE  a commit message file
  --range A..B       added lines, paths and commit messages in a revision range
  --all              every tracked file at HEAD
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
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


def check_path(path: str, patterns: list[Pattern]) -> list[Hit]:
    hits = check_text(path, f"{path} (file name)", patterns)
    if PurePosixPath(path).suffix.lower() in BLOCKED_EXTENSIONS:
        hits.append(Hit(f"{path} (file)", RULE_EXTENSION))
    return hits


def git(args: list[str], cwd: Path | None = None, check: bool = True) -> bytes:
    result = subprocess.run(
        ["git", "-c", "core.quotepath=off", *args],
        cwd=cwd,
        capture_output=True,
        check=False,
    )
    if check and result.returncode != 0:
        raise ConfigError(f"git {args[0]} failed")
    return result.stdout


HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def added_lines(diff: str) -> list[tuple[str, int, str]]:
    """Return (path, line number, text) for each added line in a -U0 diff."""
    out: list[tuple[str, int, str]] = []
    path: str | None = None
    line_no = 0
    for line in diff.splitlines():
        if line.startswith("+++ "):
            target = line[4:]
            path = None if target == "/dev/null" else target[2:] if target.startswith("b/") else target
        elif line.startswith("@@"):
            match = HUNK.match(line)
            line_no = int(match.group(1)) if match else 0
        elif line.startswith("+") and path is not None:
            out.append((path, line_no, line[1:]))
            line_no += 1
    return out


def check_diff(diff_args: list[str], patterns: list[Pattern]) -> list[Hit]:
    diff = git(["diff", "--no-color", "--no-ext-diff", "--no-renames", "-U0", *diff_args]).decode(
        "utf-8", errors="replace"
    )
    names = git(
        ["diff", "--no-ext-diff", "--no-renames", "--name-only", "--diff-filter=ACMR", "-z", *diff_args]
    ).decode("utf-8", errors="replace")
    hits: list[Hit] = []
    for path in filter(None, names.split("\0")):
        hits += check_path(path, patterns)
    for path, line_no, text in added_lines(diff):
        hits += check_text(text, f"{path}:{line_no}", patterns)
    return hits


def check_message(text: str, label: str, patterns: list[Pattern]) -> list[Hit]:
    hits: list[Hit] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if line.startswith("#"):
            continue
        hits += check_text(line, f"{label}:{line_no}", patterns)
    return hits


def check_range(rev_range: str, patterns: list[Pattern]) -> list[Hit]:
    hits = check_diff([rev_range], patterns)
    log = git(["log", "-z", "--format=%h%x1f%B", rev_range]).decode("utf-8", errors="replace")
    for entry in filter(None, log.split("\0")):
        short, _, body = entry.partition("\x1f")
        hits += check_message(body, f"commit {short.strip()} message", patterns)
    return hits


def check_all(patterns: list[Pattern]) -> list[Hit]:
    names = git(["ls-tree", "-r", "-z", "--name-only", "HEAD"]).decode("utf-8", errors="replace")
    hits: list[Hit] = []
    for path in filter(None, names.split("\0")):
        hits += check_path(path, patterns)
        data = git(["show", f"HEAD:{path}"], check=False)
        if b"\0" in data[:8192]:
            continue
        for line_no, line in enumerate(data.decode("utf-8", errors="replace").splitlines(), start=1):
            hits += check_text(line, f"{path}:{line_no}", patterns)
    return hits


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--staged", action="store_true")
    mode.add_argument("--commit-msg", metavar="FILE")
    mode.add_argument("--range", metavar="A..B", dest="rev_range")
    mode.add_argument("--all", action="store_true")
    args = parser.parse_args(argv)

    if os.environ.get("CLIENT_DATA_CHECK", "").strip().lower() == "off":
        print("check_client_data: skipped because CLIENT_DATA_CHECK=off", file=sys.stderr)
        return 0

    denylist = Path(os.environ.get("CLIENT_DATA_DENYLIST") or DEFAULT_DENYLIST).expanduser()
    try:
        patterns = load_denylist(denylist)
        if args.staged:
            hits = check_diff(["--cached"], patterns)
        elif args.commit_msg:
            text = Path(args.commit_msg).read_text(encoding="utf-8", errors="replace")
            hits = check_message(text, "commit message", patterns)
        elif args.rev_range:
            hits = check_range(args.rev_range, patterns)
        else:
            hits = check_all(patterns)
    except ConfigError as exc:
        print(
            f"check_client_data: {exc}. Create the private denylist at {denylist} "
            "(one regex per line), or set CLIENT_DATA_CHECK=off if you hold no client data.",
            file=sys.stderr,
        )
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
