#!/usr/bin/env python3
"""Build, check and install the cortex-xsiam-gateway agent skill.

The source is ``skills/cortex-xsiam-gateway/`` (agentskills.io format, edited
by hand, shipped as is). Inputs that are not part of the skill live in
``packaging/agent-skill/``, outside the skill folder, so a client that fetches
the folder straight from the repository (Kiro's URL import, ``gh skill
install``) gets the skill and nothing else.

``build`` writes ``dist/agent-skill/`` (git-ignored):

* ``skill/cortex-xsiam-gateway/``: the skill folder, byte for byte, for any
  client that reads agentskills.io folders (Claude Code, Kiro, GitHub Copilot);
* ``codex/cortex-xsiam-gateway/``: the same, plus Codex's ``agents/openai.yaml``;
* ``cortex-xsiam-gateway.zip``: the skill folder zipped (a Claude.ai or Claude
  Desktop upload, or any manual install), with fixed timestamps and sorted
  names so the same source gives the same bytes with the same zlib version
  (deflate output can differ between zlib versions; the member contents
  cannot);
* ``claude-hosted/``: the optional Claude Code connection plugin for a hosted
  gateway, which asks for the address and key when it is enabled;
* ``.claude-plugin/marketplace.json``: a local Claude Code marketplace listing
  the skill folder and the connection plugin, so a user can run
  ``claude plugin marketplace add ./dist/agent-skill``. Nothing is published:
  the file exists only in this local build;
* ``m365/instructions.md``: the procedure as Microsoft 365 Copilot declarative
  agent instructions (at most 8,000 characters), kept ready while that route
  is parked;
* ``SHA256SUMS``.

The repository also commits its own marketplace,
``.claude-plugin/marketplace.json`` at the root (``cortex-xsiam-mcp-gateway``),
so ``claude plugin marketplace add <owner>/<repo>`` works without a build. It
lists the same two plugins under the same names, pointing at
``skills/cortex-xsiam-gateway/`` and ``packaging/agent-skill/claude-hosted/``
in place. The build does not write it; ``--check`` checks it.

Nothing here writes a gateway address or a key anywhere: the manifests refer
only to the user's own configuration.

Commands::

    python3 scripts/build_agent_skill.py build [--out DIR]
    python3 scripts/build_agent_skill.py --check
    python3 scripts/build_agent_skill.py install --client claude|codex|copilot|kiro|all [--dest DIR]

``build`` rebuilds the output folder from scratch, but clears a folder only
when it is empty or an earlier build. ``--check`` fails when the build no
longer runs (a manifest does not parse, the Microsoft 365 edits no longer match
or no longer fit, the marketplace no longer points at the skill), when the
repository's own marketplace no longer points at the skill folder and the
connection plugin, or when an existing ``dist/agent-skill/`` differs from a
fresh build. It does not run the
tests that hold the skill to the code: run
``pytest tests/test_agent_skill_package.py`` for that. ``install`` copies the
skill folder into the client's personal skills directory (``all`` is Claude
Code, Codex and Kiro; Copilot also reads ``~/.agents/skills``) and prints how
to connect the server. It never writes MCP configuration and never touches a
key.

When the private client-data deny-list is present, ``build`` and ``--check``
also run ``scripts/check_client_data.py --paths`` over the source, the
packaging inputs and the build. Otherwise they say in one line that they did
not.

Standard library only, so it runs with the system Python.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

SKILL_NAME = "cortex-xsiam-gateway"
HOSTED_PLUGIN = "cortex-xsiam-gateway-hosted"
#: Name of the marketplace the build writes. It is local to a build and named
#: so that it cannot be mistaken for a marketplace published from the repository.
LOCAL_MARKETPLACE = "cortex-xsiam-gateway-local"
#: Name of the marketplace committed at the repository root. Users type it after
#: ``@`` when they install, so it must not change once published.
REPO_MARKETPLACE = "cortex-xsiam-mcp-gateway"
REPO_ROOT = Path(__file__).resolve().parents[1]
SOURCE = REPO_ROOT / "skills" / SKILL_NAME
PACKAGING = REPO_ROOT / "packaging" / "agent-skill"
DEFAULT_OUT = REPO_ROOT / "dist" / "agent-skill"
CHECK_CLIENT_DATA = REPO_ROOT / "scripts" / "check_client_data.py"
DEFAULT_DENYLIST = "~/.config/cortex-xsiam-mcp-gateway/client-denylist.txt"

#: The longest ``instructions`` a declarative agent manifest accepts.
M365_INSTRUCTIONS_MAX_CHARS = 8000
#: Zip entries get this timestamp, so the same source gives the same bytes.
ZIP_EPOCH = (1980, 1, 1, 0, 0, 0)

#: Personal skills directory per client.
CLIENT_DIRS: dict[str, Path] = {
    "claude": Path("~/.claude/skills"),
    "codex": Path("~/.agents/skills"),
    "copilot": Path("~/.copilot/skills"),
    "kiro": Path("~/.kiro/skills"),
}
#: Clients ``install --client all`` covers. Copilot is left out: it also reads
#: ``~/.agents/skills``, which the Codex install fills, so it would see the
#: skill twice.
INSTALL_ALL = ("claude", "codex", "kiro")
#: The heading in ``references/connect.md`` that holds each client's steps.
CLIENT_SECTIONS: dict[str, str] = {
    "claude": "### Claude Code",
    "codex": "### OpenAI Codex",
    "copilot": "### GitHub Copilot in VS Code",
    "kiro": "### Kiro",
}

#: The top-level entries a build writes. A folder holding anything else is not
#: a previous build, and ``build`` refuses to touch it.
BUILD_ENTRIES = frozenset(
    {"skill", "codex", f"{SKILL_NAME}.zip", "claude-hosted", ".claude-plugin", "m365", "SHA256SUMS"}
)
#: Every build folder that holds a copy of the skill.
SKILL_COPIES = (Path("skill") / SKILL_NAME, Path("codex") / SKILL_NAME)


class BuildError(RuntimeError):
    """The source cannot be built as it stands."""


# --- reading the source ------------------------------------------------------------


def skill_files(source: Path = SOURCE) -> list[Path]:
    """Every file of the skill, relative to ``source``, sorted. Hidden files and caches are skipped.

    A symbolic link anywhere in the tree fails the build: following one would ship whatever it
    points at, which may be outside the repository, in a public package.
    """
    out: list[Path] = []
    for path in sorted(source.rglob("*")):
        rel = path.relative_to(source)
        if _ignored(rel):
            continue
        if path.is_symlink():
            raise BuildError(f"{source.name}/{rel.as_posix()} is a symbolic link; the skill must hold only real files.")
        if path.is_file():
            out.append(rel)
    if Path("SKILL.md") not in out:
        raise BuildError(f"{source}/SKILL.md is missing.")
    return out


def _ignored(rel: Path) -> bool:
    return any(part.startswith(".") or part == "__pycache__" for part in rel.parts)


def split_frontmatter(text: str) -> tuple[str, str]:
    """``(frontmatter, body)`` of a SKILL.md. The frontmatter is the text between the ``---`` lines."""
    if not text.startswith("---\n"):
        raise BuildError("SKILL.md must start with a '---' frontmatter block.")
    end = text.find("\n---\n", 4)
    if end < 0:
        raise BuildError("SKILL.md frontmatter is not closed with '---'.")
    return text[4:end], text[end + 5 :]


def frontmatter_fields(source: Path = SOURCE) -> dict[str, str]:
    """Top-level ``key: value`` pairs of the frontmatter (nested keys under ``metadata`` as ``metadata.key``).

    A plain parse: the block is simple YAML, with one-line scalar values.
    """
    front, _ = split_frontmatter((source / "SKILL.md").read_text(encoding="utf-8"))
    fields: dict[str, str] = {}
    parent = ""
    for line in front.splitlines():
        if not line.strip():
            continue
        match = re.fullmatch(r"(\s*)([A-Za-z0-9_-]+):\s*(.*)", line)
        if not match:
            raise BuildError(f"SKILL.md frontmatter line is not a 'key: value' pair: {line[:40]!r}")
        indent, key, value = match.groups()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if indent:
            if not parent:
                raise BuildError(f"SKILL.md frontmatter key {key!r} is indented under nothing.")
            fields[f"{parent}.{key}"] = value
        else:
            parent = key if not value else ""
            fields[key] = value
    return fields


def skill_version(source: Path = SOURCE) -> str:
    """``metadata.version`` from the frontmatter."""
    version = frontmatter_fields(source).get("metadata.version")
    if not version:
        raise BuildError("SKILL.md frontmatter has no metadata.version.")
    return version


def manifest_version(version: str) -> str:
    """A date version (``2026-12-14``) as a semantic version (``2026.12.14``) for manifests."""
    match = re.fullmatch(r"(\d{4})-(\d{2})-(\d{2})", version)
    if not match:
        return version
    return ".".join(str(int(part)) for part in match.groups())


# --- bundles -------------------------------------------------------------------------


def _copy_skill(source: Path, dest: Path) -> None:
    for rel in skill_files(source):
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((source / rel).read_bytes())


def _dump_json(value: object) -> bytes:
    return (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _read_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BuildError(f"{path} is not readable JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise BuildError(f"{path} must hold a JSON object.")
    return data


def skill_zip(source: Path = SOURCE) -> bytes:
    """The skill folder as ``<name>/...`` entries: sorted, fixed time, fixed mode."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rel in skill_files(source):
            info = zipfile.ZipInfo(f"{SKILL_NAME}/{rel.as_posix()}", date_time=ZIP_EPOCH)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            info.create_system = 3
            zf.writestr(info, (source / rel).read_bytes())
    return buffer.getvalue()


def hosted_plugin_manifest(packaging: Path = PACKAGING, version: str | None = None) -> dict:
    """The connection plugin's ``plugin.json``, with the skill's version after its name."""
    data = _read_json(packaging / "claude-hosted" / ".claude-plugin" / "plugin.json")
    ordered: dict = {}
    for key, value in data.items():
        ordered[key] = value
        if key == "name":
            ordered["version"] = manifest_version(version or skill_version())
    if data.get("name") != HOSTED_PLUGIN:
        raise BuildError(f"the connection plugin must be named {HOSTED_PLUGIN}.")
    return ordered


def local_marketplace(version: str) -> dict:
    """The marketplace written into a build: the skill folder and the connection plugin, by relative path."""
    return {
        "name": LOCAL_MARKETPLACE,
        "owner": {"name": "Cortex XSIAM MCP Gateway contributors"},
        "metadata": {
            "description": "Local build of the Cortex XSIAM MCP Gateway agent skill. Not published anywhere.",
            "version": manifest_version(version),
        },
        "plugins": [
            {
                "name": SKILL_NAME,
                "source": f"./skill/{SKILL_NAME}",
                "description": "The agent procedure for the Cortex XSIAM MCP Gateway (skill only, no server).",
                "version": manifest_version(version),
            },
            {
                "name": HOSTED_PLUGIN,
                "source": "./claude-hosted",
                "description": "Connects Claude Code to a hosted gateway; asks for the address and your gateway key.",
                "version": manifest_version(version),
            },
        ],
    }


#: Edits that turn the skill body into declarative agent instructions. Each
#: must match exactly once, so a change to the skill that breaks one fails the
#: build instead of shipping a pointer to a file Microsoft 365 never sees.
M365_EDITS: tuple[tuple[str, str], ...] = (
    (
        "say so, point the user to `references/connect.md`, and stop.",
        "say so and stop.",
    ),
    (
        (
            "More detail when you need it: every tool in `references/tools.md`, query plans and paging in "
            "`references/queries.md`, every refusal and status in `references/errors.md`, default limits in "
            "`references/limits.md`, actions that change state in `references/response-actions.md`.\n\n"
        ),
        "",
    ),
    (
        "\nDetail, outcomes and caps: `references/response-actions.md`.\n",
        "",
    ),
)


def m365_instructions(source: Path = SOURCE) -> str:
    """The skill body as Microsoft 365 Copilot declarative agent instructions."""
    _, body = split_frontmatter((source / "SKILL.md").read_text(encoding="utf-8"))
    text = body.strip() + "\n"
    for old, new in M365_EDITS:
        if text.count(old) != 1:
            raise BuildError(f"Microsoft 365 edit no longer matches the skill body: {old[:60]!r}...")
        text = text.replace(old, new)
    if "references/" in text:
        raise BuildError("Microsoft 365 instructions still point at a references/ file.")
    if len(text) > M365_INSTRUCTIONS_MAX_CHARS:
        raise BuildError(
            f"Microsoft 365 instructions are {len(text)} characters; the limit is "
            f"{M365_INSTRUCTIONS_MAX_CHARS}. Shorten the skill body."
        )
    return text


def _prepare_out(out: Path) -> None:
    """Make ``out`` an empty folder, deleting only what an earlier build wrote there.

    An existing folder must be empty, or hold a previous build: a
    ``SHA256SUMS`` and nothing but :data:`BUILD_ENTRIES`. Anything else (a
    mistyped ``--out .`` or ``--out ~``) is refused, and nothing is deleted.
    """
    if out.is_symlink():
        raise BuildError(f"{out} is a symbolic link; give a real folder to --out.")
    if out.exists():
        if not out.is_dir():
            raise BuildError(f"{out} exists and is not a folder.")
        entries = {child.name for child in out.iterdir()}
        if entries and ("SHA256SUMS" not in entries or not entries <= BUILD_ENTRIES):
            raise BuildError(
                f"{out} is not empty and is not an earlier build of this skill; refusing to write "
                "into it. Choose an empty or new folder."
            )
        for name in sorted(entries):
            child = out / name
            if child.is_dir() and not child.is_symlink():
                shutil.rmtree(child)
            else:
                child.unlink()
    else:
        out.mkdir(parents=True)


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def build(out: Path = DEFAULT_OUT, *, source: Path = SOURCE, packaging: Path = PACKAGING) -> Path:
    """Write every bundle to ``out``, rebuilt from scratch (see :func:`_prepare_out` for what may be cleared)."""
    version = skill_version(source)
    # Everything that can fail on a bad source runs before the folder is touched.
    skill_files(source)
    instructions = m365_instructions(source)
    plugin = hosted_plugin_manifest(packaging, version)
    mcp = _read_json(packaging / "claude-hosted" / ".mcp.json")
    openai_yaml = (packaging / "codex" / "openai.yaml").read_bytes()
    _prepare_out(out)

    _copy_skill(source, out / "skill" / SKILL_NAME)
    codex = out / "codex" / SKILL_NAME
    _copy_skill(source, codex)
    _write(codex / "agents" / "openai.yaml", openai_yaml)
    _write(out / f"{SKILL_NAME}.zip", skill_zip(source))
    _write(out / "claude-hosted" / ".claude-plugin" / "plugin.json", _dump_json(plugin))
    _write(out / "claude-hosted" / ".mcp.json", _dump_json(mcp))
    _write(out / ".claude-plugin" / "marketplace.json", _dump_json(local_marketplace(version)))
    _write(out / "m365" / "instructions.md", instructions.encode("utf-8"))

    sums = []
    for path in sorted(p for p in out.rglob("*") if p.is_file()):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        sums.append(f"{digest}  {path.relative_to(out).as_posix()}")
    (out / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8")
    return out


# --- check ---------------------------------------------------------------------------


def differences(out: Path, *, source: Path = SOURCE) -> list[str]:
    """Every way the build in ``out`` fails to carry the source: copies, the zip and the marketplace."""
    problems: list[str] = []
    want = {rel: (source / rel).read_bytes() for rel in skill_files(source)}
    for copy in SKILL_COPIES:
        folder = out / copy
        have = {p.relative_to(folder) for p in folder.rglob("*") if p.is_file()} if folder.exists() else set()
        for rel, data in want.items():
            if rel not in have:
                problems.append(f"{copy / rel} is missing")
            elif (folder / rel).read_bytes() != data:
                problems.append(f"{copy / rel} differs from the source")
        # Only the Codex copy may carry more than the source: its own agents/openai.yaml.
        allowed = {Path("agents") / "openai.yaml"} if copy.parts[0] == "codex" else set()
        extra = {rel for rel in have if rel not in want and rel not in allowed}
        problems.extend(f"{copy / rel} is not in the source" for rel in sorted(extra))
    zip_path = out / f"{SKILL_NAME}.zip"
    if not zip_path.is_file():
        problems.append(f"{SKILL_NAME}.zip is missing")
    else:
        with zipfile.ZipFile(zip_path) as zf:
            names = {Path(n).relative_to(SKILL_NAME): n for n in zf.namelist()}
            if set(names) != set(want):
                problems.append(f"{SKILL_NAME}.zip does not hold exactly the source files")
            for rel, name in names.items():
                if rel in want and zf.read(name) != want[rel]:
                    problems.append(f"{SKILL_NAME}.zip:{name} differs from the source")
    problems += marketplace_problems(out)
    return problems


def _marketplace_problems(root: Path, name: str, expected: dict[str, Path], label: str) -> list[str]:
    """Every way the marketplace at ``root`` is not ``name`` listing exactly ``expected`` by ./relative path."""
    path = root / ".claude-plugin" / "marketplace.json"
    if not path.is_file():
        return [f"{label} .claude-plugin/marketplace.json is missing"]
    data = json.loads(path.read_text(encoding="utf-8"))
    problems: list[str] = []
    if data.get("name") != name:
        problems.append(f"{label} marketplace is named {data.get('name')!r}, not {name!r}")
    seen = set()
    for entry in data.get("plugins", []):
        entry_name, rel = entry.get("name"), str(entry.get("source", ""))
        seen.add(entry_name)
        if ".." in Path(rel).parts or not rel.startswith("./"):
            problems.append(f"{label} marketplace entry {entry_name}: source {rel!r} must be ./relative with no '..'")
            continue
        target = (root / rel).resolve()
        if entry_name not in expected or target != expected[entry_name].resolve() or not target.is_dir():
            problems.append(f"{label} marketplace entry {entry_name}: source {rel!r} does not point at its plugin")
        # The entry is the whole manifest for the skill folder, which has no plugin.json; component
        # fields would load other folders, and the skill folder must stay a plain agentskills.io folder.
        extra = sorted(set(entry) - {"name", "source", "description", "version"})
        if extra:
            problems.append(f"{label} marketplace entry {entry_name}: unexpected fields {extra}")
    if seen != set(expected):
        problems.append(f"{label} marketplace lists {sorted(seen, key=str)}, not {sorted(expected)}")
    return problems


def marketplace_problems(out: Path) -> list[str]:
    """Every entry of the built marketplace whose ``source`` does not resolve inside ``out`` to the right plugin."""
    expected = {SKILL_NAME: out / "skill" / SKILL_NAME, HOSTED_PLUGIN: out / "claude-hosted"}
    return _marketplace_problems(out, LOCAL_MARKETPLACE, expected, "the built")


def repo_marketplace_problems(root: Path = REPO_ROOT) -> list[str]:
    """Every way the repository's own marketplace fails to list the skill folder and the connection plugin in place.

    The skill folder must stay a plain agentskills.io folder (Kiro and ``gh skill install`` fetch it
    as is), so it must not gain a ``.claude-plugin/`` of its own: Claude Code loads a plugin root
    with ``SKILL.md`` and no ``skills/`` as a single skill.
    """
    skill = root / "skills" / SKILL_NAME
    expected = {SKILL_NAME: skill, HOSTED_PLUGIN: root / "packaging" / "agent-skill" / "claude-hosted"}
    problems = _marketplace_problems(root, REPO_MARKETPLACE, expected, "the repository")
    if (skill / ".claude-plugin").exists() or (skill / "skills").exists():
        problems.append(f"skills/{SKILL_NAME}/ must hold only the skill, not a plugin manifest or skills/ folder")
    return problems


def stale_files(dist: Path, fresh: Path) -> list[str]:
    """Every file in an on-disk build ``dist`` that differs from a fresh build ``fresh``."""

    def files(root: Path) -> dict[str, Path]:
        return {p.relative_to(root).as_posix(): p for p in root.rglob("*") if p.is_file()}

    have, want = files(dist), files(fresh)
    problems = [f"{dist.name}/{name} is missing" for name in sorted(set(want) - set(have))]
    problems += [f"{dist.name}/{name} is not in a fresh build" for name in sorted(set(have) - set(want))]
    problems += [
        f"{dist.name}/{name} is stale"
        for name in sorted(set(have) & set(want))
        if have[name].read_bytes() != want[name].read_bytes()
    ]
    return problems


def check(source: Path = SOURCE, packaging: Path = PACKAGING, dist: Path | None = DEFAULT_OUT) -> list[str]:
    """Every problem found (empty when all is well).

    Builds afresh into a temporary folder, which proves the build still runs:
    the manifests parse, the Microsoft 365 edits match and fit. Then checks that
    the fresh build carries the source and that its marketplace points at the
    skill, and, when ``dist`` exists, that ``dist`` is byte for byte a fresh
    build. An absent ``dist`` is not a problem: ``build`` writes it from scratch.
    """
    with tempfile.TemporaryDirectory(prefix="agent-skill-") as tmp:
        try:
            fresh = build(Path(tmp) / "out", source=source, packaging=packaging)
        except BuildError as exc:
            return [f"the build does not run: {exc}"]
        problems = differences(fresh, source=source)
        problems += repo_marketplace_problems()
        if dist is not None and dist.exists():
            problems += stale_files(dist, fresh)
        return problems


def client_data_scan(paths: list[Path]) -> tuple[bool, str]:
    """Run ``check_client_data.py --paths`` over ``paths`` when the private deny-list is present.

    Returns ``(ok, message)``. Without a deny-list it does not run and says so; the
    content lint in ``tests/test_agent_skill_package.py`` still runs everywhere.
    The matched text is never printed.
    """
    if os.environ.get("CLIENT_DATA_CHECK", "").strip().lower() == "off":
        return True, "client data scan skipped (CLIENT_DATA_CHECK=off)."
    denylist = Path(os.environ.get("CLIENT_DATA_DENYLIST") or DEFAULT_DENYLIST).expanduser()
    if not denylist.is_file():
        return True, "client data scan not run: no private deny-list on this machine."
    existing = [str(p) for p in paths if p.exists()]
    result = subprocess.run(
        [sys.executable, str(CHECK_CLIENT_DATA), "--paths", *existing],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return False, result.stderr.strip() or "client data scan failed."
    return True, "client data scan passed (private deny-list)."


# --- install -------------------------------------------------------------------------


def connect_steps(client: str, source: Path = SOURCE) -> str:
    """The section of ``references/connect.md`` for ``client``."""
    text = (source / "references" / "connect.md").read_text(encoding="utf-8")
    heading = CLIENT_SECTIONS[client]
    start = text.find(heading + "\n")
    if start < 0:
        raise BuildError(f"references/connect.md has no '{heading}' section.")
    rest = text[start + len(heading) + 1 :]
    stop = re.search(r"^#{2,3} ", rest, re.MULTILINE)
    return (heading + "\n" + (rest[: stop.start()] if stop else rest)).strip()


def install(client: str, dest: Path | None = None, *, source: Path = SOURCE, packaging: Path = PACKAGING) -> Path:
    """Copy the skill folder into ``dest`` (default the client's personal skills directory).

    Replaces an existing ``cortex-xsiam-gateway`` folder only when it is this
    skill (its SKILL.md names it); anything else there, and a symbolic link,
    is left alone.
    """
    skill_files(source)  # a bad source fails before anything is written
    parent = (dest or CLIENT_DIRS[client]).expanduser()
    target = parent / SKILL_NAME
    if target.is_symlink():
        raise BuildError(f"{target} is a symbolic link; not replacing it. Remove the link, or use --dest.")
    if target.exists():
        existing = target / "SKILL.md"
        if not existing.is_file() or f"name: {SKILL_NAME}\n" not in existing.read_text(encoding="utf-8"):
            raise BuildError(f"{target} exists and is not the {SKILL_NAME} skill; not replacing it.")
    # Write beside the target first, so a failure part-way never leaves a
    # half-copied skill where a working one was.
    staging = parent / f".{SKILL_NAME}.new-{os.getpid()}"
    retired = parent / f".{SKILL_NAME}.old-{os.getpid()}"
    try:
        parent.mkdir(parents=True, exist_ok=True)
        if staging.exists():
            shutil.rmtree(staging)
        _copy_skill(source, staging)
        if client == "codex":
            _write(staging / "agents" / "openai.yaml", (packaging / "codex" / "openai.yaml").read_bytes())
        if target.exists():
            target.rename(retired)
        staging.rename(target)
        if retired.exists():
            shutil.rmtree(retired)
    except OSError as exc:
        if retired.exists() and not target.exists():
            retired.rename(target)
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
        raise BuildError(f"Could not install into {target}: {exc.strerror or exc}.") from exc
    return target


# --- command line --------------------------------------------------------------------


def _scan_targets(out: Path) -> list[Path]:
    return [SOURCE, PACKAGING, REPO_ROOT / ".claude-plugin", out]


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument(
        "--check",
        action="store_true",
        help="fail if the build no longer runs or an existing dist/agent-skill/ is stale",
    )
    sub = parser.add_subparsers(dest="command")
    p_build = sub.add_parser("build", help="write dist/agent-skill/")
    p_build.add_argument("--out", type=Path, default=DEFAULT_OUT, help="output folder (default: %(default)s)")
    sub.add_parser("check", help="the same as --check")
    p_install = sub.add_parser("install", help="copy the skill to a client's personal skills directory")
    p_install.add_argument("--client", required=True, choices=[*CLIENT_DIRS, "all"])
    p_install.add_argument("--dest", type=Path, help="skills directory to install into (one client only)")
    args = parser.parse_args(argv)

    try:
        if args.check or args.command == "check":
            problems = check(dist=DEFAULT_OUT)
            for problem in problems:
                print(f"DIFFERS: {problem}", file=sys.stderr)
            if problems:
                print("Run: python3 scripts/build_agent_skill.py build", file=sys.stderr)
                return 1
            built = (
                "and dist/agent-skill/ is current"
                if DEFAULT_OUT.exists()
                else "(dist/agent-skill/ is not built; build writes it from scratch)"
            )
            ok, message = client_data_scan(_scan_targets(DEFAULT_OUT))
            print(f"{SKILL_NAME} skill: the build runs and carries the source, {built}.")
            print(message, file=sys.stderr if not ok else sys.stdout)
            return 0 if ok else 1
        if args.command == "install":
            clients = list(INSTALL_ALL) if args.client == "all" else [args.client]
            if args.dest and len(clients) > 1:
                parser.error("--dest takes one client, not 'all'.")
            for client in clients:
                target = install(client, args.dest)
                print(f"Installed the {SKILL_NAME} skill for {client} in {target}")
                print("It writes no MCP configuration and no key. Connect the server once:\n")
                print(connect_steps(client))
                print()
            if args.client == "all":
                print(
                    "Copilot was skipped: it reads ~/.agents/skills, where the Codex install put the "
                    "skill. Use --client copilot to install into ~/.copilot/skills instead."
                )
            return 0
        out = build(args.out if args.command == "build" else DEFAULT_OUT)
        print(f"Built {out}.")
        ok, message = client_data_scan(_scan_targets(out))
        print(message, file=sys.stderr if not ok else sys.stdout)
        return 0 if ok else 1
    except BuildError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
