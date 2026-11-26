"""Bounded, non-executing unified diff parser.

Diff paths are treated as display labels only. They are never opened. Incomplete
hunks are dedented and analyzed independently so deleted-only changes do not
create findings and post-change line numbers remain stable.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .models import VirtualFile

_FILE_RE = re.compile(r"^\+\+\+ (?:b/)?(.+?)(?:\t.*)?$")
_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_DEPENDENCY_RE = re.compile(r"(^|/)(requirements[^/]*\.txt|pyproject\.toml|package(?:-[^/]+)?\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock)$", re.I)


@dataclass
class Hunk:
    path: str
    new_start: int
    lines: list[tuple[int, str]]
    new_file: bool
    deleted: bool


def _language(path: str) -> str:
    lower = path.lower()
    if lower.endswith((".py", ".pyi")):
        return "python"
    if lower.endswith((".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")):
        return "javascript"
    if _DEPENDENCY_RE.search(lower):
        return "manifest"
    return "unknown"


def parse_unified_diff(content: str) -> tuple[list[VirtualFile], list[dict[str, str]], list[str]]:
    """Return virtual post-change files, dependency snippets, and notes.

    Hunk-local documents preserve only additions/context. The line map points at
    real new-file line numbers. This is deliberately conservative: AST analysis
    may be unavailable when a hunk does not contain a complete syntactic unit.
    """
    if len(content) > 512_000:
        raise ValueError("Diff exceeds the 512,000 character limit.")
    lines = content.splitlines()
    current_path = "input.diff"
    current_old = ""
    current_new = ""
    hunks: list[Hunk] = []
    active: Hunk | None = None
    old_line = new_line = 0
    saw_header = False
    notes: list[str] = []

    for raw in lines:
        if raw.startswith("--- "):
            if active:
                hunks.append(active)
                active = None
            old_match = re.match(r"^--- (?:a/)?(.+?)(?:\t.*)?$", raw)
            current_old = old_match.group(1) if old_match else ""
            saw_header = True
            continue
        if raw.startswith("+++ "):
            match = _FILE_RE.match(raw)
            current_path = match.group(1) if match else current_old or "input.diff"
            current_new = current_path
            saw_header = True
            continue
        if raw.startswith("diff --git "):
            if active:
                hunks.append(active)
                active = None
            parts = raw.split()
            current_path = parts[-1][2:] if len(parts) >= 4 else "input.diff"
            current_old = parts[-2][2:] if len(parts) >= 4 else current_path
            current_new = current_path
            continue
        hunk_match = _HUNK_RE.match(raw)
        if hunk_match:
            if active:
                hunks.append(active)
            old_line = int(hunk_match.group(1))
            new_line = int(hunk_match.group(3))
            active = Hunk(current_path, new_line, [], current_old == "/dev/null", current_new == "/dev/null")
            continue
        if active is None:
            continue
        if raw.startswith("\\ No newline"):
            continue
        if raw.startswith("+"):
            active.lines.append((new_line, raw[1:]))
            new_line += 1
        elif raw.startswith("-"):
            old_line += 1
        elif raw.startswith(" "):
            active.lines.append((new_line, raw[1:]))
            old_line += 1
            new_line += 1
        elif raw == "":
            # Git commonly emits an empty separator; do not invent source.
            continue
        else:
            if active:
                hunks.append(active)
                active = None
    if active:
        hunks.append(active)
    if not saw_header:
        raise ValueError("No unified Git diff headers found. Use snippet mode for raw source.")

    grouped: dict[str, list[Hunk]] = {}
    for hunk in hunks:
        if not hunk.deleted:
            grouped.setdefault(hunk.path, []).append(hunk)

    files: list[VirtualFile] = []
    dependencies: list[dict[str, str]] = []
    for path, path_hunks in grouped.items():
        # Each hunk is a separate virtual file. Dedupe findings in the engine.
        for index, hunk in enumerate(path_hunks):
            text = "\n".join(line for _, line in hunk.lines).rstrip() + "\n"
            # Dedent while retaining a mapping to new-file coordinates.
            import textwrap
            dedented = textwrap.dedent(text)
            map_lines: list[int | None] = []
            source_lines = hunk.lines
            removed = len(text) - len(text.lstrip("\n"))
            for local_index in range(len(dedented.splitlines())):
                source_index = local_index + removed
                map_lines.append(source_lines[source_index][0] if source_index < len(source_lines) else None)
            suffix = "" if len(path_hunks) == 1 else f"#hunk-{index + 1}"
            files.append(VirtualFile(path + suffix, dedented, map_lines, hunk.new_file))
        if _DEPENDENCY_RE.search(path):
            full = "\n".join(line for _, line in path_hunks[0].lines).strip()
            if full:
                dependencies.append({"path": path, "text": full})

    if any(h.deleted for h in hunks):
        notes.append("Deleted-only files and removed lines are excluded from post-change findings.")
    if not files:
        notes.append("No added or context source lines were available for analysis.")
    return files, dependencies, notes
