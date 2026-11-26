"""Create review-only minimal patch suggestions and syntax-check Python output."""
from __future__ import annotations

import ast
import difflib
from typing import Any

from .models import Patch, VirtualFile


def build_patches(vf: VirtualFile, candidates: list[dict[str, Any]]) -> list[Patch]:
    source_lines = vf.text.splitlines()
    patches: list[Patch] = []
    for candidate in candidates:
        start = int(candidate["start_line"])
        end = int(candidate["end_line"])
        if not (1 <= start <= end <= len(source_lines)):
            continue
        block = source_lines[start - 1:end]
        before = "\n".join(block)
        replacement = candidate["after"]
        replacement_block = before.replace(candidate["before"], replacement, 1)
        after_lines = replacement_block.splitlines() or [replacement_block]
        after = "\n".join(after_lines)

        # Confirm the candidate belongs to this exact source block.
        if candidate["before"] not in before:
            continue
        updated = source_lines[:start - 1] + after_lines + source_lines[end:]
        if candidate["patch_key"] == "eval-literal":
            full_text = "\n".join(updated) + "\n"
            try:
                parsed = ast.parse(full_text)
            except SyntaxError:
                continue
            has_ast_import = any(
                (isinstance(n, ast.Import) and any(a.name == "ast" for a in n.names))
                or (isinstance(n, ast.ImportFrom) and n.module == "ast" and any(a.name == "ast" for a in n.names))
                for n in parsed.body
            )
            if not has_ast_import:
                after = "import ast\n\n" + after
                updated = ["import ast", ""] + updated
        try:
            ast.parse("\n".join(updated) + "\n", filename=vf.path)
        except (SyntaxError, ValueError, RecursionError):
            continue
        if before == after:
            continue
        diff = "".join(difflib.unified_diff(
            [line + "\n" for line in before.splitlines()],
            [line + "\n" for line in after.splitlines()],
            fromfile=f"a/{vf.path}", tofile=f"b/{vf.path}", lineterm="\n",
        ))
        patches.append(Patch(
            id=f"patch-{candidate['finding_id']}", finding_id=candidate["finding_id"],
            title=candidate["title"], language="python", file=vf.path,
            before=before, after=after, diff=diff,
            notes=candidate["notes"] + " Review required; SpecSentinel never applies this automatically.",
        ))
    return patches
