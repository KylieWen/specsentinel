#!/usr/bin/env python3
"""Build the static GitHub Pages demo payload from the bundled UI samples."""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from app.engine import analyze

ROOT = Path(__file__).resolve().parent
APP_JS = ROOT / "web" / "app.js"
OUTPUT = ROOT / "web" / "demo-data.json"


def build_demo_data() -> dict:
    text = APP_JS.read_text(encoding="utf-8")
    payload = {}
    for key in ("vulnerable", "safe", "javascript", "diff"):
        match = re.search(
            rf'{key}:\s*\{{\s*filename:\s*"([^"]+)",\s*language:\s*"([^"]+)",\s*source:\s*`([\s\S]*?)`',
            text,
        )
        if not match:
            raise ValueError(f"Could not locate UI sample: {key}")
        filename, language, source = match.groups()
        source = bytes(source, "utf-8").decode("unicode_escape")
        payload[key] = {
            "plain": analyze(mode="diff" if key == "diff" else "snippet", content=source, filename=filename, language=language, run_tests=False),
            "tested": analyze(mode="diff" if key == "diff" else "snippet", content=source, filename=filename, language=language, run_tests=True),
        }
    return payload


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    rendered = json.dumps(build_demo_data(), indent=2, sort_keys=True) + "\n"
    if args.check:
        if not OUTPUT.exists() or OUTPUT.read_text(encoding="utf-8") != rendered:
            raise SystemExit("Static demo data is stale. Run: python build_demo_data.py")
        print("Static demo data is current.")
        return
    OUTPUT.write_text(rendered, encoding="utf-8")
    print(f"Wrote {OUTPUT}")


if __name__ == "__main__":
    main()
