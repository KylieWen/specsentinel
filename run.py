#!/usr/bin/env python3
"""Start the local SpecSentinel UI and API."""
from __future__ import annotations

import argparse
import webbrowser

from app.server import create_server


def main() -> None:
    parser = argparse.ArgumentParser(description="SpecSentinel local risk copilot (offline)")
    parser.add_argument("--host", default="127.0.0.1", choices=["127.0.0.1", "localhost", "::1"])
    parser.add_argument("--port", default=8765, type=int)
    parser.add_argument("--open", action="store_true", help="Open the local UI in the default browser")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    server = create_server(args.host, args.port)
    url = f"http://{args.host}:{args.port}"
    print(f"SpecSentinel ready at {url} (offline, loopback only)")
    print("Press Ctrl+C to stop. Submitted code is parsed, never executed.")
    if args.open:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
