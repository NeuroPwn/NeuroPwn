"""Launch the NeuroPwn black-and-red local web UI on 127.0.0.1."""

from __future__ import annotations

import argparse
import sys

import uvicorn

from core.cli import _load_dotenv


def main(argv: list[str] | None = None) -> int:
    _load_dotenv()
    parser = argparse.ArgumentParser(prog="python -m ui", description="NeuroPwn Web UI")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8787, help="Port (default: 8787)")
    args = parser.parse_args(argv)
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print(
            "[ui] WARNING: NeuroPwn UI exposes human approval controls; "
            "binding beyond loopback is strongly discouraged.",
            file=sys.stderr,
        )
    print(f"[ui] NeuroPwn Console listening at http://{args.host}:{args.port}", flush=True)
    uvicorn.run("ui.server:app", host=args.host, port=args.port, log_level="warning")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
