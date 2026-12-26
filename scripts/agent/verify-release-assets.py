"""Fail builds if the embedded installation resources are incomplete or corrupt."""

import argparse
from pathlib import Path
import sys
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts.agent.release_assets import user_directory, verify


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--current", action="store_true", help="also check this checkout and reject extra files")
    args = parser.parse_args()
    try:
        verify(user_directory(args.root), current=args.current)
    except (ValueError, KeyError, OSError, EOFError, TypeError, SyntaxError, RecursionError, zlib.error) as exc:
        raise SystemExit(f"invalid embedded installation resources: {exc}") from exc
