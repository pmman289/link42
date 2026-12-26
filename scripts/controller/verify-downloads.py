"""Verify anonymous controller downloads and optionally an isolated local startup."""

import argparse
from http.client import HTTPException
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts.controller.download_checks import VerificationError, verify


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base_url")
    parser.add_argument("version")
    parser.add_argument("--local-release", type=Path, help="check local image and read initial credentials from stdin")
    args = parser.parse_args()
    try:
        verify(args.base_url, args.version, local_release=args.local_release,
               credentials=sys.stdin.buffer.read(4097) if args.local_release else b"")
    except (HTTPException, OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        # A malformed local API response may contain the login payload or token.
        detail = str(exc) if isinstance(exc, VerificationError) else type(exc).__name__
        raise SystemExit(f"controller verification failed: {detail}") from None
    print("controller bootstrap downloads and checksums verified")
