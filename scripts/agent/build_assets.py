"""Prepare the build cache and publish a checked, self-contained release directory."""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
from tempfile import NamedTemporaryFile, TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts.agent.release_assets import (
    BINARY, MAX_DOWNLOAD_SIZE, MAX_MANIFEST_BYTES, PROJECT, SOURCE, VERSION_FILE,
    compress_tar, file_size, read_bytes, read_manifest, safe_directory, source_files,
    source_tar, user_directory, validate_version, verify, verify_asset, version_constants,
)

CACHE = PROJECT / "dist/agent"
PLATFORM = os.getenv("LINK42_AGENT_PLATFORM") or "linux-x64-glibc2.31"
CACHE_FILE = re.compile(
    r"link42-agent-(?:linux-x64(?:-(?:glibc[0-9]+\.[0-9]+-)?[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?)?"
    r"|source\.tar\.gz)(?:\.sha256)?"
)


def save(path: Path, data: bytes | Path, *, executable: bool = False) -> None:
    """Do not follow an output symlink or truncate an existing asset on failure."""
    safe_directory(path.parent)
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError(f"unsafe output: {path}")
    with NamedTemporaryFile(dir=path.parent, delete=False) as temporary:
        try:
            if isinstance(data, Path):
                file_size(data, MAX_DOWNLOAD_SIZE)
                with data.open("rb") as stream:
                    shutil.copyfileobj(stream, temporary, length=1024 * 1024)
            else:
                temporary.write(data)
            os.fchmod(temporary.fileno(), 0o755 if executable else 0o644)
            temporary.close()
            os.replace(temporary.name, path)
        finally:
            Path(temporary.name).unlink(missing_ok=True)


def save_asset(path: Path, data: bytes | Path, *, binary: bool = False) -> dict:
    save(path, data, executable=binary)
    with path.open("rb") as stream:
        checksum = hashlib.file_digest(stream, "sha256").hexdigest()
    save(path.with_name(path.name + ".sha256"), f"{checksum}  {path.name}\n".encode())
    return {"path": path.name, "sha256": checksum, "size": path.stat().st_size}


def save_manifest(root: Path, manifest: dict) -> None:
    save(root / "manifest.json", (json.dumps(manifest, indent=2) + "\n").encode())


def build_key(source_digest: str) -> str:
    settings = [
        PLATFORM, os.getenv("LINK42_AGENT_BUILD_MODE") or "docker",
        os.getenv("LINK42_AGENT_BUILD_IMAGE") or "python:3.11-slim-bullseye", source_digest,
    ]
    digest = hashlib.sha256(json.dumps(settings).encode())
    for path in ("agent/build-x64.sh", "agent/build_assets.py", "agent/release_assets.py", "lib/release.sh"):
        digest.update(hashlib.sha256((PROJECT / "scripts" / path).read_bytes()).digest())
    return digest.hexdigest()


def save_binary(root: Path, binary: Path, version: str, protocol: int, source_digest: str) -> None:
    validate_version(version)
    if not re.fullmatch(r"linux-x64(?:-glibc[0-9]+\.[0-9]+)?", PLATFORM):
        raise ValueError("invalid LINK42_AGENT_PLATFORM")
    assets = {}
    for key in dict.fromkeys((PLATFORM, "linux-x64")):
        name = f"link42-agent-{key}-{version}"
        assets[key] = save_asset(root / name, binary, binary=True)
    save_asset(root / BINARY, binary, binary=True)
    release = {
        "protocol_version": protocol, "notes": f"Link42 Agent {version}", "assets": assets,
        "source_sha256": source_digest, "build_key": build_key(source_digest),
    }
    save_manifest(root, {"latest": version, "minimum_supported": "0.1.0", "releases": {version: release}})


def cached_binary(version: str, source_digest: str, *, match_build: bool) -> dict:
    manifest = read_manifest(CACHE, require_source=False)
    release = manifest["releases"][version]
    if (manifest["latest"] != version or len(manifest["releases"]) != 1
            or release.get("source_sha256") != source_digest
            or (match_build and release.get("build_key") != build_key(source_digest))):
        raise ValueError("stale Agent build inputs")
    assets = release["assets"]
    if match_build and set(assets) - {"openwrt-source"} != {PLATFORM, "linux-x64"}:
        raise ValueError("cached Agent platforms have changed")
    for platform, asset in assets.items():
        if platform == "openwrt-source":
            continue
        if asset["path"] != f"link42-agent-{platform}-{version}" or asset["sha256"] != assets["linux-x64"]["sha256"]:
            raise ValueError("inconsistent binary alias")
        verify_asset(CACHE, asset)
    verify_asset(CACHE, {**assets["linux-x64"], "path": BINARY})
    return manifest


def validate_destination(output: Path) -> None:
    safe_directory(output)
    if CACHE == output or CACHE in output.parents or output in CACHE.parents:
        raise ValueError("release destination overlaps the build cache")
    if output.exists():
        managed = False
        for path in output.iterdir():
            asset = CACHE_FILE.fullmatch(path.name) is not None
            if (path.name != "manifest.json" and not asset) or path.is_symlink() or not path.is_file():
                raise ValueError(f"refusing to replace unrelated or unsafe file: {path}")
            managed |= asset
        # Pre-0.7 builds could leave a manifest with no release files.
        old_manifest = output / "manifest.json"
        if not managed and old_manifest.exists():
            metadata = json.loads(read_bytes(old_manifest, MAX_MANIFEST_BYTES))
            if not isinstance(metadata, dict) or not isinstance(metadata.get("releases"), dict):
                raise ValueError(f"refusing to replace unrelated manifest: {old_manifest}")


def publish(output: Path, manifest: dict) -> None:
    validate_destination(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output.parent, prefix=".link42-release-") as temporary:
        staged = Path(temporary) / "new"
        staged.mkdir()
        staged.chmod(0o755)
        assets = manifest["releases"][manifest["latest"]]["assets"]
        # Copy an allowlist, never glob the cache. It may hold older builds.
        for name in {BINARY, *(entry["path"] for entry in assets.values())}:
            save(staged / name, CACHE / name, executable=name != SOURCE)
            save(staged / (name + ".sha256"), CACHE / (name + ".sha256"))
        save_manifest(staged, manifest)
        verify(staged, current=True)
        validate_destination(output)
        # Keep the backup out of automatic cleanup if even rollback fails.
        previous = Path(temporary + ".previous")
        had_previous = output.exists()
        if had_previous:
            output.rename(previous)
        try:
            staged.rename(output)
        except BaseException:
            if had_previous:
                previous.rename(output)
            raise
        if had_previous:
            shutil.rmtree(previous)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("snapshot").add_argument("destination", type=Path)
    binary = commands.add_parser("binary")
    binary.add_argument("out_dir", type=Path)
    binary.add_argument("binary", type=Path)
    binary.add_argument("version")
    binary.add_argument("expected_digest", nargs="?")
    commands.add_parser("inspect").add_argument("destination", type=Path)
    commands.add_parser("source").add_argument("destination", type=Path, nargs="?")
    commands.add_parser("prepare").add_argument("destination", type=Path)
    args = parser.parse_args()
    if args.command in ("inspect", "prepare"):
        validate_destination(user_directory(args.destination))

    files = source_files(PROJECT)
    version, protocol = version_constants(files[VERSION_FILE])
    archive = source_tar(files)
    source_digest = hashlib.sha256(archive).hexdigest()
    if args.command == "snapshot":
        for name, data in files.items():
            path = args.destination / name
            path.parent.mkdir(parents=True, exist_ok=True)
            save(path, data)
        print(source_digest)
        return

    root = args.out_dir if args.command == "binary" else CACHE
    if args.command == "source" and args.destination is not None:
        root = user_directory(args.destination)
        if root != CACHE:
            validate_destination(root)
            if (root / "manifest.json").exists():
                raise ValueError("standalone source output may not overwrite an existing release")
    safe_directory(root)
    root.mkdir(parents=True, exist_ok=True)
    # Concurrent builders may stage independently, but never mix cache mutations.
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        if args.command == "binary":
            if args.expected_digest is not None and (args.expected_digest != source_digest or args.version != version):
                raise ValueError("Agent sources changed during compilation")
            save_binary(root, args.binary, args.version, protocol, source_digest)
            return
        if args.command == "inspect":
            if os.environ.get("REBUILD_AGENT_RELEASES") == "1":
                print("rebuild")
                return
            try:
                cached_binary(version, source_digest, match_build=True)
            except (OSError, ValueError, KeyError, RecursionError) as exc:
                print(f"rebuilding Agent binary: {exc}", file=sys.stderr)
                print("rebuild")
            else:
                print("reuse")
            return

        preparing = args.command == "prepare"
        manifest = None
        if preparing or (root / "manifest.json").exists():
            manifest = cached_binary(version, source_digest, match_build=preparing)
        asset = save_asset(root / SOURCE, compress_tar(archive))
        if manifest is not None:
            manifest["releases"][version]["assets"]["openwrt-source"] = {**asset, "install_mode": "source"}
            save_manifest(root, manifest)
            if preparing:
                publish(user_directory(args.destination), manifest)
    finally:
        os.close(descriptor)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, SyntaxError, RecursionError) as exc:
        raise SystemExit(f"Agent release preparation failed: {exc}") from exc
