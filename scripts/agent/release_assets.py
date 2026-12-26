"""Shared, dependency-free release format for builders and image verification."""

from __future__ import annotations

import ast
import gzip
import hashlib
import io
import json
import os
import re
import tarfile
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[2]
BINARY = "link42-agent-linux-x64"
SOURCE = "link42-agent-source.tar.gz"
VERSION_FILE = "packages/link42_common/version.py"
SOURCE_DIRS = ("apps/agent/link42_agent", "packages/link42_common", "packages/link42_wireguard")
ENTRY_POINT = "apps/agent/agent_entry.py"
MAX_SOURCE_MEMBERS = 10_000
MAX_SOURCE_BYTES = 64 * 1024 * 1024
MAX_DOWNLOAD_SIZE = 512 * 1024 * 1024
MAX_MANIFEST_BYTES = 2 * 1024 * 1024
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.+-]+)?")
X64_PLATFORM = re.compile(r"linux-x64(?:-glibc[0-9]+\.[0-9]+)?")
BUILD_INPUTS = ("agent/build-x64.sh", "agent/build_assets.py", "agent/release_assets.py", "lib/release.sh")
UDP2RAW = (
    "udp2raw_amd64", "udp2raw_amd64_hw_aes", "udp2raw_x86", "udp2raw_x86_asm_aes",
    "udp2raw_arm", "udp2raw_arm_asm_aes", "udp2raw_mips24kc_le",
    "udp2raw_mips24kc_le_asm_aes", "udp2raw_mips24kc_be", "udp2raw_mips24kc_be_asm_aes",
)


def safe_directory(path: Path) -> None:
    if ".." in path.parts or any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError(f"unsafe directory: {path}")


def user_directory(path: Path) -> Path:
    """Resolve caller-relative paths, rejecting symlinks even before a '..'."""
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError(f"unsafe directory: {path}")
    return Path(os.path.abspath(path))


def file_size(path: Path, limit: int, *, allow_empty: bool = False) -> int:
    safe_directory(path.parent)
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"missing or unsafe file: {path}")
    size = path.stat().st_size
    if size > limit or (size == 0 and not allow_empty):
        raise ValueError(f"invalid file size: {path}")
    return size


def read_bytes(path: Path, limit: int, *, allow_empty: bool = False) -> bytes:
    size = file_size(path, limit, allow_empty=allow_empty)
    with path.open("rb") as stream:
        data = stream.read(size + 1)
    if len(data) != size:
        raise ValueError(f"file changed during build: {path}")
    return data


def validate_version(value: str) -> str:
    if not isinstance(value, str) or len(value) > 32 or not VERSION.fullmatch(value):
        raise ValueError("invalid Agent version")
    return value


def version_constants(source: bytes) -> tuple[str, int]:
    assignments = {}
    for node in ast.parse(source.decode("utf-8")).body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id in {"AGENT_VERSION", "AGENT_PROTOCOL_VERSION"}:
                    if target.id in assignments:
                        raise ValueError(f"duplicate {target.id}")
                    assignments[target.id] = ast.literal_eval(node.value)
    protocol = assignments["AGENT_PROTOCOL_VERSION"]
    if type(protocol) is not int or protocol <= 0:
        raise ValueError("invalid Agent protocol version")
    return validate_version(assignments["AGENT_VERSION"]), protocol


def source_files(project: Path) -> dict[str, bytes]:
    """Select only Python modules in the three installed packages and the entry point."""
    files: dict[str, bytes] = {}
    remaining = MAX_SOURCE_BYTES

    def add(path: Path) -> None:
        nonlocal remaining
        name = path.relative_to(project).as_posix()
        if len(files) >= MAX_SOURCE_MEMBERS or len(name) > 512 or len(path.relative_to(project).parts) > 32:
            raise ValueError("Agent source exceeds archive limits")
        data = read_bytes(path, min(remaining, 65536) if name == VERSION_FILE else remaining, allow_empty=True)
        files[name] = data
        remaining -= len(data)

    def walk(folder: Path) -> None:
        safe_directory(folder)
        if len(folder.relative_to(project).parts) >= 32:
            raise ValueError("Agent source directory is too deep")
        for path in sorted(folder.iterdir()):
            if path.name.startswith(".") or path.name == "__pycache__":
                continue
            if path.is_symlink():
                raise ValueError(f"symbolic link in Agent source: {path}")
            if path.is_dir() and path.name.isidentifier():
                walk(path)
            elif path.suffix == ".py" and path.stem.isidentifier():
                add(path)

    add(project / ENTRY_POINT)
    for directory in SOURCE_DIRS:
        walk(project / directory)
        if f"{directory}/__init__.py" not in files:
            raise ValueError(f"incomplete Agent package: {directory}")
    if not files.get(ENTRY_POINT) or not files.get("apps/agent/link42_agent/main.py"):
        raise ValueError("missing Agent entry point")
    version_constants(files[VERSION_FILE])
    return files


def source_tar(files: dict[str, bytes]) -> bytes:
    """Canonical USTAR with no host directory, timestamp, owner, or mode metadata."""
    if len(files) > MAX_SOURCE_MEMBERS or sum(map(len, files.values())) > MAX_SOURCE_BYTES:
        raise ValueError("Agent source exceeds archive limits")
    output = io.BytesIO()
    with tarfile.open(mode="w", fileobj=output, format=tarfile.USTAR_FORMAT) as archive:
        for name, data in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(data))
    return output.getvalue()


def compress_tar(data: bytes) -> bytes:
    output = io.BytesIO()
    with gzip.GzipFile(fileobj=output, mode="wb", filename="", mtime=0, compresslevel=9) as stream:
        stream.write(data)
    return output.getvalue()


def check_source(stream: gzip.GzipFile, expected: bytes, source_digest: str | None) -> None:
    # Bounded comparison against the canonical archive rejects hidden links,
    # extensions, duplicate members and undeclared data without extraction.
    if stream.read(len(expected) + 1) != expected:
        raise ValueError("Agent source archive differs from this checkout")
    if source_digest != hashlib.sha256(expected).hexdigest():
        raise ValueError("Agent binary was built from different sources")


def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate field in release manifest")
        result[key] = value
    return result


def parse_manifest(data: bytes, *, require_source: bool = True) -> dict:
    if len(data) > MAX_MANIFEST_BYTES:
        raise ValueError("release manifest exceeds size limit")
    manifest = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object)
    if not isinstance(manifest, dict) or not isinstance(manifest.get("releases"), dict):
        raise ValueError("invalid release manifest")
    latest = validate_version(manifest["latest"])
    if manifest.get("minimum_supported") is not None:
        validate_version(manifest["minimum_supported"])
    releases = manifest["releases"]
    for version, release in releases.items():
        validate_version(version)
        if not isinstance(release, dict) or not isinstance(release.get("assets"), dict) or not release["assets"]:
            raise ValueError("invalid release entry")
        protocol = release.get("protocol_version")
        if protocol is not None and (type(protocol) is not int or protocol <= 0):
            raise ValueError("invalid release protocol version")
        for field in ("notes", "released_at"):
            if release.get(field) is not None and not isinstance(release[field], str):
                raise ValueError(f"invalid release {field}")
        for platform, asset in release["assets"].items():
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", platform) or not isinstance(asset, dict):
                raise ValueError("invalid release platform")
            name = asset["path"]
            if (not isinstance(name, str) or not 1 <= len(name) <= 512 or name.startswith("~")
                    or name != name.strip() or "\\" in name or any(c in {"", ".", ".."} for c in name.split("/"))
                    or not name.isprintable() or name.endswith(".sha256") or name == "manifest.json"):
                raise ValueError("invalid release path")
            if type(asset["size"]) is not int or not 0 < asset["size"] <= MAX_DOWNLOAD_SIZE:
                raise ValueError("invalid release size")
            if not isinstance(asset["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", asset["sha256"]):
                raise ValueError("invalid release checksum")
            mode = asset.get("install_mode", "binary")
            if (mode not in ("source", "binary") or (platform == "openwrt-source" and mode != "source")
                    or (platform.startswith("linux-x64") and mode != "binary")):
                raise ValueError("invalid release install mode")
    required = {"linux-x64", "openwrt-source"} if require_source else {"linux-x64"}
    if latest not in releases or not required <= releases[latest]["assets"].keys():
        raise ValueError("latest release lacks required platforms")
    return manifest


def read_manifest(root: Path, *, require_source: bool = True) -> dict:
    return parse_manifest(read_bytes(root / "manifest.json", MAX_MANIFEST_BYTES), require_source=require_source)


def verify_asset(root: Path, asset: dict) -> None:
    path = root / asset["path"]
    if file_size(path, MAX_DOWNLOAD_SIZE) != asset["size"]:
        raise ValueError(f"release size mismatch: {path}")
    recorded = read_bytes(path.with_name(path.name + ".sha256"), 4096).decode("utf-8").removesuffix("\n")
    with path.open("rb") as stream:
        checksum = hashlib.file_digest(stream, "sha256").hexdigest()
    if checksum != asset["sha256"] or recorded not in (checksum, f"{checksum}  {path.name}", f"{checksum} *{path.name}"):
        raise ValueError(f"release checksum mismatch: {path}")


def build_platform() -> str:
    platform = os.getenv("LINK42_AGENT_PLATFORM") or "linux-x64-glibc2.31"
    if not X64_PLATFORM.fullmatch(platform):
        raise ValueError("invalid LINK42_AGENT_PLATFORM")
    return platform


def build_key(source_digest: str, *, project: Path = PROJECT) -> str:
    """The cache, prepared directory and image must agree on all build inputs."""
    mode = os.getenv("LINK42_AGENT_BUILD_MODE") or "docker"
    if mode not in {"local", "docker"}:
        raise ValueError("invalid LINK42_AGENT_BUILD_MODE")
    image = os.getenv("LINK42_AGENT_BUILD_IMAGE") or "python:3.11-slim-bullseye"
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]*(@sha256:[a-f0-9]{64})?", image):
        raise ValueError("invalid LINK42_AGENT_BUILD_IMAGE")
    digest = hashlib.sha256(json.dumps([build_platform(), mode, image, source_digest]).encode())
    for path in BUILD_INPUTS:
        digest.update(hashlib.sha256(read_bytes(project / "scripts" / path, 2 * 1024 * 1024)).digest())
    return digest.hexdigest()


def verify_binary_release(
    root: Path, manifest: dict, version: str, protocol: int, source_digest: str, *,
    project: Path = PROJECT, match_build: bool = True,
) -> None:
    """Validate the single checkout-specific build and every copy of its binary."""
    if manifest["latest"] != version or len(manifest["releases"]) != 1:
        raise ValueError("expected only the current Agent version")
    release = manifest["releases"][version]
    if release.get("protocol_version") != protocol or release.get("source_sha256") != source_digest:
        raise ValueError("Agent protocol or source differs from this checkout")
    if match_build and release.get("build_key") != build_key(source_digest, project=project):
        raise ValueError("stale Agent build inputs (build_key)")
    assets = release["assets"]
    platforms = set(assets) - {"openwrt-source"}
    if match_build and platforms != {build_platform(), "linux-x64"}:
        raise ValueError("Agent platforms differ from the requested build")
    generic = assets["linux-x64"]
    for platform in sorted(platforms):
        asset = assets[platform]
        if (not X64_PLATFORM.fullmatch(platform) or asset["path"] != f"link42-agent-{platform}-{version}"
                or asset["sha256"] != generic["sha256"] or asset["size"] != generic["size"]):
            raise ValueError("inconsistent binary alias")
        verify_asset(root, asset)
    verify_asset(root, {**generic, "path": BINARY})
    with (root / BINARY).open("rb") as stream:
        header = stream.read(20)
        if header[:6] != b"\x7fELF\x02\x01" or header[18:20] != b"\x3e\x00":
            raise ValueError("expected a Linux x86-64 binary")


def verify_static(project: Path) -> None:
    for relative in ("deploy/sh/link42-agent.sh", "udp2raw_sh/udp2raw.sh"):
        if not read_bytes(project / relative, 2 * 1024 * 1024).startswith(b"#!/bin/sh\n"):
            raise ValueError(f"invalid installer: {relative}")
    binary_root = project / "plugins/udp2raw/assets"
    if not binary_root.exists():
        binary_root = project / "udp2raw_sh/udp2raw_bin"
    for name in UDP2RAW:
        path = binary_root / name
        file_size(path, MAX_DOWNLOAD_SIZE)
        with path.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                raise ValueError(f"invalid UDP2RAW binary: {name}")


def verify(root: Path, *, project: Path = PROJECT, current: bool = False) -> None:
    verify_static(project)
    manifest = read_manifest(root)
    if not current:
        for release in manifest["releases"].values():
            for asset in release["assets"].values():
                verify_asset(root, asset)
        return

    files = source_files(project)
    version, protocol = version_constants(files[VERSION_FILE])
    expected = source_tar(files)
    verify_binary_release(root, manifest, version, protocol, hashlib.sha256(expected).hexdigest(), project=project)
    latest = manifest["releases"][version]
    assets = latest["assets"]
    if assets["openwrt-source"]["path"] != SOURCE:
        raise ValueError("unexpected Agent source filename")
    verify_asset(root, assets["openwrt-source"])
    with gzip.open(root / SOURCE, "rb") as stream:
        check_source(stream, expected, latest.get("source_sha256"))
    paths = {BINARY, *(asset["path"] for asset in assets.values())}
    paths |= {name + ".sha256" for name in paths}
    paths.add("manifest.json")
    for path in root.iterdir():
        if path.name not in paths or path.is_symlink() or not path.is_file():
            raise ValueError(f"unexpected file in embedded release: {path.name}")
