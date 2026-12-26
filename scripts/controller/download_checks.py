"""Bounded HTTP checks for the controller image and its anonymous downloads."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from http.client import HTTPConnection, HTTPSConnection, HTTPResponse
import json
from pathlib import Path
import re
from time import monotonic
from urllib.parse import urlsplit

from scripts.agent.release_assets import (
    BINARY, MAX_DOWNLOAD_SIZE, MAX_MANIFEST_BYTES, PROJECT, SOURCE, UDP2RAW,
    read_manifest, validate_version,
)


class VerificationError(ValueError):
    """Safe diagnostic that never contains HTTP response data or credentials."""


@dataclass(frozen=True)
class Download:
    sha256: str
    size: int
    prefix: bytes


def read_response(response: HTTPResponse, limit: int, capture: int) -> Download:
    """Hash incrementally, including responses without Content-Length."""
    declared = response.getheader("Content-Length")
    if declared is not None and (not re.fullmatch("[0-9]{1,10}", declared) or int(declared) > limit):
        raise VerificationError("invalid download length")
    prefix = bytearray()
    digest = hashlib.sha256()
    size = 0
    deadline = monotonic() + 900
    while chunk := response.read1(min(65536, limit - size + 1)):
        if monotonic() > deadline:
            raise VerificationError("download timed out")
        size += len(chunk)
        if size > limit:
            raise VerificationError("download exceeds size limit")
        digest.update(chunk)
        prefix.extend(chunk[:capture - len(prefix)])
    if size == 0 or (declared is not None and int(declared) != size):
        raise VerificationError("empty or truncated response")
    return Download(digest.hexdigest(), size, bytes(prefix))


class Controller:
    def __init__(self, base_url: str, *, local: bool = False):
        origin = urlsplit(base_url)
        if (origin.scheme not in ("http", "https") or not origin.hostname or origin.username is not None
                or origin.path not in ("", "/") or origin.query or origin.fragment or origin.port == 0
                or origin.netloc.endswith(":") or any(c in base_url for c in "?#\\")
                or any(c.isspace() or not c.isprintable() for c in base_url)):
            raise VerificationError("expected an HTTP(S) origin without credentials, path, query or fragment")
        if local and (origin.hostname != "127.0.0.1" or origin.port is None):
            raise VerificationError("local verification requires a loopback address and explicit port")
        self.hostname = origin.hostname
        self.port = origin.port
        self.scheme = origin.scheme
        self.local = local

    def request(self, path: str, *, limit: int = MAX_DOWNLOAD_SIZE, capture: int = 32,
                status: int = 200, token: str = "", body: bytes | None = None) -> Download:
        if (token or body is not None) and not self.local:
            raise VerificationError("credentials are only permitted for local verification")
        # http.client neither inherits proxy settings nor follows redirects.
        connection = HTTPSConnection if self.scheme == "https" else HTTPConnection
        client = connection(self.hostname, self.port, timeout=30)
        headers = {"Content-Type": "application/json"} if body is not None else {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            client.request("POST" if body is not None else "GET", path, body, headers)
            with client.getresponse() as response:
                if response.status != status:
                    raise VerificationError(f"unexpected HTTP {response.status} for {path}")
                return read_response(response, limit, capture)
        finally:
            client.close()

    def small(self, path: str, limit: int = 4096, **kwargs) -> bytes:
        return self.request(path, limit=limit, capture=limit, **kwargs).prefix

    def checked_download(self, path: str, magic: bytes) -> Download:
        response = self.request(path)
        if not response.prefix.startswith(magic):
            raise VerificationError(f"unexpected file type: {path}")
        expected = f"{response.sha256}  {path.rsplit('/', 1)[1]}\n".encode()
        if self.small(path + ".sha256") != expected:
            raise VerificationError(f"download checksum mismatch: {path}")
        return response

    def check_startup(self, credentials: bytes, root: Path, version: str) -> dict:
        self.small("/api/auth/me", status=401)
        self.small("/api/agent/releases", status=401)
        panel = self.small("/", 2 * 1024 * 1024)
        if b'id="root"' not in panel or b"/assets/" not in panel:
            raise VerificationError("controller did not serve the built web panel")
        if (json.loads(self.small("/api/health")).get("status") != "ok"
                or json.loads(self.small("/api/ready")).get("status") != "ready"):
            raise VerificationError("controller is not healthy and ready after serving the panel")
        if len(credentials) > 4096:
            raise VerificationError("unexpected initial credential file")
        fields = dict(line.split("=", 1) for line in credentials.decode().splitlines())
        if set(fields) != {"username", "password"} or not all(fields.values()):
            raise VerificationError("missing initial credentials")
        login = json.loads(self.small("/api/auth/login", body=json.dumps(fields).encode()))
        token = login.get("token")
        if not isinstance(token, str) or not re.fullmatch("[a-zA-Z0-9_-]{1,512}", token):
            raise VerificationError("no valid session from local login")
        actual = json.loads(self.small("/api/agent/releases", MAX_MANIFEST_BYTES, token=token))
        expected = read_manifest(root)
        if actual["latest"] != version or expected["latest"] != version:
            raise VerificationError("controller served the wrong Agent version")
        prepared = expected["releases"][version]
        served = actual["releases"][version]
        if served.get("protocol_version") != prepared["protocol_version"]:
            raise VerificationError("controller served the wrong protocol version")
        assets = prepared["assets"]
        live = served["assets"]
        if set(assets) != set(live):
            raise VerificationError("controller served the wrong set of platforms")
        for platform, asset in assets.items():
            if (any(asset.get(key) != live[platform].get(key) for key in ("path", "sha256", "size"))
                    or asset.get("install_mode", "binary") != live[platform].get("install_mode", "binary")):
                raise VerificationError(f"controller served unexpected metadata for {platform}")
        return assets


def check_local_file(download: Download, path: Path) -> None:
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != download.sha256:
            raise VerificationError(f"download differs from the local build input: {path.name}")


def verify(base_url: str, version: str, *, local_release: Path | None = None, credentials: bytes = b"") -> None:
    validate_version(version)
    controller = Controller(base_url, local=local_release is not None)
    assets = {}
    if local_release is not None:
        assets = controller.check_startup(credentials, local_release, version)
    for name, relative in (("link42-agent.sh", "deploy/sh/link42-agent.sh"), ("udp2raw.sh", "udp2raw_sh/udp2raw.sh")):
        script = controller.request(f"/sh/{name}", limit=2 * 1024 * 1024)
        if not script.prefix.startswith(b"#!/bin/sh\n"):
            raise VerificationError(f"invalid installation script: {name}")
        if local_release is not None:
            check_local_file(script, PROJECT / relative)

    expected = {key: asset["sha256"] for key, asset in assets.items()}
    for name, key, magic in ((BINARY, "linux-x64", b"\x7fELF"), (SOURCE, "openwrt-source", b"\x1f\x8b")):
        for prefix in ("/res/link42", f"/res/link42/{version}"):
            result = controller.checked_download(f"{prefix}/{name}", magic)
            if result.sha256 != expected.setdefault(key, result.sha256):
                raise VerificationError(f"latest and versioned downloads disagree for {name}")
    for platform, digest in expected.items():
        endpoint = f"/api/agent/releases/{version}"
        result = controller.request(f"{endpoint}/download?platform={platform}")
        metadata = json.loads(controller.small(f"{endpoint}/sha256?platform={platform}"))
        if result.sha256 != digest or metadata["sha256"] != digest:
            raise VerificationError(f"self-upgrade API checksum mismatch for {platform}")
    for name in UDP2RAW:
        result = controller.checked_download(f"/sh/udp2raw_bin/{name}", b"\x7fELF")
        if local_release is not None:
            check_local_file(result, PROJECT / "udp2raw_sh/udp2raw_bin" / name)
