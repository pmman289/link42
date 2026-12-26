"""Pure release format tests. No shell, installers, network, or generated binaries."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile

import pytest

ROOT = Path(__file__).resolve().parents[1]
# The pytest console entry point does not put the checkout on sys.path.
sys.path.insert(0, str(ROOT))
try:
    from scripts.agent import release_assets as assets
    from scripts.controller import download_checks as checks
finally:
    sys.path.pop(0)


@pytest.fixture
def manifest():
    platforms = {
        "linux-x64": {"size": 1, "sha256": "a" * 64, "path": "linux-x64"},
        "linux-x64-glibc2.31": {"size": 1, "sha256": "a" * 64, "path": "linux-glibc"},
        "openwrt-source": {
            "size": 2, "sha256": "b" * 64, "path": "archive/source.tar.gz", "install_mode": "source",
        },
    }
    return {"latest": "1.0.0", "releases": {"1.0.0": {"assets": platforms, "protocol_version": 1}}}


def test_manifest_allows_versioned_and_generic_platforms(manifest):
    manifest["releases"]["0.1.0"] = {"assets": {"linux-x64": {"size": 32, "sha256": "c" * 64, "path": "old"}}}
    assert assets.parse_manifest(json.dumps(manifest).encode()) == manifest


@pytest.mark.parametrize(("field", "value"), [
    ("path", ""), ("path", "../secret"), ("path", "dir/./file"), ("path", "dir//file"),
    ("path", "/absolute"), ("path", "a\\b"), ("path", "dir/\x00file"), ("path", "foo.sha256"),
    ("path", "manifest.json"), ("path", "~user/file"), ("path", 12), ("path", "a" * 513),
    ("sha256", "z" * 64), ("sha256", "a" * 63), ("sha256", None),
    ("size", -1), ("size", True), ("size", "4"), ("size", 0), ("size", assets.MAX_DOWNLOAD_SIZE + 1),
    ("install_mode", "source"), ("install_mode", False),
])
def test_manifest_rejects_invalid_asset_metadata(manifest, field, value):
    manifest["releases"]["1.0.0"]["assets"]["linux-x64"][field] = value
    with pytest.raises(ValueError):
        assets.parse_manifest(json.dumps(manifest).encode())


@pytest.mark.parametrize("version", ["latest", "1", "1.0", "0.1.0/../a", "1.2.3\n", "1.2.3-" + "x" * 27])
def test_version_validation_matches_agent_target_contract(version):
    with pytest.raises(ValueError):
        assets.validate_version(version)


def test_empty_duplicate_missing_and_oversized_manifest_fields_fail_closed(manifest, monkeypatch):
    with pytest.raises(ValueError, match="duplicate"):
        assets.parse_manifest(b'{"latest":"0.1.0","latest":"0.2.0","releases":{}}')
    with pytest.raises(ValueError):
        assets.parse_manifest(b'{"latest":"0.1.0","releases":{}}')
    del manifest["releases"]["1.0.0"]["assets"]["openwrt-source"]
    data = json.dumps(manifest).encode()
    assert assets.parse_manifest(data, require_source=False) == manifest
    with pytest.raises(ValueError, match="required"):
        assets.parse_manifest(data)
    monkeypatch.setattr(assets, "MAX_MANIFEST_BYTES", len(data) - 1)
    with pytest.raises(ValueError, match="size"):
        assets.parse_manifest(data, require_source=False)


def test_version_metadata_is_literal_and_unique():
    source = b'AGENT_VERSION = "0.7.0"\nAGENT_PROTOCOL_VERSION = 1\n'
    assert assets.version_constants(source) == ("0.7.0", 1)
    with pytest.raises(ValueError):
        assets.version_constants(source * 2)
    with pytest.raises(ValueError):
        assets.version_constants(source.replace(b'"0.7.0"', b'load_version()'))
    with pytest.raises(ValueError):
        assets.version_constants(source.replace(b'= 1', b'= True'))


def test_agent_source_is_reproducible_without_owner_or_timestamp_metadata():
    files = {"packages/link42_common/version.py": b"example", "apps/agent/agent_entry.py": b""}
    raw = assets.source_tar(files)
    compressed = assets.compress_tar(raw)
    assert compressed == assets.compress_tar(assets.source_tar(dict(reversed(files.items()))))
    assert gzip.decompress(compressed) == raw
    assert compressed[4:8] == bytes(4)
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        assert archive.getnames() == sorted(files)
        for entry in archive:
            assert entry.isreg() and entry.mode == 0o644
            assert entry.uname == entry.gname == ""
            assert entry.uid == entry.gid == entry.mtime == 0
            assert archive.extractfile(entry).read() == files[entry.name]


def test_archive_enforces_exact_member_and_byte_limits(monkeypatch):
    monkeypatch.setattr(assets, "MAX_SOURCE_MEMBERS", 2)
    monkeypatch.setattr(assets, "MAX_SOURCE_BYTES", 3)
    assets.source_tar({"first": b"abc", "second": b""})
    with pytest.raises(ValueError):
        assets.source_tar({"first": b"abc", "second": b"d"})
    with pytest.raises(ValueError):
        assets.source_tar({"first": b"", "second": b"", "third": b""})


class Response(io.BytesIO):
    def __init__(self, data, declared=None):
        super().__init__(data)
        self.declared = declared

    def getheader(self, name):
        assert name == "Content-Length"
        return self.declared


def test_http_verifier_hashes_the_whole_file_and_only_buffers_the_requested_prefix():
    data = b"A" * 70_000 + b"Z"
    expected = checks.Download(hashlib.sha256(data).hexdigest(), len(data), b"AAA")
    for size in (None, str(len(data))):
        assert checks.read_response(Response(data, size), len(data), 3) == expected


@pytest.mark.parametrize(("payload", "size"), [
    (b"", None), (b"abc", "4"), (b"abc", "1"), (b"abcde", None), (b"abc", "500"),
    (b"abc", "-1"), (b"abc", "4.5"), (b"abc", "9999999999999999999999"),
])
def test_http_verifier_rejects_invalid_or_unbounded_response(payload, size):
    with pytest.raises(ValueError):
        checks.read_response(Response(payload, size), 4, 4)


@pytest.mark.parametrize("url", [
    "http://user@localhost", "http://host/path", "http://host:0", "https://host:65536",
    "https://host:1?q=1", "https://host#ignored", "file:///tmp/asset", "http://host\n", "https://host:",
])
def test_verification_rejects_non_origins(url):
    with pytest.raises(ValueError):
        checks.Controller(url)


def test_remote_verification_never_accepts_credentials():
    for remote in ("http://host:8080", "https://[2001:db8::1]:443", "https://127.0.0.1"):
        controller = checks.Controller(remote)
        with pytest.raises(ValueError, match="credentials"):
            controller.request("/api/agent/releases", token="example")
        with pytest.raises(ValueError, match="loopback"):
            checks.Controller(remote, local=True)
    checks.Controller("http://127.0.0.1:12000", local=True)


def test_build_and_publish_share_the_verified_image_contract():
    script = (ROOT / "scripts/controller/build-image.sh").read_text()
    entry = (ROOT / "scripts/release-all.sh").read_text()
    push = (ROOT / "scripts/controller/push-image.sh").read_text()
    publish = (ROOT / "scripts/controller/publish-dockerhub.sh").read_text()
    dockerfile = (ROOT / "Dockerfile.controller").read_text()
    assert "AS agent-prepared" in dockerfile
    assert "verify-release-assets.py ./releases/agent --current" in dockerfile
    assert entry.index("link42_check_flags SKIP_CONTROLLER VERIFY_ONLY") < entry.index("publish-dockerhub.sh")
    for workflow in (entry, push, publish):
        assert workflow.index("link42_usage") < workflow.index("link42_load_release_env")
    assert script.index("verify-release-assets.py dist/controller-agent-releases --current") < script.index(
        "docker build --build-arg LINK42_AGENT_ASSETS=agent-prepared"
    )
    for workflow in (push, publish):
        assert workflow.index("scripts/controller/build-image.sh") < workflow.index("docker push")
    assert 'if [[ "$VERIFY_ONLY" == 1 ]]' in publish
    assert "volume-nocopy" in publish and "--network none" in publish
    assert "10001:10001 /link42" in publish and "chown -R" not in publish
    assert "owns_test_volume && docker volume rm" in publish
    assert 'Authorization: Bearer $' not in publish


def test_prepared_and_clean_images_check_the_same_build_inputs():
    script = (ROOT / "scripts/controller/build-image.sh").read_text()
    dockerfile = (ROOT / "Dockerfile.controller").read_text()
    built = dockerfile.split(" AS agent-build\n", 1)[1].split("FROM scratch", 1)[0]
    verifier = dockerfile.split(" AS verify-assets\n", 1)[1].split(" AS runtime-base", 1)[0]
    for stage in (built, verifier):
        assert "COPY scripts/lib/release.sh ./scripts/lib/" in stage
        assert "COPY scripts/agent/ ./scripts/agent/" in stage
        assert "ARG LINK42_AGENT_PLATFORM\n" in stage
        assert "ARG LINK42_AGENT_BUILD_IMAGE\n" in stage
    assert "LINK42_AGENT_BUILD_MODE=local bash scripts/agent/prepare-release-assets.sh" in built
    assert "ARG LINK42_AGENT_ASSETS\n" in verifier
    assert 'if [ "$LINK42_AGENT_ASSETS" = agent-build ]; then export LINK42_AGENT_BUILD_MODE=local; fi' in verifier
    assert "ARG LINK42_AGENT_BUILD_MODE=docker" in verifier
    for key in ("LINK42_AGENT_BUILD_MODE", "LINK42_AGENT_BUILD_IMAGE", "LINK42_AGENT_PLATFORM"):
        assert '--build-arg "' + key + '=${' + key + ':-' in script
    assert "fi\n\"$PYTHON_BIN\" scripts/agent/verify-release-assets.py dist/controller-agent-releases --current" in script


def _save_fixture_file(path, data):
    path.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    path.with_name(path.name + ".sha256").write_text(f"{digest}  {path.name}\n")
    return {"path": path.name, "size": len(data), "sha256": digest}


@pytest.fixture
def prepared_release(tmp_path, monkeypatch):
    """Only inert files under tmp_path. Neither a compiler nor a command line is invoked."""
    for key in ("LINK42_AGENT_BUILD_MODE", "LINK42_AGENT_BUILD_IMAGE", "LINK42_AGENT_PLATFORM"):
        monkeypatch.delenv(key, raising=False)
    project = tmp_path / "checkout"
    root = tmp_path / "release"
    root.mkdir()

    def write(relative, data):
        target = project / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)

    for relative in assets.BUILD_INPUTS:
        write("scripts/" + relative, relative.encode())
    for relative in ("deploy/sh/link42-agent.sh", "udp2raw_sh/udp2raw.sh"):
        write(relative, b"#!/bin/sh\n")
    for name in assets.UDP2RAW:
        write("udp2raw_sh/udp2raw_bin/" + name, b"\x7fELF")
    for package in assets.SOURCE_DIRS:
        write(package + "/__init__.py", b"")
    write(assets.VERSION_FILE, b'AGENT_VERSION = "1.0.0"\nAGENT_PROTOCOL_VERSION = 1\n')
    write(assets.ENTRY_POINT, b"# example\n")
    write("apps/agent/link42_agent/main.py", b"# example\n")
    archive = assets.source_tar(assets.source_files(project))
    digest = hashlib.sha256(archive).hexdigest()
    data = b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\x00fixture"
    _save_fixture_file(root / assets.BINARY, data)
    entries = {
        key: _save_fixture_file(root / f"link42-agent-{key}-1.0.0", data)
        for key in ("linux-x64", "linux-x64-glibc2.31")
    }
    entries["openwrt-source"] = {
        **_save_fixture_file(root / assets.SOURCE, assets.compress_tar(archive)), "install_mode": "source",
    }
    release = {
        "assets": entries, "protocol_version": 1, "source_sha256": digest,
        "build_key": assets.build_key(digest, project=project),
    }
    manifest = {"latest": "1.0.0", "releases": {"1.0.0": release}}
    (root / "manifest.json").write_text(json.dumps(manifest))
    return project, root, manifest


@pytest.mark.parametrize("problem", [
    "mode", "image", "platform", "build-key", "missing-key", "protocol", "historical", "extra",
    "missing-glibc", "alternate-name", "alternate-data", "missing-generic", "missing-sidecar",
    "standalone-data", "bad-source-path", *assets.BUILD_INPUTS,
])
def test_current_prepared_release_rejects_stale_or_divergent_aliases(prepared_release, monkeypatch, problem):
    project, root, manifest = prepared_release
    assets.verify(root, project=project, current=True)
    release = manifest["releases"]["1.0.0"]
    entries = release["assets"]
    abi = entries["linux-x64-glibc2.31"]
    if problem == "mode":
        monkeypatch.setenv("LINK42_AGENT_BUILD_MODE", "local")
    elif problem == "image":
        monkeypatch.setenv("LINK42_AGENT_BUILD_IMAGE", "python:3.11-slim-bookworm")
    elif problem == "platform":
        monkeypatch.setenv("LINK42_AGENT_PLATFORM", "linux-x64")
    elif problem == "build-key":
        release["build_key"] = "a" * 64
    elif problem == "missing-key":
        del release["build_key"]
    elif problem == "protocol":
        release["protocol_version"] = 2
    elif problem == "historical":
        manifest["releases"]["0.9.0"] = release
    elif problem == "extra":
        (root / "stray").write_bytes(b"unexpected")
    elif problem == "missing-glibc":
        del entries["linux-x64-glibc2.31"]
        (root / abi["path"]).unlink()
        (root / (abi["path"] + ".sha256")).unlink()
    elif problem == "alternate-name":
        abi["path"] = entries["linux-x64"]["path"]
    elif problem == "alternate-data":
        # A valid header, an updated manifest and a matching sidecar are not sufficient.
        path = root / abi["path"]
        abi.update(_save_fixture_file(path, path.read_bytes()[:-1] + b"!"))
    elif problem == "missing-generic":
        (root / assets.BINARY).unlink()
        (root / (assets.BINARY + ".sha256")).unlink()
    elif problem == "missing-sidecar":
        (root / (assets.BINARY + ".sha256")).unlink()
    elif problem == "standalone-data":
        path = root / assets.BINARY
        _save_fixture_file(path, path.read_bytes()[:-1] + b"!")
    elif problem == "bad-source-path":
        entries["openwrt-source"].update(_save_fixture_file(root / "another-source", (root / assets.SOURCE).read_bytes()))
        (root / assets.SOURCE).unlink()
        (root / (assets.SOURCE + ".sha256")).unlink()
    else:
        (project / "scripts" / problem).write_bytes(b"changed build input")
    (root / "manifest.json").write_text(json.dumps(manifest))
    with pytest.raises(ValueError):
        assets.verify(root, project=project, current=True)
    # The historical verifier still accepts different builds and multiple versions.
    assets.verify(root, project=project)


def test_current_generic_only_local_build_uses_its_own_parameters(prepared_release, monkeypatch):
    project, root, manifest = prepared_release
    release = manifest["releases"]["1.0.0"]
    abi = release["assets"].pop("linux-x64-glibc2.31")
    (root / abi["path"]).unlink()
    (root / (abi["path"] + ".sha256")).unlink()
    monkeypatch.setenv("LINK42_AGENT_PLATFORM", "linux-x64")
    monkeypatch.setenv("LINK42_AGENT_BUILD_MODE", "local")
    monkeypatch.setenv("LINK42_AGENT_BUILD_IMAGE", "local-builder:1.2.3")
    release["build_key"] = assets.build_key(release["source_sha256"], project=project)
    (root / "manifest.json").write_text(json.dumps(manifest))
    assets.verify(root, project=project, current=True)


@pytest.mark.parametrize("damage", ["duplicate", "omitted", "stale", "oversize", None])
def test_current_archive_is_bound_to_the_checkout_and_binary(damage):
    raw = assets.source_tar({"apps/agent/agent_entry.py": b"small"})
    digest = hashlib.sha256(raw).hexdigest()
    content = {
        "duplicate": raw + raw,
        "omitted": raw[:-1],
        "oversize": b"x" * (len(raw) * 50),
    }.get(damage, raw)
    with gzip.GzipFile(fileobj=io.BytesIO(assets.compress_tar(content))) as stream:
        if damage is None:
            assets.check_source(stream, raw, digest)
        else:
            with pytest.raises(ValueError):
                assets.check_source(stream, raw, "0" * 64 if damage == "stale" else digest)
            if damage == "oversize":
                assert stream.tell() == len(raw) + 1


@pytest.mark.parametrize("damage", [None, "redirect", "version", "alias", "platform", "checksum", "panel", "token"])
def test_local_probe_checks_each_public_route_without_forwarding_credentials(monkeypatch, manifest, damage):
    """Exercise the entire verifier using an in-memory HTTP connection."""
    records = []
    binary = b"\x7fELF-agent"
    source = b"\x1f\x8b-source"
    platforms = manifest["releases"]["1.0.0"]["assets"]
    for key, asset in platforms.items():
        body = source if key == "openwrt-source" else binary
        asset.update(sha256=hashlib.sha256(body).hexdigest(), size=len(body))

    def response(data, status=200):
        if not isinstance(data, bytes):
            data = json.dumps(data).encode()
        result = Response(data, str(len(data)))
        result.status = status
        return result

    class Connection:
        def __init__(self, hostname, port, timeout):
            assert (hostname, port) == ("127.0.0.1", 8100)
            assert 0 < timeout <= 30

        def request(self, method, path, data, headers):
            self.path = path
            records.append(path)
            self.authenticated = "Authorization" in headers
            if self.authenticated:
                assert path == "/api/agent/releases" and headers["Authorization"] == "Bearer test-session"
            if path == "/api/auth/login":
                assert method == "POST"
                assert json.loads(data) == {"username": "admin", "password": "example"}
            else:
                assert method == "GET" and data is None

        def getresponse(self):
            path = self.path
            if path == "/api/auth/me" or (path == "/api/agent/releases" and not self.authenticated):
                return response({"detail": "unauthorized"}, 401)
            if path == "/":
                return response(b"blank" if damage == "panel" else b'<div id="root"><script src="/assets/index.js">')
            if path in ("/api/health", "/api/ready"):
                return response({"status": "ok" if path == "/api/health" else "ready"})
            if path == "/api/auth/login":
                return response({"token": "test-session\r\n" if damage == "token" else "test-session"})
            if path == "/api/agent/releases":
                return response({**manifest, "latest": "0.9.9"} if damage == "version" else manifest)
            if path.endswith(".sh"):
                return response(b"#!/bin/sh\n", 302 if damage == "redirect" else 200)
            if path.startswith("/api/agent/releases/1.0.0/"):
                key = path.split("?platform=")[1]
                if "/sha256?" in path:
                    return response({"sha256": platforms[key]["sha256"]})
                if damage == "platform" and key == "linux-x64-glibc2.31":
                    return response(binary + b"old")
                return response(source if key == "openwrt-source" else binary)
            name = path.split("/")[-1].removesuffix(".sha256")
            payload = source if name == assets.SOURCE else binary
            if damage == "alias" and path.startswith("/res/link42/1.0.0/"):
                payload += b"unexpected"
            if path.endswith(".sha256"):
                digest = "0" * 64 if damage == "checksum" else hashlib.sha256(payload).hexdigest()
                return response(f"{digest}  {name}\n".encode())
            return response(payload)

        def close(self):
            pass

    monkeypatch.setattr(checks, "HTTPConnection", Connection)
    monkeypatch.setattr(checks, "read_manifest", lambda root: manifest)
    compared = []
    monkeypatch.setattr(checks, "check_local_file", lambda download, path: compared.append(path.name))
    kwargs = {"local_release": Path("unread"), "credentials": b"username=admin\npassword=example\n"}
    if damage is not None:
        with pytest.raises(ValueError):
            checks.verify("http://127.0.0.1:8100", "1.0.0", **kwargs)
    else:
        checks.verify("http://127.0.0.1:8100", "1.0.0", **kwargs)
        assert set(compared) == {"link42-agent.sh", "udp2raw.sh", *assets.UDP2RAW}
        for key in platforms:
            assert f"/api/agent/releases/1.0.0/download?platform={key}" in records


@pytest.mark.parametrize("damage", ["name", "manifest", "checksum", "trailing", "size", None])
def test_each_checksum_binds_the_file_content_and_name(monkeypatch, damage):
    data = b"local Agent build"
    checksum = hashlib.sha256(data).hexdigest()

    class MemoryFile:
        name = "asset"

        def __truediv__(self, relative):
            assert relative == self.name
            return self

        def with_name(self, name):
            assert name == self.name + ".sha256"
            return name

        def open(self, mode):
            assert mode == "rb"
            return io.BytesIO(data)

    sidecar = "0" * 64 if damage == "checksum" else checksum
    name = "unrelated" if damage == "name" else "asset"
    recorded = f"{sidecar}  {name}\n".encode()
    if damage == "trailing":
        recorded += recorded
    monkeypatch.setattr(assets, "file_size", lambda path, limit: len(data))
    monkeypatch.setattr(assets, "read_bytes", lambda path, limit: recorded)
    entry = {
        "path": "asset",
        "size": 1 if damage == "size" else len(data),
        "sha256": "0" * 64 if damage == "manifest" else checksum,
    }
    if damage is None:
        assets.verify_asset(MemoryFile(), entry)
    else:
        with pytest.raises(ValueError):
            assets.verify_asset(MemoryFile(), entry)


def test_slow_response_within_individual_socket_timeouts_still_has_a_deadline(monkeypatch):
    ticks = iter([0, 901])
    monkeypatch.setattr(checks, "monotonic", lambda: next(ticks))
    with pytest.raises(checks.VerificationError, match="timed out"):
        checks.read_response(Response(b"123"), 3, 3)
