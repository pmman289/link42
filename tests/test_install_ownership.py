"""Installation identity and deletion boundaries. Run only in the artifact VM."""

from pathlib import Path
import os
import subprocess

import pytest


pytestmark = pytest.mark.runs_artifact
INSTALLER = (Path(__file__).resolve().parents[1] / "deploy/sh/link42-agent.sh").read_text(encoding="utf-8")


def quoted(path):
    return "'" + str(path).replace("'", "'\\''") + "'"


def write(path, text, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)


class Installation:
    def __init__(self, root, backend="systemd"):
        self.root = root
        self.base = root / "install"
        self.binary = root / "bin with space" / "age$nt"
        self.udp = root / "bin" / "udp2raw"
        self.wrapper = root / "libexec/link42-udp2raw-systemd"
        self.env = root / "agent 'settings %n" / "agent.env"
        self.loader = self.env.with_name("load-env.sh")
        self.unit = root / ("systemd/custom.service" if backend == "systemd" else "init/custom")
        self.calls = root / "calls"
        self.script = root / "installer.sh"
        source = (INSTALLER.replace("/etc/systemd/system/", str(root / "systemd") + "/")
                  .replace("/etc/init.d/", str(root / "init") + "/")
                  .replace("/etc/link42", str(root / "default-env"))
                  .replace("/etc/wireguard", str(root / "default-wg"))
                  .replace("/opt/link42-agent", str(root / "default-base"))
                  .replace("/usr/local/bin/link42-agent", str(root / "default-bin"))
                  .replace("/usr/local/bin/udp2raw", str(root / "default-udp"))
                  .replace("/usr/local/libexec/link42-udp2raw-systemd", str(self.wrapper))
                  .replace("/etc/udp2raw/", str(root / "standalone") + "/"))
        start = source.index("\ndetect_service_backend() {")
        end = source.index("\nuninstall_systemd_service() {", start)
        write(self.script, source[:start] + '\ndetect_service_backend() { SERVICE_BACKEND="$TEST_BACKEND"; }\n' + source[end:])
        commands = root / "commands"
        record = '''printf '%s %s\\n' "${0##*/}" "$*" >> "$TEST_CALLS"\n'''
        for name, body in {
            "id": "echo 0", "uname": "echo x86_64", "ldd": "echo glibc",
            "systemctl": record, "rc-service": record,
            "rc-update": record + 'if [ "$1" = show ]; then echo " custom | default"; fi',
            "wg": "exit 1", "apt-get": record + "exit 1", "curl": record + "exit 1",
        }.items():
            write(commands / name, "#!/bin/sh\nset -eu\n" + body + "\n", 0o700)
        self.params = {
            "PATH": f"{commands}:{os.environ['PATH']}", "TEST_CALLS": str(self.calls), "TEST_BACKEND": backend,
            "LINK42_AGENT_SERVICE_NAME": "custom", "LINK42_ENV_DIR": str(self.env.parent),
            "LINK42_SERVER_URL": "https://controller.example", "LINK42_AGENT_TOKEN": "private-test-value",
            "LINK42_NODE_ID": "8", "LINK42_INSTALL_DIR": str(self.base), "LINK42_AGENT_BIN": str(self.binary),
            "LINK42_UDP2RAW_BIN": str(self.udp), "LINK42_MIMIC_SYSTEM_CONFIG_DIR": str(root / "mimic"),
            "LINK42_WIREGUARD_DIR": str(root / "wireguard"), "LINK42_GRE_DIR": str(root / "gre"),
        }

    def legacy(self):
        # The 0.6.34 installer did not persist the service name.
        write(self.env, "".join(
            f"{key}={quoted(value)}\n" for key, value in self.params.items()
            if key.startswith("LINK42_") and key != "LINK42_AGENT_SERVICE_NAME"
        ))
        write(self.binary, "#!/bin/sh\nexit 87\n", 0o700)
        write(self.base / "keep", "administrator file\n")
        write(self.loader, "load_env_file() {\n  unset LINK42_AGENT_TOKEN\n}\n")
        if self.params["TEST_BACKEND"] == "systemd":
            path = str(self.env).replace("%", "%%")
            binary = str(self.binary).replace("$", "$$")
            write(self.unit, f'[Unit]\nDescription=Link42 Agent\n[Service]\nEnvironmentFile={path}\nExecStart="{binary}"\n')
        elif self.params["TEST_BACKEND"] == "openrc":
            write(self.unit, f'''#!/sbin/openrc-run
description="Link42 Agent"
command={quoted(self.binary)}
start_pre() {{
  if [ -f {quoted(self.env)} ]; then
    load_env_file {quoted(self.env)}
  fi
}}
''', 0o700)
        else:
            write(self.unit, f'''#!/bin/sh
USE_PROCD=1
AGENT_ENV_FILE={quoted(self.env)}
start_service() {{
  procd_set_param command {quoted(self.binary)}
}}
printf 'custom %s\\n' "$*" >> "$TEST_CALLS"
''', 0o700)

    def run(self, action):
        result = subprocess.run(["/bin/sh", str(self.script), action], env=self.params,
                                text=True, capture_output=True, timeout=15)
        assert "private-test-value" not in result.stdout + result.stderr
        return result

    def snapshot(self):
        return {path: (path.stat().st_mode, path.read_bytes()) for path in self.root.rglob("*") if path.is_file()}

    def reject(self, action):
        before = self.snapshot()
        result = self.run(action)
        assert result.returncode != 0, (result.stdout, result.stderr)
        assert "ERROR:" in result.stderr
        assert not self.calls.exists(), self.calls.read_text()
        assert self.snapshot() == before
        assert not list(self.root.rglob(".link42-install.lock"))


@pytest.mark.parametrize("action", ["install", "uninstall", "remove"])
@pytest.mark.parametrize("key", [
    "LINK42_AGENT_BIN", "LINK42_INSTALL_DIR", "LINK42_UDP2RAW_BIN", "LINK42_MIMIC_SYSTEM_CONFIG_DIR",
])
def test_explicit_paths_cannot_retarget_an_existing_installation(tmp_path, action, key):
    node = Installation(tmp_path)
    node.legacy()
    unrelated = tmp_path / "unrelated"
    if key.endswith("_DIR"):
        write(unrelated / "src/apps/agent/link42_agent/main.py", "different project")
        write(unrelated / "src/packages/link42_common/version.py", "other version")
    else:
        write(unrelated, "other executable", 0o700)
    node.params[key] = str(unrelated)
    node.reject(action)


@pytest.mark.parametrize("conflict", ["binary", "loader", "unit", "environment", "linked", "alias"])
def test_new_install_cannot_adopt_preexisting_files(tmp_path, conflict):
    node = Installation(tmp_path)
    if conflict == "binary":
        write(node.binary, "a different program", 0o700)
    elif conflict == "loader":
        write(node.loader, "other loader")
    elif conflict == "unit":
        write(node.unit, "[Unit]\nDescription=Link42 Agent\n")
    elif conflict == "environment":
        write(node.env, "LINK42_NODE_ID=8\n")
    elif conflict == "linked":
        node.legacy()
        os.link(node.binary, tmp_path / "other")
    else:
        node.params["LINK42_AGENT_BIN"] = str(node.unit)
    node.reject("install")


@pytest.mark.parametrize("conflict", [
    "node-only", "duplicate", "wrong-env", "wrong-bin", "second-command", "unknown-loader",
    "udp2raw-wrapper", "udp2raw-extra", "mimic-invalid-block", "mimic-extra", "mimic-unowned",
])
def test_uninstall_fails_before_stopping_services_with_partial_or_conflicting_ownership(tmp_path, conflict):
    node = Installation(tmp_path)
    node.legacy()
    udp = node.env.parent / "middleware/udp2raw"
    mimic = node.env.parent / "middleware/mimic"
    if conflict == "node-only":
        node.unit.unlink()
        write(node.env, "LINK42_NODE_ID=8\n")
    elif conflict == "duplicate":
        write(node.env, node.env.read_text() + f"LINK42_AGENT_BIN={quoted(node.binary)}\n")
    elif conflict == "wrong-env":
        write(node.unit, node.unit.read_text().replace("EnvironmentFile=", "EnvironmentFile=/other"))
    elif conflict == "wrong-bin":
        write(node.unit, node.unit.read_text().replace("ExecStart=", "ExecStart=/wrong"))
    elif conflict == "second-command":
        write(node.unit, node.unit.read_text() + " ExecStart=/different\n")
    elif conflict == "unknown-loader":
        write(node.loader, "another application's script\n")
    elif conflict == "udp2raw-wrapper":
        write(udp / "client", "instance -c\n")
        write(node.wrapper, "config_dir='/another/installation'\n", 0o700)
    elif conflict == "udp2raw-extra":
        write(udp / ".local-backup", "keep me")
    elif conflict == "mimic-invalid-block":
        write(mimic / "eth0/demo.conf", "# instance demo\n")
        write(tmp_path / "mimic/eth0.conf", "# BEGIN Link42 managed mimic filters\n")
    elif conflict == "mimic-unowned":
        write(mimic / "eth0/other.conf", "administrator filters\n")
    else:
        write(mimic / "eth0/admin.notes", "keep me")
    node.reject("uninstall")


@pytest.mark.parametrize("backend", ["systemd", "openrc", "openwrt-procd"])
def test_legacy_service_discovers_custom_paths_without_receiving_secrets(tmp_path, backend):
    node = Installation(tmp_path, backend)
    node.legacy()
    node.params = {k: v for k, v in node.params.items() if not k.startswith("LINK42_") or k == "LINK42_AGENT_SERVICE_NAME"}
    result = node.run("uninstall")
    assert result.returncode == 0, result.stderr
    assert not any(path.exists() for path in (node.unit, node.env, node.loader, node.binary))
    assert (node.base / "keep").read_text() == "administrator file\n"
    calls = node.calls.read_text()
    assert ("disable --now" if backend == "systemd" else "custom stop") in calls
    result = node.run("remove")
    assert result.returncode == 0, result.stderr
    assert node.calls.read_text() == calls


@pytest.mark.parametrize("wrapper", ["legacy", "current", "absent"])
def test_only_a_matching_middleware_launcher_can_claim_a_binary(tmp_path, wrapper):
    node = Installation(tmp_path)
    node.legacy()
    node.params["LINK42_AGENT_BIN"] = str(tmp_path / "unused/.." / node.binary.relative_to(tmp_path))
    config = node.env.parent / "middleware/udp2raw"
    write(config / "client", "demo -c\n")
    write(node.udp, "shared program", 0o700)
    if wrapper != "absent":
        command = f'exec {quoted(node.udp)} "$@"' if wrapper == "legacy" else f"bin={quoted(node.udp)}"
        write(node.wrapper, f"config_dir={quoted(config)}\n{command}\n", 0o700)
    result = node.run("uninstall")
    assert result.returncode == 0, result.stderr
    assert not config.exists()
    assert not node.wrapper.exists()
    assert node.udp.exists() == (wrapper == "absent")


def test_uninstall_preserves_unmanaged_mimic_filters_and_their_permissions(tmp_path):
    node = Installation(tmp_path)
    node.legacy()
    mimic = node.env.parent / "middleware/mimic"
    write(mimic / "eth0/demo.conf", "# instance demo\nfilter = remote=192.0.2.1:9001\n")
    write(mimic / "eth0/old.paused", "# instance old\nfilter = remote=192.0.2.2:9002\n")
    user_filter = "filter = remote=192.0.2.3:9003\n"
    system = tmp_path / "mimic/eth0.conf"
    write(system, user_filter + "# BEGIN Link42 managed mimic filters\nfilter = remote=192.0.2.1:9001\n"
          "# END Link42 managed mimic filters\n", 0o640)
    result = node.run("uninstall")
    assert result.returncode == 0, result.stderr
    assert not mimic.exists()
    assert system.read_text() == user_filter
    assert system.stat().st_mode & 0o777 == 0o640
    assert "systemctl restart mimic@eth0.service" in node.calls.read_text()
