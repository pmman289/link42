"""GRE 实例归属和本机故障恢复。只依赖 Agent，可以在 Python 3.9 节点测试环境运行。"""

import json

import pytest

from gre_fixtures import Host
from link42_agent import gre


def config(**changes):
    return {
        "interface_name": "gre0", "outer_local_ip": "192.0.2.1", "outer_remote_ip": "192.0.2.2",
        "tunnel_ips": ["10.42.0.1/30"], **changes,
    }


class GreHost(Host):
    def __call__(self, command, allow_failure, **kwargs):
        if command[:4] != ["ip", "link", "show", "dev"]:
            return super().__call__(command, allow_failure, **kwargs)
        self.calls.append(command)
        if command[4] in self.installed:
            return {"returncode": 0, "stdout": "1: gre: <UP> state UNKNOWN"}
        return {"returncode": 1, "stderr": "Cannot find device"}


@pytest.fixture
def host(tmp_path, monkeypatch):
    node = GreHost(tmp_path)
    monkeypatch.setattr(gre, "SYS_CLASS_NET", node.sys)
    monkeypatch.setattr(gre, "openwrt_gre_available", lambda: False)
    monkeypatch.setattr(gre, "gre_systemd_available", lambda: False)
    monkeypatch.setattr(gre, "ip_command", lambda: "ip")
    monkeypatch.setattr(gre, "run_command", node)
    return node


@pytest.mark.parametrize("operation", ["apply_gre_config", "start_gre_interface", "stop_gre_interface", "delete_gre_config"])
@pytest.mark.parametrize("name", ["gre0", "gre1"])
def test_late_task_cannot_modify_a_reassigned_configuration_even_when_stopped(host, operation, name):
    saved = {"interface_name": name, "config_identity": "gre:1:new"}
    host.config(name).write_text(json.dumps(saved))
    payload = config(interface_name="gre1", previous_interface_name="gre0", config_identity="gre:1:old")
    with pytest.raises(RuntimeError, match="different instance"):
        getattr(gre, operation)(payload, config_dir=str(host.root))
    assert not host.calls
    assert json.loads(host.config(name).read_text()) == saved


def test_device_replaced_during_systemd_stop_is_not_removed_by_the_fallback_command(host, monkeypatch):
    original = config(config_identity="gre:1:old")
    replacement = config(config_identity="gre:2:new", outer_remote_ip="192.0.2.8")
    host.config("gre0").write_text(json.dumps(original))
    host.device("gre0")

    def change_owner(argv, allow_failure):
        result = host(argv, allow_failure)
        if argv[1:3] == ["disable", "--now"]:
            host.config("gre0").write_text(json.dumps(replacement))
            host.device("gre0")
        return result

    monkeypatch.setattr(gre, "gre_systemd_available", lambda: True)
    monkeypatch.setattr(gre, "systemctl_command", lambda: "systemctl")
    monkeypatch.setattr(gre, "run_command", change_owner)
    with pytest.raises(RuntimeError, match="different instance"):
        gre.delete_gre_config(original, str(host.root))
    assert host.installed == {"gre0": "192.0.2.8"}
    assert json.loads(host.config("gre0").read_text()) == replacement
    assert host.calls == [["systemctl", "disable", "--now", "link42-gre@gre0.service"]]


def test_reassignment_during_service_probe_is_detected_before_writing(host, monkeypatch):
    replacement = config(config_identity="gre:2:new")

    def change_owner(argv, allow_failure):
        result = host(argv, allow_failure)
        if argv[1] == "is-enabled":
            host.config("gre0").write_text(json.dumps(replacement))
        return result

    monkeypatch.setattr(gre, "gre_systemd_available", lambda: True)
    monkeypatch.setattr(gre, "systemctl_command", lambda: "systemctl")
    monkeypatch.setattr(gre, "install_gre_systemd_unit", lambda *_: pytest.fail("unexpected unit installation"))
    monkeypatch.setattr(gre, "run_command", change_owner)
    with pytest.raises(RuntimeError, match="different instance"):
        gre.start_gre_interface(config(config_identity="gre:1:old"), str(host.root))
    assert json.loads(host.config("gre0").read_text()) == replacement
    assert [argv[1] for argv in host.calls] == ["is-active", "is-enabled"]


def test_rollback_cannot_overwrite_a_replacement_installed_during_failure(host, monkeypatch):
    replacement = config(config_identity="gre:1:new", outer_remote_ip="192.0.2.8")

    def change_owner(argv, allow_failure):
        if argv[:3] == ["ip", "addr", "add"]:
            host.config("gre0").write_text(json.dumps(replacement))
            host.device("gre0")
            raise RuntimeError("address failure")
        return host(argv, allow_failure)

    monkeypatch.setattr(gre, "run_command", change_owner)
    with pytest.raises(RuntimeError, match="address failure.*cleanup incomplete.*different instance"):
        gre.start_gre_interface(config(config_identity="gre:1:old"), str(host.root))
    assert host.installed == {"gre0": "192.0.2.8"}
    assert json.loads(host.config("gre0").read_text()) == replacement


@pytest.mark.parametrize(("error", "expected"), [("", "running"), ("permission denied", "unknown")])
def test_openwrt_status_checks_the_old_address_family(host, monkeypatch, error, expected):
    def command(argv, allow_failure):
        host.calls.append(argv)
        if argv[0] == "ifstatus":
            return {"returncode": 0, "stdout": '{"up":false}'}
        if argv[-1] == "gre6-gre0":
            return {"returncode": 1, "stderr": error} if error else {"returncode": 0, "stdout": "state UP"}
        assert argv[-1] == "gre4-gre1"
        return {"returncode": 1, "stderr": "Cannot find device"}

    monkeypatch.setattr(gre, "openwrt_gre_available", lambda: True)
    monkeypatch.setattr(gre, "run_command", command)
    result = gre.gre_status(config(interface_name="gre1", previous_interface_name="gre0", previous_outer_ip_version=6))
    assert result["runtime_status"] == expected
    assert result["previous_status"]["runtime_status"] == expected
    assert ["ip", "link", "show", "dev", "gre6-gre0"] in host.calls
