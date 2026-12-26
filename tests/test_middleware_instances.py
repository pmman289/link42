"""中间层命令全部使用替身，检查同网卡多实例行为与回滚。"""

import pytest

from link42_agent import middleware
from link42_api.models import AgentTask
from link42_api.task_lifecycle import normalize_agent_task_report


FIRST = {"instance": "link42-a", "bind_interface": "eth0", "peer_host": "192.0.2.1", "peer_port": 51001}
SECOND = {"instance": "link42-b", "bind_interface": "eth0", "peer_host": "192.0.2.2", "peer_port": 51002}


@pytest.fixture
def systemd(tmp_path, monkeypatch):
    commands = []
    monkeypatch.setattr(middleware, "MIMIC_CONFIG_DIR", tmp_path / "instances")
    monkeypatch.setattr(middleware, "MIMIC_SYSTEM_CONFIG_DIR", tmp_path / "network")
    monkeypatch.setattr(middleware, "mimic_service_backend", lambda: "systemd")
    monkeypatch.setattr(middleware, "udp2raw_service_backend", lambda: "systemd")
    monkeypatch.setattr(middleware.shutil, "which", lambda _: "/usr/bin/mimic")

    def run(command, _allow_failure):
        commands.append(command)
        return {"command": command, "returncode": 0, "stdout": "", "stderr": ""}

    monkeypatch.setattr(middleware, "run_command", run)
    return commands


def config():
    return middleware.mimic_system_config_path("eth0")


def test_only_paused_link_is_removed_from_shared_service(systemd):
    middleware.apply_mimic(FIRST)
    middleware.apply_mimic(SECOND)
    systemd.clear()
    middleware.stop_mimic(FIRST)
    assert "192.0.2.1" not in config().read_text() and "192.0.2.2" in config().read_text()
    assert systemd == [
        ["systemctl", "is-active", "mimic@eth0.service"],
        ["systemctl", "is-enabled", "mimic@eth0.service"],
        ["systemctl", "restart", "mimic@eth0.service"],
    ]
    assert middleware.status_mimic(FIRST)["paused"]
    assert not middleware.stop_mimic(FIRST)["changed"]
    middleware.stop_mimic(SECOND)
    assert not config().exists()
    assert systemd[-1] == ["systemctl", "disable", "--now", "mimic@eth0.service"]
    middleware.start_mimic(FIRST)
    assert "192.0.2.1" in config().read_text() and "192.0.2.2" not in config().read_text()
    systemd.clear()
    assert middleware.delete_mimic(SECOND)["changed"]
    assert not middleware.delete_mimic(SECOND)["changed"]
    assert not systemd
    with pytest.raises(RuntimeError, match="configuration not found"):
        middleware.start_mimic(SECOND)


def test_stop_preserves_manual_content_and_new_apply_reactivates_instance(systemd):
    middleware.ensure_mimic_layout()
    config().write_text("# custom\nfilter = remote=198.51.100.1:555\n")
    original = config().read_text()
    middleware.apply_mimic(FIRST)
    middleware.stop_mimic(FIRST)
    assert config().read_text() == original
    assert systemd[-1][1] == "restart"
    middleware.apply_mimic({**FIRST, "peer_port": 33333})
    assert not middleware.status_mimic(FIRST).get("paused")
    assert original in config().read_text() and "192.0.2.1:33333" in config().read_text()
    middleware.delete_mimic(FIRST)
    assert config().read_text() == original


@pytest.mark.parametrize("operation", ["stop", "start"])
def test_restart_failure_restores_paused_active_and_system_files(systemd, monkeypatch, tmp_path, operation):
    middleware.apply_mimic(FIRST)
    middleware.apply_mimic(SECOND)
    if operation == "start":
        middleware.stop_mimic(FIRST)

    def snapshots():
        return {path: path.read_bytes() for path in tmp_path.rglob("*") if path.is_file()}

    original = snapshots()
    fail = True

    def run(command, _allow_failure):
        nonlocal fail
        code = 0
        if "restart" in command and fail:
            fail = False
            code = 1
        return {"command": command, "returncode": code, "stderr": "restart refused"}

    monkeypatch.setattr(middleware, "run_command", run)
    with pytest.raises(RuntimeError, match="restart refused"):
        getattr(middleware, f"{operation}_mimic")(FIRST)
    assert snapshots() == original


def test_preview_is_side_effect_free_and_preserves_other_instances(systemd):
    middleware.apply_mimic(FIRST)
    middleware.apply_mimic(SECOND)
    original = config().read_text()
    systemd.clear()
    preview = middleware.stop_mimic(FIRST, dry_run=True)
    assert "192.0.2.2" in preview["config"] and "192.0.2.1" not in preview["config"]
    assert config().read_text() == original
    assert not systemd


def test_udp2raw_preview_never_returns_password(systemd):
    preview = middleware.apply_udp2raw({
        "mode": "client", "instance": "test", "listen_host": "127.0.0.1", "listen_port": 12555,
        "remote_host": "192.0.2.2", "remote_port": 5353, "password": "private value",
    }, dry_run=True)
    assert "private value" not in str(preview)
    assert "-k " in preview["args"] and "192.0.2.2:5353" in preview["args"]
    assert not systemd


@pytest.mark.parametrize("action", ["stop", "start"])
def test_udp2raw_failed_service_action_is_not_success(monkeypatch, systemd, action):
    monkeypatch.setattr(middleware, "run_command", lambda command, _allow: {
        "command": command, "returncode": 1, "stderr": "service unavailable",
    })
    with pytest.raises(RuntimeError, match="service unavailable"):
        getattr(middleware, f"{action}_udp2raw")({"mode": "client", "instance": "test"})


@pytest.mark.parametrize("plugin", ["udp2raw", "mimic"])
@pytest.mark.parametrize("action", ["start", "stop"])
def test_controller_normalizes_unsuccessful_legacy_service_results(plugin, action):
    task = AgentTask(type=f"middleware.{plugin}.{action}")
    result = {"command": {"returncode": 1}} if plugin == "mimic" else {"commands": [{"returncode": 1}]}
    status, error = normalize_agent_task_report(task, "succeeded", result)
    assert status == "failed" and "error" in error
    assert normalize_agent_task_report(task, "succeeded", {"commands": [{"returncode": 0}]})[0] == "succeeded"


@pytest.mark.parametrize("action", ["stop", "delete"])
@pytest.mark.parametrize("backend", ["systemd", "openwrt-procd"])
def test_cancelled_install_can_clean_missing_service(tmp_path, monkeypatch, systemd, action, backend):
    """取消首次部署后，系统没有本地配置或服务时可以安全重复清理。"""

    monkeypatch.setattr(middleware, "UDP2RAW_CONFIG_DIR", tmp_path)
    monkeypatch.setattr(middleware, "OPENWRT_INIT_DIR", tmp_path)
    monkeypatch.setattr(middleware, "udp2raw_service_backend", lambda: backend)

    def missing(command, _allow):
        assert backend == "systemd"
        if command[-1] == "daemon-reload":
            return {"command": command, "returncode": 0}
        return {"command": command, "returncode": 5, "stderr": "Unit link42.service not loaded."}

    monkeypatch.setattr(middleware, "run_command", missing)
    payload = {"mode": "client", "instance": "link42-a"}
    result = getattr(middleware, f"{action}_udp2raw")(payload)
    assert not any(item.get("returncode") for item in result["commands"])
    if backend == "systemd":
        (tmp_path / "client").write_text("link42-a -c\n")
        with pytest.raises(RuntimeError, match="not loaded"):
            getattr(middleware, f"{action}_udp2raw")(payload)
        assert (tmp_path / "client").is_file()
