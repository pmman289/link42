"""仅用临时 network 和命令替身验证 UCI 生命周期与丢回执后的归属判断。"""

from __future__ import annotations

import json

import pytest

from link42_agent import main, openwrt_network, service_manager, system
from link42_agent.config import AgentConfig
from link42_agent.task_handlers import execute_registered_task
from link42_common.connection_types import WIREGUARD_FILE_GUARD, WIREGUARD_TASKS as WG, WIREGUARD_UCI_GUARD

CONFIG = """[Interface]
PrivateKey = test-only
Address = 10.1.2.1/32
ListenPort = 50100

[Peer]
PublicKey = first
PresharedKey = test-only
AllowedIPs = 10.1.2.2/32, fd42::2/128
"""


class Uci:
    """模拟本次改动和上次 commit 的区分，reload 从临时文件重新加载。"""

    def __init__(self, root):
        self.root = root
        self.path = root / "network"
        self.sections = {"lan": {"": "interface", "proto": "static"}}
        self.active = set()
        self.extra_kernel = set()
        self.calls = []
        self.once = None
        self.pending = ""
        self.truncated = False
        self.persist()

    def persist(self):
        self.path.write_text(json.dumps(self.sections))

    def load(self):
        self.sections = json.loads(self.path.read_text())

    def show(self, key):
        lines = []
        for name, items in self.sections.items():
            base = f"network.{name}"
            for option, value in items.items():
                field = f"{base}.{option}" if option else base
                if key != "network" and key != field:
                    continue
                if isinstance(value, list):
                    value = " ".join(repr(item) for item in value)
                elif option:
                    value = repr(value)
                lines.append(f"{field}={value}")
        return "\n".join(lines)

    def __call__(self, command, allow_failure):
        self.calls.append(command)
        binary, action, *_ = command
        name = command[-1]
        code, out, err = 0, "", ""
        if self.once == command:
            self.once = None
            raise RuntimeError("activation failed")
        if binary == "wg":
            assert action == "show"
            if name not in self.active | self.extra_kernel:
                code, err = 1, "No such device"
        elif binary == "ifstatus":
            out = json.dumps({"up": name in self.active})
        elif binary == "ifup":
            self.active.add(name)
        elif binary == "ifdown":
            self.active.discard(name)
        elif command == ["ubus", "call", "network", "reload"]:
            self.load()
        elif command == ["uci", "changes", "network"]:
            out = self.pending
        elif command == ["uci", "revert", "network"]:
            self.load()
        elif command == ["uci", "commit", "network"]:
            self.persist()
        elif command[:3] == ["uci", "-q", "show"]:
            out = self.show(name)
            code = int(not out)
        elif command[:3] == ["uci", "-q", "delete"]:
            del self.sections[name.removeprefix("network.")]
        elif command[:3] == ["uci", "add", "network"]:
            index = sum(part.get("") == name for part in self.sections.values())
            out = f"@{name}[{index}]"
            self.sections[out] = {"": name}
        elif binary == "uci" and action in {"set", "add_list"}:
            key, _, value = name.removeprefix("network.").partition("=")
            section, _, option = key.partition(".")
            fields = self.sections.setdefault(section, {})
            if action == "set":
                fields[option] = value
            else:
                fields.setdefault(option, []).append(value)
        else:
            pytest.fail("unexpected command")
        return {
            "returncode": code, "stdout": out, "stderr": err, "command": system.sanitize_command_for_log(command),
            "truncated": self.truncated and command[:3] == ["uci", "-q", "show"],
        }

    def mutations(self):
        return [
            cmd for cmd in self.calls
            if cmd[0] in {"ifdown", "ifup", "ubus"}
            or cmd[0] == "uci" and ("show" not in cmd and "changes" not in cmd)
        ]

    def task(self, action=WG.apply_config, ownership="absent", name="wg0", **fields):
        payload = {
            "interface_name": name, "uci_ownership": ownership, "config_identity": "wg:1:fixture", **fields,
        }
        if action == WG.apply_config:
            payload.setdefault("config", CONFIG)
        config = AgentConfig("http://controller", 1, "fixture", wireguard_dir=str(self.root / "wg"))
        return execute_registered_task(action, payload, config)


@pytest.fixture
def uci(tmp_path, monkeypatch):
    runner = Uci(tmp_path)
    monkeypatch.setattr(service_manager, "OPENWRT_NETWORK_CONFIG", runner.path)
    monkeypatch.setattr(system, "run_command", runner)
    monkeypatch.setattr(system, "detect_service_manager", service_manager.OpenWrtUciManager)
    monkeypatch.setattr(openwrt_network.time, "sleep", lambda _: None)
    return runner


@pytest.mark.parametrize("backend", ["openwrt-uci", "direct", "unsupported", "systemd"])
def test_agent_reports_only_its_matching_wireguard_guard(monkeypatch, backend):
    monkeypatch.setattr(main.shutil, "which", lambda _: None)
    monkeypatch.setattr(main, "node_plugin_capabilities", lambda platform: [])
    monkeypatch.setattr(main, "openwrt_gre_supported", lambda: False)
    monkeypatch.setattr(main, "gre_runtime_supported", lambda: False)
    monkeypatch.setattr(main, "mimic_installable", lambda _: False)
    monkeypatch.setattr(main, "mimic_runtime_supported", lambda _: False)
    capabilities = main.build_capabilities({"service_manager": backend})
    assert (WIREGUARD_UCI_GUARD in capabilities) == (backend == "openwrt-uci")
    assert (WIREGUARD_FILE_GUARD in capabilities) == (backend in {"direct", "systemd"})


@pytest.mark.parametrize("action", [WG.apply_config, WG.start, WG.stop, WG.delete_config])
@pytest.mark.parametrize("invalid", [None, "", "unknown", ["managed"], True])
def test_invalid_owner_never_reaches_uci(uci, action, invalid):
    with pytest.raises(ValueError, match="ownership precondition"):
        uci.task(action, invalid)
    assert not uci.calls


@pytest.mark.parametrize("action", [WG.apply_config, WG.start, WG.stop, WG.delete_config])
def test_uci_ownership_cannot_be_downgraded_to_a_file_operation(uci, action, monkeypatch):
    monkeypatch.setattr(system, "detect_service_manager", service_manager.DirectWgQuickManager)
    with pytest.raises(RuntimeError, match="UCI backend"):
        uci.task(action, "managed")
    assert not uci.calls and not (uci.root / "wg").exists()


@pytest.mark.parametrize("conflict", [
    "wireguard", "managed", "static", "orphan-peer", "anonymous-peer", "runtime", "kernel", "pending", "truncated",
])
def test_first_deployment_does_not_replace_an_unrelated_interface_or_peer(uci, conflict):
    if conflict in ("wireguard", "managed", "static"):
        uci.sections["wg0"] = {"": "interface", "proto": "static" if conflict == "static" else "wireguard"}
        if conflict == "managed":
            uci.sections["wg0"]["link42_managed"] = "1"
    elif conflict in ("orphan-peer", "anonymous-peer"):
        peer = "outside" if conflict == "orphan-peer" else "@wireguard_wg0[0]"
        uci.sections[peer] = {"": "wireguard_wg0", "public_key": "external"}
    elif conflict == "runtime":
        uci.active.add("wg0")
    elif conflict == "kernel":
        uci.extra_kernel.add("wg0")
    elif conflict == "pending":
        uci.pending = "network.lan.proto='dhcp'"
    elif conflict == "truncated":
        uci.truncated = True
    uci.persist()
    before = uci.path.read_bytes()
    with pytest.raises(RuntimeError, match="already exists|state|pending changes|complete"):
        uci.task()
    assert not uci.mutations()
    assert uci.path.read_bytes() == before


def test_first_deployment_and_rename_replay_verify_only_owned_sections(uci):
    first = uci.task()
    assert first["uci_guard_verified"] and first["changed"]
    assert uci.active == {"wg0"}
    assert uci.sections["wg0"]["link42_managed"] == "1"
    assert "test-only" not in str(first) and "wg:1:fixture" not in str(first)
    assert uci.calls.count(["uci", "commit", "network"]) == 1
    assert not (uci.root / "wg").exists()

    uci.sections["lan"]["proto"] = "dhcp"
    uci.persist()
    uci.calls.clear()
    retry = uci.task(depends_on_task_id=9)
    assert retry["uci_guard_verified"] and not retry["changed"] and not uci.mutations()

    rename = {"ownership": "managed", "name": "wg1", "previous_interface_name": "wg0", "rename_with_rollback": True}
    switched = uci.task(**rename)
    assert switched["uci_guard_verified"] and switched["rename_cleanup"]["confirmed"]
    assert switched["rename_cleanup"]["delete_config"]["changed"]
    assert uci.active == {"wg1"}
    assert set(uci.sections) == {"wg1", "@wireguard_wg1[0]", "lan"}
    assert uci.calls.count(["uci", "commit", "network"]) == 1
    uci.calls.clear()
    retried = uci.task(**rename)
    assert retried["uci_guard_verified"] and not retried["changed"] and not uci.mutations()
    assert retried["rename_cleanup"] == {
        "confirmed": True, "previous_interface_name": "wg0", "delete_config": {"changed": False},
    }
    uci.sections["added"] = {"": "wireguard_wg0"}
    with pytest.raises(RuntimeError, match="already exists"):
        uci.task(**rename)
    assert not uci.mutations()


def test_managed_uci_lifecycle_and_repeated_cleanup(uci):
    uci.task()
    for action, changed in ((WG.stop, True), (WG.stop, False), (WG.start, True), (WG.start, False), (WG.stop, True),
                            (WG.delete_config, True), (WG.delete_config, False), (WG.stop, False)):
        result = uci.task(action, "managed")
        assert result["changed"] is changed and result["uci_guard_verified"]
    assert not uci.active and set(uci.sections) == {"lan"}
    with pytest.raises(RuntimeError):
        uci.task(WG.start, "absent")


@pytest.mark.parametrize("ownership", ["managed", "imported", "absent"])
@pytest.mark.parametrize("change", ["added-peer", "changed-peer", "changed-config", "other-owner", "removed-marker"])
def test_changed_config_or_peer_cannot_be_controlled_from_a_stale_record(uci, ownership, change):
    uci.task()
    extra = {}
    if change == "added-peer":
        uci.sections["other"] = {"": "wireguard_wg0", "public_key": "foreign"}
    elif change == "changed-peer":
        uci.sections["@wireguard_wg0[0]"]["public_key"] = "foreign"
    elif change == "changed-config":
        uci.sections["wg0"]["listen_port"] = "9999"
    elif change == "removed-marker":
        del uci.sections["wg0"]["link42_managed"]
    elif change == "other-owner":
        extra["config_identity"] = "wg:1:changed"
    uci.persist()
    uci.calls.clear()
    initial = uci.path.read_bytes()
    for action in (WG.stop, WG.apply_config, WG.start, WG.delete_config):
        if action == WG.start:
            uci.active.clear()
        with pytest.raises(RuntimeError) as error:
            uci.task(action, ownership, **extra)
        assert "test-only" not in str(error.value)
    assert not uci.mutations()
    assert initial == uci.path.read_bytes()


@pytest.mark.parametrize("action", [WG.apply_config, WG.start, WG.stop, WG.delete_config])
@pytest.mark.parametrize("mode", ["absent", "managed", "imported"])
def test_unowned_peer_is_never_removed_after_interface_disappeared(uci, mode, action):
    uci.sections["someone"] = {"": "wireguard_wg0"}
    with pytest.raises(RuntimeError):
        uci.task(action, mode)
    assert not uci.mutations()


@pytest.mark.parametrize("action", [WG.apply_config, WG.start, WG.stop, WG.delete_config])
def test_unmarked_legacy_wireguard_section_needs_explicit_imported_access(uci, action):
    uci.sections["wg0"] = {"": "interface", "proto": "wireguard"}
    uci.sections["peer"] = {"": "wireguard_wg0"}
    if action == WG.stop:
        uci.active.add("wg0")
    with pytest.raises(RuntimeError, match="not managed"):
        uci.task(action, "managed")
    assert not uci.mutations()
    result = uci.task(action, "imported")
    assert result["changed"] and result["uci_guard_verified"]
    if action == WG.apply_config:
        assert uci.sections["wg0"]["link42_managed"] == "1"
        assert uci.task(WG.stop, "managed")["uci_guard_verified"]


@pytest.mark.parametrize("action", [WG.apply_config, WG.start, WG.stop, WG.delete_config])
def test_even_explicit_takeover_requires_a_wireguard_interface(uci, action):
    uci.sections["wg0"] = {"": "interface", "proto": "static"}
    with pytest.raises(RuntimeError, match="ownership"):
        uci.task(action, "imported")
    assert not uci.mutations()


@pytest.mark.parametrize("failure", [["ifup", "wg1"], ["uci", "commit", "network"]])
def test_rename_failure_restores_uci_snapshot_and_does_not_issue_a_new_receipt(uci, failure):
    uci.task()
    before = uci.path.read_bytes()
    uci.once = failure
    rename = {"ownership": "managed", "name": "wg1", "previous_interface_name": "wg0", "rename_with_rollback": True}
    with pytest.raises(RuntimeError, match="activation failed"):
        uci.task(**rename)
    assert uci.active == {"wg0"} and set(uci.sections) == {"lan", "wg0", "@wireguard_wg0[0]"}
    assert uci.path.read_bytes() == before
    uci.calls.clear()
    assert uci.task(**rename)["changed"] and uci.active == {"wg1"}


@pytest.mark.parametrize("action", [WG.apply_config, WG.start, WG.stop, WG.delete_config])
@pytest.mark.parametrize("expected", [True, False, 1])
def test_backend_is_checked_again_on_the_node_before_mutation(uci, monkeypatch, action, expected):
    if expected is True:
        monkeypatch.setattr(system, "detect_service_manager", service_manager.DirectWgQuickManager)
    with pytest.raises(RuntimeError, match="backend changed"):
        uci.task(action, requires_uci_backend=expected)
    assert not uci.calls


@pytest.mark.parametrize("conflict", ["new", "old", "named-peer"])
def test_rename_does_not_adopt_foreign_target_or_modified_source(uci, conflict):
    uci.task()
    if conflict == "old":
        uci.sections["wg0"]["mtu"] = "1234"
    elif conflict == "new":
        uci.sections["wg1"] = {"": "interface", "proto": "wireguard", "link42_managed": "1"}
    else:
        uci.sections["external"] = {"": "wireguard_wg1"}
    uci.calls.clear()
    with pytest.raises(RuntimeError, match="already exists|changed"):
        uci.task(name="wg1", ownership="managed", previous_interface_name="wg0", rename_with_rollback=True)
    assert not uci.mutations() and uci.active == {"wg0"}


def test_stopped_uci_target_is_not_assumed_to_be_a_successful_previous_deployment(uci):
    uci.task()
    uci.active.clear()
    uci.calls.clear()
    with pytest.raises(RuntimeError, match="check interface status"):
        uci.task()
    assert not uci.mutations()


def test_managed_same_name_apply_is_an_intentional_restart_and_updates_the_receipt(uci):
    uci.task()
    uci.calls.clear()
    updated = CONFIG.replace("50100", "50101")
    result = uci.task(ownership="managed", config=updated)
    assert result["changed"] and result["uci_guard_verified"]
    assert ["ifup", "wg0"] in uci.calls and uci.sections["wg0"]["listen_port"] == "50101"
    uci.calls.clear()
    with pytest.raises(RuntimeError, match="already exists"):
        uci.task()
    assert not uci.mutations()
    assert uci.task(ownership="managed", config=updated)["changed"]


def test_network_rechecked_before_first_write_preserves_intervening_change(uci, monkeypatch):
    calls = 0
    show = uci.show

    def edit(key):
        nonlocal calls
        calls += 1
        if calls == 1:
            before = show(key)
            uci.sections["wg0"] = {"": "interface", "proto": "static"}
            uci.persist()
            return before
        return show(key)

    monkeypatch.setattr(uci, "show", edit)
    with pytest.raises(RuntimeError, match="network configuration changed"):
        uci.task()
    assert not any("commit" in cmd or "delete" in cmd for cmd in uci.calls)
    assert uci.sections["wg0"]["proto"] == "static"


def test_uci_guard_ignores_unrelated_similarly_named_peers(uci):
    uci.sections["other"] = {"": "wireguard_wg01", "public_key": "not-our-peer"}
    uci.persist()
    assert uci.task()["changed"]
    assert uci.task(WG.stop, "managed")["changed"]
    assert uci.task(WG.delete_config, "managed")["changed"]
    assert uci.sections["other"]["public_key"] == "not-our-peer"


def test_external_network_commit_during_activation_preserves_both_configurations(uci, monkeypatch):
    before = uci.path.read_bytes()

    def external_commit(self, name):
        uci.sections["lan"]["proto"] = "dhcp"
        uci.persist()
        raise RuntimeError("activation failed")

    monkeypatch.setattr(service_manager.OpenWrtUciManager, "start", external_commit)
    with pytest.raises(RuntimeError, match="network changed after commit.*saved at.*activation failed") as error:
        uci.task()
    recovery, = uci.root.glob(".network.link42-backup-*")
    assert str(recovery) in str(error.value) and recovery.read_bytes() == before
    assert recovery.stat().st_mode & 0o777 == 0o600
    assert json.loads(uci.path.read_text())["lan"]["proto"] == "dhcp"
    assert ["uci", "revert", "network"] not in uci.calls
    assert ["ubus", "call", "network", "reload"] not in uci.calls
    assert "test-only" not in str(error.value)


def test_pending_admin_edits_after_commit_are_not_reverted_on_runtime_failure(uci, monkeypatch):
    before = uci.path.read_bytes()

    def pending(self, name):
        uci.pending = "network.lan.proto='dhcp'"
        raise RuntimeError("activation failed")

    monkeypatch.setattr(service_manager.OpenWrtUciManager, "start", pending)
    with pytest.raises(RuntimeError, match="runtime restore failed.*pending changes"):
        uci.task()
    assert uci.path.read_bytes() == before
    assert ["uci", "revert", "network"] not in uci.calls
    assert ["ubus", "call", "network", "reload"] not in uci.calls


def test_failed_first_uci_activation_restores_previous_file_and_allows_a_fresh_attempt(uci):
    before = uci.path.read_bytes()
    uci.once = ["ifup", "wg0"]
    with pytest.raises(RuntimeError, match="activation failed"):
        uci.task()
    assert uci.path.read_bytes() == before and not uci.active
    uci.calls.clear()
    assert uci.task()["changed"]
    assert uci.active == {"wg0"}
    assert ["ifdown", "wg0"] not in uci.calls


def test_administrative_commit_between_snapshot_and_recheck_is_not_rolled_back(uci, monkeypatch):
    count = 0

    def race(command, allow_failure):
        nonlocal count
        if command == ["uci", "changes", "network"]:
            count += 1
            if count == 2:
                uci.sections["lan"]["proto"] = "dhcp"
                uci.persist()
        return uci(command, allow_failure)

    monkeypatch.setattr(system, "run_command", race)
    with pytest.raises(RuntimeError, match="network configuration changed"):
        uci.task()
    assert not uci.mutations()
    assert json.loads(uci.path.read_text())["lan"]["proto"] == "dhcp"


@pytest.mark.parametrize("action", [WG.start, WG.stop, WG.apply_config, WG.delete_config])
def test_managed_uci_record_without_owner_and_receipt_cannot_authorize_changes(uci, action):
    uci.task()
    del uci.sections["wg0"]["link42_receipt"]
    del uci.sections["wg0"]["link42_owner"]
    uci.sections["wg0"]["listen_port"] = "60000"
    if action in (WG.start, WG.delete_config):
        uci.active.clear()
    uci.persist()
    uci.calls.clear()
    with pytest.raises(RuntimeError, match="another configuration"):
        uci.task(action, "managed")
    assert not uci.mutations()
