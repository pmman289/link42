"""仅操作测试临时目录的 Linux GRE 设备与服务替身。"""

import json

import pytest


class Host:
    def __init__(self, root):
        self.root = root
        self.sys = root / "net"
        self.sys.mkdir()
        self.calls = []
        self.active = set()
        self.enabled = {}
        self.fail_once = None
        self.recover_failure = False
        self.installed = {}

    def config(self, name):
        return self.root / f"{name}.json"

    def device(self, name, up=True):
        directory = self.sys / name
        directory.mkdir(exist_ok=True)
        (directory / "type").write_text("778")
        (directory / "flags").write_text("0x51" if up else "0x50")
        self.installed[name] = json.loads(self.config(name).read_text())["outer_remote_ip"]

    def remove(self, name):
        directory = self.sys / name
        if directory.exists():
            for field in ("type", "flags"):
                (directory / field).unlink()
            directory.rmdir()
        self.installed.pop(name, None)

    def __call__(self, command, allow_failure, **kwargs):
        self.calls.append(command)
        code, out = 0, ""
        if command[:len(self.fail_once or [])] == self.fail_once:
            self.fail_once = None
            raise RuntimeError("configuration failed")
        if command[0] == "ip":
            if command[1:3] == ["link", "del"]:
                self.remove(command[3])
            elif command[1:3] == ["tunnel", "add"]:
                if self.recover_failure and command[3] == "site0":
                    raise RuntimeError("restore failed")
                self.device(command[3])
            elif command[1:3] == ["link", "set"] and command[-1] == "down":
                self.device(command[4], up=False)
        elif command[0] == "systemctl":
            name = command[-1].partition("@")[2].removesuffix(".service")
            action = command[1]
            if action == "is-active":
                code, out = (0, "active") if name in self.active else (3, "inactive")
            elif action == "is-enabled":
                code, out = (0, self.enabled[name]) if name in self.enabled else (1, "disabled")
            elif action == "enable":
                self.enabled[name] = "enabled-runtime" if "--runtime" in command else "enabled"
            elif action == "disable":
                self.enabled.pop(name, None)
            if action == "stop" or "--now" in command:
                self.active.discard(name)
                self.remove(name)
            elif action == "restart":
                self.active.add(name)
                self.device(name)
        else:
            pytest.fail("command outside GRE test double")
        return {"command": command, "returncode": code, "stdout": out, "stderr": ""}
