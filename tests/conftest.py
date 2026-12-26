"""测试数据和副作用边界。真实安装、脚本和二进制只属于单独的产物测试。"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory

import pytest


# 在收集测试、导入控制器并构造默认引擎之前隔离文件和环境。
_runtime = TemporaryDirectory(prefix="link42-tests-")
os.environ["LINK42_DATABASE_URL"] = f"sqlite:///{_runtime.name}/test.db"
os.environ["LINK42_CONFIG_DIR"] = f"{_runtime.name}/config"
os.environ["LINK42_MASTER_KEY"] = "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE="


@pytest.fixture(autouse=True)
def isolate_operations(request, monkeypatch):
    """测试替身漏接时直接失败。浏览器由模块级夹具启动，只向回环测试服务发请求。"""

    if request.node.get_closest_marker("runs_artifact"):
        return
    helper = request.node.get_closest_marker("python_helper")
    popen = subprocess.Popen

    def restricted_process(args, *extra, **options):
        # 仅允许标记过的测试在独立解释器中执行内联单测，保留真实超时和管道行为。
        if (helper and isinstance(args, (list, tuple)) and list(args[:2]) == [sys.executable, "-c"]
                and not extra and not options.get("shell") and not options.get("executable")):
            return popen(args, **options)
        pytest.fail("Unexpected subprocess in a unit test. Inject a fake command runner.")

    def reject(*args, **kwargs):
        pytest.fail("Unexpected network or system operation in a unit test. Supply a test double.")

    monkeypatch.setattr(subprocess, "Popen", restricted_process)
    monkeypatch.setattr(os, "system", reject)
    connect = socket.socket.connect
    create_connection = socket.create_connection

    def local(address):
        return isinstance(address, tuple) and address[0] in {"127.0.0.1", "::1"}

    def connect_loopback(sock, address):
        if not local(address):
            reject()
        return connect(sock, address)

    def local_connection(address, *args, **kwargs):
        if not local(address):
            reject()
        return create_connection(address, *args, **kwargs)

    # 传输测试使用临时 TLS 侦听器，只允许数字回环地址，不发起 DNS 查询。
    monkeypatch.setattr(socket, "create_connection", local_connection)
    monkeypatch.setattr(socket.socket, "connect", connect_loopback)
    monkeypatch.setattr(socket.socket, "connect_ex", reject)
    monkeypatch.setattr(socket.socket, "sendto", reject)
