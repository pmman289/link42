"""按需运行的主控 HTTP 与重启基准。运行方法和比较口径见 docs/performance.md。"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from importlib.metadata import version
import json
from math import ceil
import os
from pathlib import Path
import platform
import socket
import sqlite3
from statistics import median
from threading import Barrier
from time import perf_counter_ns, process_time_ns

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker


ROOT = Path(__file__).resolve().parents[1]
SAMPLES = 120
TASKS = 1_000
RUNS = 40
WARMUPS = 3
NODE_TOKEN = "in-process-test-only"
# 两档数据量均小于服务的监测分批阈值。只约束读请求的 SQL 上界，不限制共享机器的耗时。
READ_SQL_LIMITS = {"directory": 3, "connections": 13, "topology": 8, "history": 3, "task": 2, "task_page": 2}


def _summary(times: list[int]) -> dict:
    return {
        "n": len(times),
        "median_ms": round(median(times) / 1e6, 3),
        "p95_ms": round(sorted(times)[ceil(len(times) * 0.95) - 1] / 1e6, 3),
    }


def _measure(operation, *, engine=None, prepare=None) -> dict:
    """先测延迟，再单独观察一次热请求的 SQL，避免事件监听开销进入耗时。"""

    times = []
    cpu_times = []
    for index in range(WARMUPS + RUNS):
        if prepare:
            prepare()
        cpu_start = process_time_ns()
        start = perf_counter_ns()
        operation()
        elapsed = perf_counter_ns() - start
        if index >= WARMUPS:
            times.append(elapsed)
            cpu_times.append(process_time_ns() - cpu_start)
    result = _summary(times)
    result["cpu_median_ms"] = round(median(cpu_times) / 1e6, 3)
    if engine is not None:
        count = 0

        def executed(*_):
            nonlocal count
            count += 1

        event.listen(engine, "before_cursor_execute", executed)
        try:
            operation()
        finally:
            event.remove(engine, "before_cursor_execute", executed)
        assert count > 0
        result["sql"] = count
    return result


def _mixed(operations) -> dict:
    """每轮同时发出两读两写，任何异常、错误响应或缺失记录都使测试失败。"""

    barrier = Barrier(len(operations), timeout=30)

    def worker(operation):
        times = []
        for _ in range(RUNS):
            barrier.wait()
            start = perf_counter_ns()
            operation()
            times.append(perf_counter_ns() - start)
        return times

    with ThreadPoolExecutor(max_workers=len(operations)) as pool:
        start = perf_counter_ns()
        durations = [elapsed for batch in pool.map(worker, operations) for elapsed in batch]
        total = perf_counter_ns() - start
    return {**_summary(durations), "requests_per_second": round(len(durations) * 1e9 / total, 1)}


@pytest.fixture
def controller(tmp_path, monkeypatch):
    """同一份测试可读取另一份只读检出。先设置临时环境，再导入其控制器和数据模型。"""

    def refuse(*_args, **_kwargs):
        pytest.fail("Benchmark must stay in-process")

    monkeypatch.setattr(socket.socket, "bind", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    root = Path(os.environ.get("BENCH_SOURCE", ROOT)).resolve()
    monkeypatch.chdir(tmp_path)
    monkeypatch.syspath_prepend(str(root / "apps/api"))
    monkeypatch.syspath_prepend(str(root / "packages"))
    path = tmp_path / "benchmark.db"
    url = f"sqlite:///{path}"
    config = tmp_path / "config"
    monkeypatch.setenv("LINK42_DATABASE_URL", url)
    monkeypatch.setenv("LINK42_CONFIG_DIR", str(config))
    monkeypatch.setenv("LINK42_MASTER_KEY", "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=")
    monkeypatch.setenv("LINK42_LOG_LEVEL", "ERROR")
    monkeypatch.setenv("LINK42_WEB_DIST_DIR", "")

    from link42_api import database, main
    from link42_common import version as release

    assert Path(main.__file__).resolve() == root / "apps/api/link42_api/main.py"
    assert Path(release.__file__).resolve() == root / "packages/link42_common/version.py"
    assert main.CONTROLLER_VERSION == release.CONTROLLER_VERSION
    engine = create_engine(url, connect_args=database.connect_args, pool_pre_ping=True, hide_parameters=True)
    event.listen(engine, "connect", database.configure_sqlite_connection)
    factory = sessionmaker(bind=engine, autoflush=False)
    monkeypatch.setattr(main.settings, "database_url", url)
    monkeypatch.setattr(main.settings, "config_dir", str(config))
    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(database, "SessionLocal", factory)
    monkeypatch.setattr(main, "SessionLocal", factory)
    assert database.sqlite_database_path() == path and not path.exists()
    try:
        main.on_startup()
        with engine.connect() as conn:
            assert conn.exec_driver_sql("PRAGMA journal_mode").scalar() == "wal"
            assert conn.exec_driver_sql("PRAGMA foreign_keys").scalar() == 1
        yield main, database, config
    finally:
        engine.dispose()


@pytest.mark.parametrize("size", [8, 48])
def test_controller_workflows(controller, size):
    from link42_common.security import hash_token
    from link42_common.time import utc_now
    from network_records import sample_links, sample_nodes, sample_tasks

    main, database, config = controller
    engine = database.engine
    with database.SessionLocal.begin() as db:
        nodes = sample_nodes(db, size)
        for node in nodes:
            node.agent_token_hash = hash_token(NODE_TOKEN)
            node.agent_version = "0.6.28"
        sample_links(db, nodes, samples=SAMPLES)
        sample_tasks(db, nodes, count=TASKS)

    results = {}
    credentials = (config / "initial-admin-password").read_text().splitlines()
    with TestClient(main.app, base_url="https://testserver") as client:
        login = dict(line.split("=", 1) for line in credentials)
        client.post("/api/auth/login", json=login).raise_for_status()
        client.headers["X-Link42-CSRF"] = "1"

        def get(path):
            return client.get(path).raise_for_status().json()

        def post(path, data):
            return client.post(path, json=data).raise_for_status().json()

        def directory():
            assert len(get("/api/nodes")) == size

        def connections():
            rows = get("/api/nodes/1/connections")
            assert len(rows) == size - 1
            assert all(len(row["endpoints"]) == 2 for row in rows)
            assert all(ep["monitor_summary"]["sample_count"] == SAMPLES for row in rows for ep in row["endpoints"])

        def topology():
            graph = get("/api/topology")
            assert len(graph["nodes"]) == len(graph["edges"]) == size
            assert {edge["protocol_type"] for edge in graph["edges"]} == {"wireguard", "gre"}
            summaries = [edge[side] for edge in graph["edges"] for side in ("local_monitor", "peer_monitor")]
            assert all(item["sample_count"] == SAMPLES for item in summaries)
            assert sum(item["packet_loss"] > 0 for item in summaries) == 1

        def history():
            body = get("/api/link-monitors/6/samples?window=1h")
            assert len(body["samples"]) == body["summary"]["sample_count"] == SAMPLES
            assert body["summary"]["packet_loss"] == 8 / SAMPLES

        def task():
            row = get(f"/api/tasks/{TASKS - 2}")
            assert row["id"] == TASKS - 2 and row["status"] == "succeeded"

        def task_page():
            page = get("/api/tasks?limit=25")
            assert len(page["items"]) == 25 and page["next_before_id"] == TASKS - 24
            assert all("payload" not in row and "result" not in row for row in page["items"])

        def poll(node_id):
            return post("/api/agent/tasks/poll", {
                "node_id": node_id, "token": NODE_TOKEN, "agent_version": "0.6.28",
                "protocol_version": 1, "capabilities": ["node_plugin.port_inventory"],
            })["tasks"]

        def idle(node_id):
            assert poll(node_id) == []

        def task_cycle():
            # 只测试主控的任务状态机。节点回执为固定测试输入，不运行 Agent 或实际扫描。
            queued = post("/api/nodes/3/plugins/port-inventory/scan", {
                "payload": {"range_start": 23000, "range_end": 23099},
            })
            task_id = queued["task_id"]
            assert queued["status"] == "pending"
            assert [job["id"] for job in poll(3)] == [task_id]
            reply = post(f"/api/agent/tasks/{task_id}/result", {
                "node_id": 3, "token": NODE_TOKEN, "status": "succeeded", "result": {"ports": []},
            })
            assert reply == {"status": "recorded"}
            assert get(f"/api/tasks/{task_id}")["status"] == "succeeded"

        cases = [directory, connections, topology, history, task]
        if main.CONTROLLER_VERSION != "0.6.34":
            cases.append(task_page)
        cases.append(task_cycle)
        for case in cases:
            results[case.__name__] = _measure(case, engine=engine)
            if case.__name__ in READ_SQL_LIMITS:
                assert results[case.__name__]["sql"] <= READ_SQL_LIMITS[case.__name__], case.__name__
        results["idle_poll"] = _measure(lambda: idle(4), engine=engine)
        before = utc_now()
        results["mixed"] = _mixed([directory, task, lambda: idle(4), lambda: idle(5)])
        with database.SessionLocal() as db:
            assert all(db.get(main.models.Node, node_id).last_seen_at >= before for node_id in (4, 5))

    def disconnect():
        engine.dispose()
        main.load_master_key.cache_clear()

    results["restart"] = _measure(main.on_startup, prepare=disconnect)
    assert main.controller_version_in_database() == main.CONTROLLER_VERSION
    with engine.connect() as conn:
        assert conn.exec_driver_sql("PRAGMA quick_check").scalar() == "ok"
        assert not conn.exec_driver_sql("PRAGMA foreign_key_check").all()
        assert conn.exec_driver_sql("SELECT COUNT(*) FROM link_monitor_samples").scalar() == size * 2 * SAMPLES
        assert conn.exec_driver_sql(
            "SELECT COUNT(*) FROM agent_tasks WHERE id > ? AND status = 'succeeded'", (TASKS,)
        ).scalar() == WARMUPS + RUNS + 1
    assert engine.pool.checkedout() == 0
    print("BENCH " + json.dumps({
        "controller": main.CONTROLLER_VERSION, "source": main.__file__,
        "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
        "packages": {p: version(p) for p in ("fastapi", "starlette", "sqlalchemy", "pydantic", "httpx", "httpx2")},
        "nodes": size, "samples_per_direction": SAMPLES, "initial_tasks": TASKS, "results": results,
    }, ensure_ascii=False))
