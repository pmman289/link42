"""按需执行的持续混合负载。仅通过进程内 ASGI 操作主控，复测方法见 docs/stability.md。"""

from __future__ import annotations

import asyncio
import gc
from importlib.metadata import version
import json
from math import ceil
import os
from pathlib import Path
import platform
import sqlite3
from statistics import median
import sys
from threading import Lock, active_count, enumerate as threads
from time import perf_counter, process_time

from benchmark_workflows import ROOT, controller as controller
import httpx
from sqlalchemy import event, select


NODES = 8
SAMPLES = 24
REQUESTS_PER_ROUND = 13
SAMPLE_SECONDS = 30
POLL = "/api/agent/tasks/poll"
QUEUE = "/api/nodes/3/plugins/port-inventory/scan"


def _resources() -> dict:
    gc.collect()
    result = {"threads": active_count()}
    if hasattr(sys, "getallocatedblocks"):
        result["python_blocks"] = sys.getallocatedblocks()
    proc = Path("/proc/self")
    if (proc / "fd").is_dir():
        # listdir 自己占用一个临时目录描述符。
        result["fds"] = len(os.listdir(proc / "fd")) - 1
        values = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines())
        result["rss_kib"] = int(values["VmRSS"].split()[0])
    return result


def _watch_pool(engine) -> dict:
    counters = {"borrows": 0, "returns": 0, "peak_borrowed": 0, "lock_errors": 0}
    lock = Lock()

    @event.listens_for(engine, "checkout")
    def checkout(*_):
        with lock:
            counters["borrows"] += 1
            active = counters["borrows"] - counters["returns"]
            counters["peak_borrowed"] = max(active, counters["peak_borrowed"])

    @event.listens_for(engine, "checkin")
    def checkin(*_):
        with lock:
            counters["returns"] += 1

    @event.listens_for(engine, "handle_error")
    def error(context):
        code = getattr(context.original_exception, "sqlite_errorcode", 0)
        if code & 0xFF in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
            with lock:
                counters["lock_errors"] += 1

    return counters


def _seed(database):
    from link42_common.security import generate_token, hash_token
    from network_records import sample_links, sample_nodes

    agents = []
    with database.SessionLocal.begin() as db:
        nodes = sample_nodes(db, NODES)
        sample_links(db, nodes, samples=SAMPLES)
        for node in nodes[:3]:
            token = generate_token("test")
            node.agent_token_hash = hash_token(token)
            agents.append({
                "node_id": node.id, "token": token, "agent_version": node.agent_version,
                "protocol_version": node.agent_protocol_version, "capabilities": node.agent_capabilities,
            })
    return agents


async def _round(web, agent, identities, sequence):
    heartbeat, idle, worker = identities

    async def get(path):
        return (await web.get(path)).raise_for_status().json()

    async def post(path, body):
        client = agent if path.startswith("/api/agent/") else web
        return (await client.post(path, json=body)).raise_for_status().json()

    pulse, empty, nodes, job = await asyncio.gather(
        post("/api/agent/heartbeat", heartbeat), post(POLL, idle), get("/api/nodes"),
        post(QUEUE, {"payload": {"range_start": 23000, "range_end": 23099}}),
    )
    assert pulse == {"status": "ok"} and empty == {"tasks": []}
    assert {item["id"] for item in nodes} == set(range(1, NODES + 1))
    assert job["status"] == "pending"
    task_id = job["task_id"]

    first, second, graph, links = await asyncio.gather(
        post(POLL, worker), post(POLL, worker), get("/api/topology"), get("/api/nodes/1/connections"),
    )
    task, = first["tasks"] + second["tasks"]
    assert task["id"] == task_id and task["type"] == "node_plugin.port_inventory.scan"
    assert task["payload"]["node_id"] == 3
    assert len(graph["nodes"]) == len(graph["edges"]) == NODES
    assert len(links) == NODES - 1 and all(len(item["endpoints"]) == 2 for item in links)

    # 仅模拟节点回执。故意用不同内容重传同一终态，必须保留首次提交的值。
    path = f"/api/agent/tasks/{task_id}/result"
    result = {"ports": [], "sequence": sequence}
    report = {**worker, "status": "succeeded", "result": result}
    reply, history = await asyncio.gather(
        post(path, report), get("/api/link-monitors/6/samples?window=1h"),
    )
    assert len(history["samples"]) == history["summary"]["sample_count"] == SAMPLES
    replay, page = await asyncio.gather(
        post(path, {**report, "result": {"sequence": -1}}), get("/api/tasks?limit=25"),
    )
    assert reply == replay == {"status": "recorded"}
    assert page["items"][0]["id"] == task_id and page["items"][0]["status"] == "succeeded"
    assert all("payload" not in item and "result" not in item for item in page["items"])
    detail = await get(f"/api/tasks/{task_id}")
    assert detail["status"] == "succeeded" and detail["result"] == result


def _check_database(main, rounds):
    task = main.models.AgentTask
    with main.database.engine.connect() as conn:
        assert conn.exec_driver_sql("PRAGMA integrity_check").all() == [("ok",)]
        assert not conn.exec_driver_sql("PRAGMA foreign_key_check").all()
        assert conn.exec_driver_sql("SELECT count(*) FROM link_monitor_samples").scalar() == 2 * NODES * SAMPLES
        rows = conn.execute(select(task).order_by(task.id))
        # 第 0 轮预热也写入一条任务，不允许丢失、重复、串号或覆盖首次回执。
        for sequence, row in zip(range(rounds + 1), rows, strict=True):
            assert row.node_id == 3 and row.status == "succeeded"
            assert row.created_at <= row.started_at <= row.finished_at
            assert row.result == {"ports": [], "sequence": sequence}
        assert conn.exec_driver_sql("PRAGMA wal_checkpoint(TRUNCATE)").one() == (0, 0, 0)


async def _load(main, web, agent, identities, seconds):
    from link42_common.time import utc_now

    engine = main.database.engine
    await _round(web, agent, identities, 0)
    counters = _watch_pool(engine)
    metrics = main.telemetry.metrics
    initial = metrics.snapshot()
    before = _resources()
    rounds = renewals = 0
    durations = []
    last_used_key = main.SETTING_ADMIN_SESSION_LAST_USED_AT
    with main.SessionLocal() as db:
        last_used = float(main.get_setting(db, last_used_key))
    since = utc_now()
    start = perf_counter()
    cpu = process_time()
    deadline = start + seconds
    next_sample = min(start + SAMPLE_SECONDS, deadline)
    while True:
        rounds += 1
        tick = perf_counter()
        async with asyncio.timeout(30):
            await _round(web, agent, identities, rounds)
        durations.append((perf_counter() - tick) * 1000)
        # 在采样和主动回收前检查，避免 GC 掩盖请求退出时未归还的连接。
        assert engine.pool.checkedout() == 0 and counters["borrows"] == counters["returns"]
        assert counters["lock_errors"] == 0
        await asyncio.sleep(max(0, min(tick + 1, deadline) - perf_counter()))
        now = perf_counter()
        if now < next_sample:
            continue
        current = metrics.snapshot()
        completed = current.completed - initial.completed
        assert current.in_flight == 0
        assert completed == current.response_classes["2xx"] - initial.response_classes["2xx"]
        assert completed == rounds * REQUESTS_PER_ROUND
        with main.SessionLocal() as db:
            assert all(db.get(main.models.Node, n).last_seen_at >= since for n in (1, 2, 3))
            used = float(main.get_setting(db, last_used_key))
            assert used >= last_used
            renewals += int(used > last_used)
            last_used = used
        since = utc_now()
        wal = Path(str(main.database.sqlite_database_path()) + "-wal")
        print("STABILITY_SAMPLE " + json.dumps({
            "seconds": round(now - start, 3), "rounds": rounds, "requests": completed,
            "interval_n": len(durations), "cycle_median_ms": round(median(durations), 2),
            "cycle_p95_ms": round(sorted(durations)[ceil(len(durations) * 0.95) - 1], 2),
            "idle_connections": engine.pool.checkedin(), "wal_bytes": wal.stat().st_size,
            "renewals_seen": renewals, **_resources(),
        }), flush=True)
        durations.clear()
        if now >= deadline:
            break
        next_sample = min(next_sample + SAMPLE_SECONDS, deadline)

    if seconds >= 120:
        assert renewals > 0
    return {
        "seconds": round(now - start, 3), "cpu_seconds": round(process_time() - cpu, 3),
        "rounds": rounds, "requests": completed, "slow": current.slow_requests - initial.slow_requests,
        "renewals_seen": renewals, "warm": before, **counters,
    }


async def _exercise(main, config, seconds):
    def client():
        return httpx.AsyncClient(
            base_url="https://testserver", transport=httpx.ASGITransport(app=main.app), trust_env=False,
        )

    async with main.app.router.lifespan_context(main.app), client() as web, client() as agent:
        identities = _seed(main.database)
        credentials = (config / "initial-admin-password").read_text().splitlines()
        login = dict(line.split("=", 1) for line in credentials)
        (await web.post("/api/auth/login", json=login)).raise_for_status()
        assert (await web.post(QUEUE, json={})).status_code == 403
        web.headers["X-Link42-CSRF"] = "1"
        assert (await agent.get("/api/nodes")).status_code == 401
        assert (await agent.post(POLL, json={**identities[0], "node_id": 2})).status_code == 401
        report = await _load(main, web, agent, identities, seconds)
        (await web.post("/api/auth/logout")).raise_for_status()
        assert (await web.get("/api/nodes")).status_code == 401
        _check_database(main, report["rounds"])
        assert main.database.engine.pool.checkedout() == 0
        return report


def test_controller_stability(controller):
    """复用基准夹具的临时库和网络禁令，在同一版本的已有库上测一次完整生命周期。"""

    main, database, config = controller
    assert Path(main.__file__).resolve() == ROOT / "apps/api/link42_api/main.py"
    seconds = int(os.environ.get("LINK42_STABILITY_SECONDS", "300"))
    assert 1 <= seconds <= 1800, "保持历史样本在一小时查询窗口内"
    database.engine.dispose()
    baseline = _resources()
    original_threads = set(threads())
    report = asyncio.run(_exercise(main, config, seconds))
    for thread in set(threads()) - original_threads:
        thread.join(timeout=2)
    after = _resources()
    print("STABILITY " + json.dumps({
        "controller": main.CONTROLLER_VERSION, "python": platform.python_version(),
        "sqlite": sqlite3.sqlite_version, "packages": {p: version(p) for p in (
            "fastapi", "starlette", "httpx", "sqlalchemy", "pydantic", "anyio",
        )},
        "before": baseline, **report, "after": after,
    }))
    assert database.engine.pool.checkedout() == database.engine.pool.checkedin() == 0
    assert after["threads"] <= baseline["threads"]
    if "fds" in baseline:
        assert after["fds"] <= baseline["fds"]
