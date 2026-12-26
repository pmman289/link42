"""离线检查实验脚本的配置、凭据传递和清理边界，不运行脚本或调用系统服务。"""

import ast
from pathlib import Path
import re


SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
LAB = SCRIPTS / "real-e2e"
SOURCES = {path.name: path.read_text() for path in [*LAB.glob("*.sh"), SCRIPTS / "smoke-real-local.sh"]}


def test_example_is_inert_and_matches_the_literal_config_parser():
    fields = dict(
        line.split("=", 1)
        for line in (LAB / "env.example").read_text().splitlines()
        if line and not line.startswith("#")
    )
    assert fields["LINK42_REAL_HOST"] == "127.0.0.1"
    for key in (
        "REMOTE_SSH", "REMOTE_AGENT_URL", "LOCAL_AGENT_URL", "REMOTE_ENDPOINT", "LOCAL_ENDPOINT",
        "RUN_DIR", "DB", "LOCAL_WG_IFACES", "REMOTE_WG_IFACES", "LOCAL_MIMIC_IFACES", "REMOTE_MIMIC_IFACES",
    ):
        assert fields[f"LINK42_REAL_{key}"] == ""
    parser = SOURCES["lab.sh"].split('case "$key" in', 1)[1].split(";;", 1)[0]
    accepted = set(re.findall(r"\bLINK42_[A-Z_]+\b", parser))
    assert set(fields) == accepted - {"LINK42_REAL_PURGE_MIMIC"}
    assert "LINK42_LAB_ISOLATED" not in accepted
    assert 'REMOTE_SSH="${LINK42_REAL_REMOTE_SSH:-}"' in SOURCES["lab.sh"]


def test_only_repository_libraries_are_sourced():
    imports = set()
    for script in SOURCES.values():
        imports.update(re.findall(r"^\s*(?:source|\.)\s+(\S+)", script, re.MULTILINE))
        assert not re.search(r"^\s*eval\s+", script, re.MULTILINE)
    assert imports == {
        '"$ROOT_DIR/scripts/real-e2e/lab.sh"', '"$LAB_DIR/guard.sh"', '"$LAB_DIR/cleanup.sh"',
    }


def test_embedded_python_reads_secret_json_fields_from_stdin():
    """内联 Python 也要通过语法检查，敏感字段不能通过 argv 构造。"""

    fields = set()
    for name, script in SOURCES.items():
        snippets = re.findall(r'''"\$PYTHON_BIN" -c '(.*?)'(?=\s|\))''', script + " ", re.DOTALL)
        snippets += re.findall(r"<<'PY'\n(.*?)\nPY\b", script, re.DOTALL)
        for code in snippets:
            tree = ast.parse(code, filename=name)
            for node in ast.walk(tree):
                if not isinstance(node, ast.Dict):
                    continue
                for key, source in zip(node.keys, node.values, strict=True):
                    if isinstance(key, ast.Constant) and key.value in {"password", "private_key", "preshared_key"}:
                        assert ast.unparse(source) == "sys.stdin.read()"
                        fields.add(key.value)
    assert fields == {"password", "private_key", "preshared_key"}


def test_curl_and_diagnostics_do_not_expose_lab_secrets():
    lab = SOURCES["lab.sh"]
    assert "curl -q --noproxy '*'" in lab
    assert "-H @<(printf 'authorization: Bearer" in lab
    assert re.findall(r"--data-binary\s+([^\s)]+)", lab) == ["@-", "@-"]
    assert "pid,comm,etime" in SOURCES["guard.sh"]
    status = SOURCES["status.sh"]
    assert "mode=ro" in status
    assert "select id,node_id,type,status from agent_tasks" in status
    for script in SOURCES.values():
        assert not re.search(r"(?i)-H\s*['\"]authorization:|pid,cmd|tail .*\.(?:log|env)\b", script)


def test_cleanup_is_scoped_and_cannot_uninstall_shared_assets():
    combined = "\n".join(SOURCES.values())
    for forbidden in ("apt-get", "autoremove", "kill -9", "rm -rf \"$RUN_DIR\"", "@*.service"):
        assert forbidden not in combined
    assert re.findall(r"^\s*rm\s+-rf\s+(.+)$", combined, re.MULTILINE) == [
        '-- "$agent_dir/apps" "$agent_dir/packages"',
    ]
    stop = SOURCES["cleanup.sh"].split("stop_recorded_pid()", 1)[0]
    assert stop.index("lab_valid_pid") < stop.index("lab_owns_pid") < stop.index("kill -TERM")
    assert "lab_owned_run" in SOURCES["down.sh"]
    assert "lab_targets | cmp" in SOURCES["lab.sh"]
    assert 'mkdir -m 0700 -- "$RUN_DIR"' in SOURCES["lab.sh"]


def test_lab_entrypoints_reject_unknown_arguments_before_operations():
    for name in ("up.sh", "status.sh", "down.sh", "smoke-real-local.sh"):
        main = SOURCES[name].split("main() {", 1)[1].split("\n}", 1)[0]
        assert main.index('lab_arguments "$@"') < main.index("validate_")
        assert SOURCES[name].startswith("#!/usr/bin/env bash\nset +x +a\n")


def test_smoke_task_types_and_controller_lock_match_the_application():
    """从协议常量读取任务名，避免测试工具和实际队列发生偏差。"""

    protocol = SCRIPTS.parent / "packages/link42_common/connection_types.py"
    tasks = next(
        node.value for node in ast.parse(protocol.read_text()).body
        if isinstance(node, ast.Assign) and ast.unparse(node.targets[0]) == "WIREGUARD_TASKS"
    )
    assert isinstance(tasks, ast.Call)
    names = {item.arg: ast.literal_eval(item.value) for item in tasks.keywords}
    checks = re.findall(r"^\s*wait_for_task_type (\S+) 2$", SOURCES["smoke-real-local.sh"], re.MULTILINE)
    assert checks == [names["apply_config"], names["stop"], names["delete_config"]]
    startup = SCRIPTS.parent / "apps/api/link42_api/startup.py"
    assert '.{path.name}.startup.lock' in startup.read_text()
    assert '"$RUN_DIR/.${DB_PATH##*/}.startup.lock"' in SOURCES["lab.sh"]
