"""Execute E2E shell logic with isolated files and fake host commands."""

import json
import os
from pathlib import Path
import stat
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[1]


def test_controller_container_runs_uvicorn_as_pid_one():
    """容器停止时 uvicorn 必须直接接收 Docker 的终止信号。"""

    dockerfile = (ROOT / "Dockerfile.controller").read_text()
    assert 'CMD ["uvicorn", "link42_api.main:app"' in dockerfile
    assert 'CMD ["sh", "-c"' not in dockerfile
    assert '"--proxy-headers"' in dockerfile
    assert '"--timeout-keep-alive", "65"' in dockerfile


def test_controller_compose_exposes_forwarded_proxy_configuration():
    """Compose 部署必须能同时配置 Uvicorn 和应用层的可信代理。"""

    compose = (ROOT / "deploy/docker-compose.yml").read_text()
    assert "FORWARDED_ALLOW_IPS" in compose
    assert "LINK42_TRUSTED_PROXY_CIDRS" in compose


def shell(script, code, tmp_path, **overrides):
    env = {
        "PATH": os.defpath,
        "HOME": str(tmp_path),
        "LANG": "C.UTF-8",
        "LINK42_REAL_RUN_DIR": str(tmp_path / "real-run"),
        "LINK42_SMOKE_RUN_DIR": str(tmp_path / "smoke-run"),
        "PYTHON_BIN": sys.executable,
        **{key: str(value) for key, value in overrides.items()},
    }
    return subprocess.run(
        ["bash", "-c", 'source "$1"\n' + code, "test-shell", str(ROOT / script)],
        env=env, capture_output=True, text=True, timeout=10,
    )


@pytest.mark.runs_artifact
def test_release_env_merges_literal_exported_values(tmp_path):
    """命令行优先，保留空值和特殊字符，过滤发布参数之外的变量。"""

    config = tmp_path / "release settings.env"
    output = '  folder/$(literal) = "quoted"\nnext=  '
    config.write_text(
        "IMAGE_REPO='from-file'\nIMAGE_TAG=''\n"
        f"OUTPUT='{output}'\nOTHER='private'\nprintf 'loading\\n'\n"
    )
    result = shell(
        "scripts/lib/release.sh",
        r"""
        set -euo pipefail
        unset IMAGE_TAG OUTPUT OTHER
        link42_load_release_env "$CONFIG"
        bash -c 'printf "%s\0" "$IMAGE_REPO" "${IMAGE_TAG-absent}" "$OUTPUT" "${OTHER-absent}"'
        """,
        tmp_path,
        CONFIG=config,
        IMAGE_REPO="command-line",
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.split("\0") == ["command-line", "", output, "absent", ""]


@pytest.mark.runs_artifact
def test_release_env_failure_preserves_caller(tmp_path):
    config = tmp_path / "release.env"
    config.write_text("IMAGE_TAG=partial\nreturn 9\n")
    result = shell(
        "scripts/lib/release.sh",
        """
        set -euo pipefail
        unset IMAGE_TAG
        if link42_load_release_env "$CONFIG"; then exit 10; fi
        [[ ! -v IMAGE_TAG ]]
        """,
        tmp_path,
        CONFIG=config,
    )
    assert result.returncode == 0, result.stderr


def marked_run(tmp_path):
    path = tmp_path / "real-run"
    path.mkdir(mode=0o700)
    (path / ".link42-real-e2e").write_text("Link42 real E2E run directory\n")
    return path


@pytest.mark.runs_artifact
def test_remote_agent_script_preserves_shell_metacharacters(tmp_path):
    agent_dir = tmp_path / "remote 'quoted' directory"
    agent_dir.mkdir()
    executed = tmp_path / "unexpected-command"
    value = f"quoted' $HOME $(touch {executed}) `touch {executed}`\nSH\n"
    result = shell(
        "scripts/real-e2e/up.sh",
        'remote_agent_script "$TEST_AGENT_DIR" "$TEST_AGENT_TOKEN"', tmp_path,
        LINK42_REAL_REMOTE_AGENT_URL=value,
        REMOTE_NODE_ID="2", TEST_AGENT_DIR=agent_dir, TEST_AGENT_TOKEN=value,
    )
    assert result.returncode == 0, result.stderr
    script = agent_dir / "start-agent.sh"
    script.write_text(result.stdout)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    python = bin_dir / "python3"
    python.write_text(
        f"#!{sys.executable}\nimport os,json\n"
        "print(json.dumps({k: os.environ[k] for k in "
        "['LINK42_SERVER_URL','LINK42_NODE_ID','LINK42_AGENT_TOKEN','PYTHONPATH']}))\n"
    )
    python.chmod(0o700)
    run = subprocess.run(
        ["sh", str(script)], capture_output=True, text=True, timeout=5,
        env={"PATH": f"{bin_dir}:{os.defpath}", "HOME": str(tmp_path)},
    )
    assert run.returncode == 0, run.stderr
    data = json.loads(run.stdout)
    assert data["LINK42_AGENT_TOKEN"] == data["LINK42_SERVER_URL"] == value
    assert data["LINK42_NODE_ID"] == "2"
    assert data["PYTHONPATH"] == "apps/agent:packages"
    assert not executed.exists()


@pytest.mark.runs_artifact
def test_e2e_state_round_trips_quoted_values_with_private_permissions(tmp_path):
    run_dir = marked_run(tmp_path)
    result = shell(
        "scripts/real-e2e/up.sh",
        'write_state; source "$RUN_DIR/state.env"; printf "%s" "$LINK42_REAL_WEB_TOKEN"',
        tmp_path, WEB_TOKEN="token' $HOME\nsecond line", LOCAL_NODE_ID=1,
        REMOTE_NODE_ID=2, LOCAL_AGENT_PID=123, REMOTE_AGENT_PID=456,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == "token' $HOME\nsecond line"
    assert stat.S_IMODE((run_dir / "state.env").stat().st_mode) == 0o600


@pytest.mark.parametrize("pid", ["0", "1", "01", "-1", "-123", "123 456", "abc", "4294967295"])
@pytest.mark.runs_artifact
def test_cleanup_rejects_process_groups_and_invalid_pids(tmp_path, pid):
    marked_run(tmp_path)
    result = shell(
        "scripts/real-e2e/down.sh",
        'kill() { echo "unexpected kill"; }; stop_pid "$TEST_PID"',
        tmp_path, TEST_PID=pid,
    )
    assert result.returncode != 0
    assert "refusing invalid process ID" in result.stderr
    assert "unexpected kill" not in result.stdout


@pytest.mark.parametrize("iface", ["*", "../../bad", "-bad", ".", "..", "wg0@other", "wg0", "eth0"])
@pytest.mark.runs_artifact
def test_cleanup_rejects_invalid_interface_lists_before_host_commands(tmp_path, iface):
    marked_run(tmp_path)
    result = shell(
        "scripts/real-e2e/down.sh",
        'cleanup_local_middleware() { echo "unexpected cleanup"; }; main',
        tmp_path, LINK42_REAL_LOCAL_WG_IFACES=iface,
    )
    assert result.returncode != 0
    assert "invalid test interface name" in result.stderr
    assert "unexpected cleanup" not in result.stdout


@pytest.mark.runs_artifact
def test_cleanup_expands_only_the_requested_interface_backup_glob(tmp_path):
    marked_run(tmp_path)
    result = shell(
        "scripts/real-e2e/down.sh", r'''
wg-quick() { :; }; systemctl() { :; }; ip() { :; }
rm() { printf '%s\n' "$@"; }
cleanup_local_iface l42audit
''', tmp_path,
    )
    assert result.returncode == 0, result.stderr
    # The scoped removal must allow expansion; the interface list itself still
    # uses noglob, so '*' hints cannot become unrelated file/interface names.
    assert "set +f" in (ROOT / "scripts/real-e2e/down.sh").read_text()
    assert "/etc/wireguard/l42audit.conf" in result.stdout


@pytest.mark.parametrize("script", ["scripts/real-e2e/up.sh", "scripts/smoke-real-local.sh"])
@pytest.mark.runs_artifact
def test_e2e_bootstrap_uses_isolated_password_file_and_valid_default_database(tmp_path, script):
    fake_uvicorn = tmp_path / "uvicorn"
    captured = tmp_path / "controller-env.json"
    fake_uvicorn.write_text(
        f"#!{sys.executable}\nimport os,json\nfrom pathlib import Path\n"
        "config = Path(os.environ['LINK42_CONFIG_DIR'])\n"
        "config.mkdir(parents=True)\n"
        "(config / 'initial-admin-password').write_text('username=pmman\\npassword=file-password\\n')\n"
        "Path(os.environ['TEST_CAPTURED']).write_text(json.dumps({**os.environ, '_cwd': os.getcwd()}))\n"
        "print('Controller started; no password in logs')\n"
    )
    fake_uvicorn.chmod(0o700)
    code = r'''
id() { printf '0'; }
require() { :; }; require_command() { :; }
cleanup_interface() { :; }; cleanup() { :; }
wait_for_api() {
  for ((i=0; i<100; i++)); do
    [[ -f "$RUN_DIR/controller-config/initial-admin-password" ]] && return 0
    sleep 0.02
  done
  return 1
}
curl() {
  "$PYTHON_BIN" -c 'import json,sys
assert sys.argv[-2:] == ["--data-binary","@-"]
assert all("file-password" not in arg for arg in sys.argv)
assert json.load(sys.stdin) == {"username":"pmman","password":"file-password"}
print(json.dumps({"token":"login-ok"}))' "$@"
}
api() { [[ "$WEB_TOKEN" == "login-ok" ]] || return 24; return 23; }
main
'''
    result = shell(
        script, code, tmp_path, UVICORN_BIN=fake_uvicorn, TEST_CAPTURED=captured,
        LINK42_REAL_LOCAL_ENDPOINT="192.0.2.1", LINK42_REAL_REMOTE_ENDPOINT="192.0.2.2",
        LINK42_REAL_REMOTE_AGENT_URL="http://controller.example",
        LINK42_REAL_REMOTE_SSH="test-lab.invalid", LINK42_LAB_ISOLATED=1,
        LINK42_AGENT_TOKEN="test-only-inherited-node", LINK42_MASTER_KEY="test-only-inherited-key",
    )
    assert result.returncode == 23, result.stderr
    controller_env = json.loads(captured.read_text())
    run_dir = tmp_path / ("real-run" if "real-e2e/" in script else "smoke-run")
    assert controller_env["LINK42_DATABASE_URL"] == f"sqlite:///{run_dir}/link42.db"
    assert controller_env["LINK42_CONFIG_DIR"] == str(run_dir / "controller-config")
    assert controller_env["LINK42_MASTER_KEY_FILE"] == str(run_dir / "controller-config/master.key")
    assert controller_env["_cwd"] == str(run_dir)
    assert "LINK42_AGENT_TOKEN" not in controller_env
    assert "LINK42_MASTER_KEY" not in controller_env
    assert stat.S_IMODE(run_dir.stat().st_mode) == 0o700


@pytest.mark.parametrize("iface", ["eth0", "wg0", "../../bad", "l42smoke-too-long", "-invalid"])
@pytest.mark.runs_artifact
def test_smoke_rejects_interfaces_outside_its_dedicated_prefix(tmp_path, iface):
    result = shell("scripts/smoke-real-local.sh", 'validate_iface_name "$TEST_IFACE"',
                   tmp_path, TEST_IFACE=iface)
    assert result.returncode != 0
    assert "invalid smoke interface name" in result.stderr


def test_publish_verification_reads_password_file_instead_of_logs():
    """发布验证必须使用受限引导文件，避免依赖已移除的日志密码。"""

    script = (ROOT / "scripts/controller/publish-dockerhub.sh").read_text()
    assert "/link42/config/initial-admin-password" in script
    assert 'docker exec "$TEST_CONTAINER"' in script
    assert 'docker logs "$TEST_CONTAINER"' not in script.split('password="', 1)[-1].split('login_payload=', 1)[0]


def test_agent_bootstrap_caps_release_and_checksum_downloads():
    """首次安装也必须限制不可信发布响应的落盘大小。"""

    script = (ROOT / "deploy/sh/link42-agent.sh").read_text()
    assert "MAX_AGENT_DOWNLOAD_SIZE=$((512 * 1024 * 1024))" in script
    assert 'download_file "$url" "$tmp_file" "$MAX_AGENT_DOWNLOAD_SIZE"' in script
    assert 'downloaded_size="$(wc -c < "$tmp_file")"' in script
    assert 'download_file "$sha_url" "$tmp_sha" 4096' in script
    assert 'checksum_size="$(wc -c < "$tmp_sha")"' in script


@pytest.mark.parametrize("script", ["scripts/real-e2e/up.sh", "scripts/smoke-real-local.sh"])
@pytest.mark.runs_artifact
def test_test_controller_payloads_escape_json_values(tmp_path, script):
    value = 'quotes" backslash\\ newline\n}; $(echo ignored)'
    result = shell(script, 'login_json "$TEST_VALUE"\nnode_json "$TEST_VALUE" "$TEST_VALUE"', tmp_path, TEST_VALUE=value)
    assert result.returncode == 0, result.stderr
    login, node = map(json.loads, result.stdout.splitlines())
    assert login == {"username": "pmman", "password": value}
    assert node["name"] == node["hostname"] == value
    assert node["endpoint_ips"] == [value]


@pytest.mark.runs_artifact
@pytest.mark.parametrize("script", [
    "scripts/smoke-real-local.sh", "scripts/real-e2e/up.sh",
    "scripts/real-e2e/down.sh", "scripts/real-e2e/status.sh",
])
def test_lab_requires_explicit_isolation_before_operations(tmp_path, script):
    result = shell(
        script, """
lab_ssh() { echo unexpected; return 1; }
create_lab_run() { echo unexpected; return 1; }
open_real_run() { echo unexpected; return 1; }
main
""", tmp_path,
    )
    assert result.returncode != 0
    assert "LINK42_LAB_ISOLATED=1" in result.stderr
    assert "unexpected" not in result.stdout
    assert not list(tmp_path.iterdir())


@pytest.mark.runs_artifact
def test_lab_env_reads_only_literal_fields_and_respects_environment(tmp_path):
    marker = tmp_path / "unexpected"
    value = f"$(touch {marker})"
    config = tmp_path / "lab.env"
    config.write_text(f'LINK42_REAL_LOCAL_NODE_NAME="{value}"\nLINK42_REAL_PORT=8001\n')
    config.chmod(0o600)
    result = shell(
        "scripts/real-e2e/up.sh", 'printf "%s\\n%s" "$LOCAL_NODE_NAME" "$PORT"', tmp_path,
        LINK42_REAL_ENV_FILE=config, LINK42_REAL_PORT="8002",
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [value, "8002"]
    assert not marker.exists()

    config.write_text(f"touch {marker}\n")
    rejected = shell("scripts/real-e2e/up.sh", ":", tmp_path, LINK42_REAL_ENV_FILE=config)
    assert rejected.returncode != 0
    assert not marker.exists()


@pytest.mark.runs_artifact
@pytest.mark.parametrize("kind", ["symlink", "public", "hardlink", "missing"])
def test_lab_env_rejects_unsafe_private_files(tmp_path, kind):
    config = tmp_path / "lab.env"
    real = tmp_path / "other.env"
    real.write_text("LINK42_REAL_PORT=8010\n")
    real.chmod(0o600)
    if kind == "symlink":
        config.symlink_to(real)
    elif kind == "hardlink":
        config.hardlink_to(real)
    elif kind == "public":
        config.write_text(real.read_text())
        config.chmod(0o644)
    result = shell("scripts/real-e2e/up.sh", ":", tmp_path, LINK42_REAL_ENV_FILE=config)
    assert result.returncode != 0
    assert "0600" in result.stderr


@pytest.mark.runs_artifact
@pytest.mark.parametrize("destination", ["", "-example", "lab echo", "lab\naddress", "lab;true"])
def test_real_lab_rejects_invalid_ssh_destination(tmp_path, destination):
    result = shell(
        "scripts/real-e2e/up.sh", "validate_real_lab", tmp_path,
        LINK42_LAB_ISOLATED=1, LINK42_REAL_REMOTE_SSH=destination,
    )
    assert result.returncode != 0
    assert "LINK42_REAL_REMOTE_SSH" in result.stderr


@pytest.mark.runs_artifact
def test_lab_start_preserves_existing_marked_directory(tmp_path):
    directory = marked_run(tmp_path)
    sentinel = directory / "link42.db"
    sentinel.write_bytes(b"preexisting data")
    directory.chmod(0o750)
    result = shell(
        "scripts/real-e2e/up.sh", "require_lab; create_lab_run", tmp_path,
        LINK42_LAB_ISOLATED=1, UVICORN_BIN=sys.executable,
    )
    assert result.returncode != 0
    assert sentinel.read_bytes() == b"preexisting data"
    assert stat.S_IMODE(directory.stat().st_mode) == 0o750


@pytest.mark.runs_artifact
@pytest.mark.parametrize("foreign_file", [False, True])
def test_lab_removes_only_its_own_controller_artifacts(tmp_path, foreign_file):
    result = shell(
        "scripts/smoke-real-local.sh", r'''
require_lab
create_lab_run
mkdir -p "$RUN_DIR/controller-config/branding"
touch "$DB_PATH" "$RUN_DIR/.link42.db.startup.lock" "$RUN_DIR/controller-config/master.key"
touch "$RUN_DIR/controller-config/branding/.logo.lock" "$RUN_DIR/controller-config/branding/logo.webp"
if [[ "$TEST_FOREIGN_FILE" == 1 ]]; then touch "$RUN_DIR/user-snapshot"; fi
remove_lab_files
''', tmp_path, LINK42_LAB_ISOLATED=1, UVICORN_BIN=sys.executable, TEST_FOREIGN_FILE=int(foreign_file),
    )
    directory = tmp_path / "smoke-run"
    if foreign_file:
        assert result.returncode != 0
        assert (directory / "user-snapshot").exists()
        assert (directory / "link42.db").exists()
        assert (directory / "controller-config/master.key").exists()
    else:
        assert result.returncode == 0, result.stderr
        assert not directory.exists()


@pytest.mark.runs_artifact
def test_lab_detects_change_of_cleanup_targets_before_any_side_effect(tmp_path):
    result = shell(
        "scripts/real-e2e/down.sh", r'''
validate_real_lab
create_lab_run
lab_targets > "$RUN_DIR/targets"
lab_ssh() { echo unexpected; return 1; }
stop_recorded_pid() { echo unexpected; return 1; }
cleanup_local_iface() { echo unexpected; return 1; }
LOCAL_WG_IFACES=l42extra
main
''', tmp_path, LINK42_LAB_ISOLATED=1, LINK42_REAL_REMOTE_SSH="lab.invalid", UVICORN_BIN=sys.executable,
    )
    assert result.returncode != 0
    assert "cleanup targets changed" in result.stderr
    assert "unexpected" not in result.stdout
    assert (tmp_path / "real-run" / "targets").is_file()


@pytest.mark.runs_artifact
def test_lab_rejects_stale_pid_even_if_the_number_is_valid(tmp_path):
    result = shell(
        "scripts/real-e2e/down.sh", r'''
lab_owns_pid() { return 1; }
kill() { echo unexpected; }
stop_pid "$$" controller
''', tmp_path,
    )
    assert result.returncode != 0
    assert "outside this lab run" in result.stderr
    assert "unexpected" not in result.stdout


@pytest.mark.runs_artifact
def test_lab_auth_and_body_reach_curl_over_private_streams(tmp_path):
    result = shell(
        "scripts/smoke-real-local.sh", r'''
curl() {
  "$PYTHON_BIN" -c 'import sys
args = sys.argv[1:]
assert args[0] == "-q" and "--noproxy" in args
assert all("sample-secret" not in arg for arg in args)
assert args[args.index("--data-binary")+1] == "@-"
header = args[args.index("-H")+1]
assert header.startswith("@/")
with open(header[1:]) as stream:
    assert stream.read() == "authorization: Bearer sample-secret-header\n"
assert sys.stdin.read() == "sample-secret-body"
print("ok")' "$@"
}
WEB_TOKEN="sample-secret-header"
api POST /api/test "sample-secret-body"
''', tmp_path,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ok"
    assert "sample-secret" not in result.stderr


@pytest.mark.runs_artifact
def test_smoke_wireguard_json_reads_key_material_from_standard_input(tmp_path):
    result = shell(
        "scripts/smoke-real-local.sh", r'''
printf %s "$TEST_VALUE" | config_json l42smokea 10.42.10.1/32 51881
printf %s "$TEST_VALUE" | peer_json node-b public 127.0.10.2 51882 10.42.10.2/32
''', tmp_path, TEST_VALUE="sample-key+/",
    )
    assert result.returncode == 0, result.stderr
    config, peer = map(json.loads, result.stdout.splitlines())
    assert config["private_key"] == peer["preshared_key"] == "sample-key+/"
    assert config["name"] == "l42smokea"
    assert peer["endpoint_port"] == 51882
