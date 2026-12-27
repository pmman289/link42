"""在隔离产物环境执行冒烟脚本函数，外部网络命令全部替换为测试替身。"""

import json

import pytest

from test_e2e_scripts import shell


pytestmark = pytest.mark.runs_artifact
SMOKE = "scripts/smoke-real-local.sh"


@pytest.mark.parametrize(("deployed", "expected", "up", "valid"), [
    ("10.42.10.1", "10.42.10.1/32", True, True),
    ("fd42::1", "fd42:0::1/128", True, True),
    ("10.42.10.1", "10.42.10.2/32", True, False),
    ("fd42::1", "fd42::1/128", False, False),
])
def test_probe_checks_the_deployment_before_moving_an_interface(tmp_path, deployed, expected, up, valid):
    snapshot = [{
        "flags": ["UP"] if up else [],
        "addr_info": [{"local": deployed, "prefixlen": 128 if ":" in deployed else 32}],
    }]
    result = shell(
        SMOKE, r'''
wg() { printf 'peer-a\n'; }
ip() { printf '%s\n' "$SNAPSHOT"; }
verify_deployed l42smokea "$EXPECTED" peer-a
''', tmp_path, SNAPSHOT=json.dumps(snapshot), EXPECTED=expected,
    )
    assert (result.returncode == 0) == valid, result.stderr


@pytest.mark.parametrize(("handshake", "after", "valid"), [
    ("peer\t100", "peer\t3048\t4048", True),
    ("peer\t0", "peer\t3048\t4048", False),
    ("wrong\t100", "peer\t3048\t4048", False),
    ("peer\t100\nextra\t100", "peer\t3048\t4048", False),
    ("peer\t100", "peer\t3000\t4048", False),
    ("peer\t100", "peer\t3048\t4000", False),
    ("peer\t100", "peer\t1032\t2032", False),
    ("peer\t100", "peer\t1000\t2000", False),
    ("peer\t100", "wrong\t3048\t4048", False),
    ("peer\t100", "peer\t3048\t4048\nextra\t0\t0", False),
    ("peer\t100", "peer\tmissing\t4048", False),
])
def test_probe_rejects_stale_unidirectional_or_unrelated_traffic(tmp_path, handshake, after, valid):
    result = shell(
        SMOKE, r'''
wg() {
  case "$3" in
    latest-handshakes) printf '%s\n' "$HANDSHAKE" ;;
    transfer) printf '%s\n' "$AFTER" ;;
    *) return 1 ;;
  esac
}
verify_peer_traffic l42smokea peer $'peer\t1000\t2000'
''', tmp_path, HANDSHAKE=handshake, AFTER=after,
    )
    assert (result.returncode == 0) == valid, result.stderr


@pytest.mark.parametrize("failure", ["add", "move", "ping", "reverse_ping", "none"])
def test_probe_only_returns_devices_and_namespaces_it_claimed(tmp_path, failure):
    actions = tmp_path / "cleanup.log"
    result = shell(
        SMOKE, r'''
# 探测失败时 EXIT 陷阱可能继承 ping 的 >/dev/null。独立记录清理动作及顺序。
exec 3>"$ACTIONS"
ip() {
  case "$*" in
    "netns add l42-run") [[ "$FAILURE" != add ]] ;;
    "link set dev l42smokeb netns l42-run") [[ "$FAILURE" != move ]] ;;
    "-n l42-run link set dev l42smokeb netns $$") echo restored >&3 ;;
    "netns del l42-run") echo released >&3 ;;
    "netns exec l42-run wg show l42smokeb transfer") printf 'peer-a\t1\t1\n' ;;
    "netns exec l42-run ping "*) [[ "$FAILURE" != reverse_ping ]] ;;
    *) return 0 ;;
  esac
}
wg() { printf 'peer-b\t1\t1\n'; }
ping() { [[ "$FAILURE" != ping ]]; }
verify_peer_traffic() { :; }
RUN_ID=run
PUBLIC_A=peer-a
PUBLIC_B=peer-b
trap restore_probe_namespace EXIT
probe_tunnel
''', tmp_path, FAILURE=failure, ACTIONS=actions,
    )
    assert (result.returncode == 0) == (failure == "none"), result.stderr
    expected = {"add": [], "move": ["released"]}.get(failure, ["restored", "released"])
    assert actions.read_text().splitlines() == expected
