"""udp2raw 配置格式与两种服务管理器的调用契约。"""

from pathlib import Path
import shlex
import subprocess

import pytest

from link42_agent import middleware, udp2raw_wrapper


@pytest.mark.parametrize("password", [
    "-a", "--keep-rule", "-l203.0.113.1:8888", "-r[2001:db8::1]:80", "--auth-mode",
    "with 'quotes' $VAR and whitespace", '双引号 "和*[]\\', "",
])
def test_password_is_data_when_reconstructing_instance(password):
    args = middleware.build_udp2raw_args({
        "mode": "client", "listen_host": "127.0.0.1", "listen_port": 5000,
        "remote_host": "2001:db8::ff", "remote_port": 5001,
        "password": password, "auto_rule": False,
    })
    assert shlex.split(args)[4] == password
    assert middleware.parse_udp2raw_args("client", "wg-demo", args) == {
        "mode": "client", "instance": "wg-demo", "listen_host": "127.0.0.1", "listen_port": 5000,
        "remote_host": "2001:db8::ff", "remote_port": 5001,
        "raw_mode": "faketcp", "cipher_mode": "xor", "auth_mode": "md5", "auto_rule": False,
    }


@pytest.mark.parametrize("control", ["\r", "\n", "\x00", "\t", "\x7f"])
def test_password_never_inserts_control_characters(control):
    with pytest.raises(ValueError, match="control"):
        middleware.shell_quote("one" + control + "two")


def test_all_launchers_parse_config_as_data():
    systemd = udp2raw_wrapper.systemd_wrapper("'/etc/link42'", "'/bin/udp2raw'")
    procd = shlex.split(udp2raw_wrapper.procd_command())
    assert procd[:4] == ["procd_set_param", "command", "/bin/sh", "-c"]
    assert procd[5:] == ["--", "$INSTANCE", "$CONFIG", "$UDP2RAW_BIN"]
    installer = (Path(__file__).parents[1] / "udp2raw_sh" / "udp2raw.sh").read_text()
    for script in (systemd, procd[4], installer):
        assert 'eval "set -- $line"' not in script
        assert udp2raw_wrapper._ARGUMENTS in script


@pytest.mark.runs_artifact
@pytest.mark.parametrize("backend", ["systemd", "openwrt"])
@pytest.mark.parametrize("key", ["it's a literal", "$HOME * 中", "", 'a"\\\\b'])
def test_launcher_reads_old_quotes_without_expansion(tmp_path, backend, key):
    config = tmp_path / "client"
    config.write_text("01 -c other\n1= -c -k " + middleware.shell_quote(key) + ' "" "last arg"\n')
    binary = tmp_path / "show"
    binary.write_text("#!/bin/sh\nprintf '%s\\n' \"$@\"\n")
    binary.chmod(0o700)
    if backend == "systemd":
        args = ["sh", "-c", udp2raw_wrapper.systemd_wrapper(
            shlex.quote(str(tmp_path)), shlex.quote(str(binary)),
        ), "--", "client", "1"]
    else:
        args = ["sh", "-c", shlex.split(udp2raw_wrapper.procd_command())[4], "--", "1", str(config), str(binary)]
    result = subprocess.run(args, text=True, capture_output=True, check=True, timeout=5)
    assert result.stdout.splitlines() == ["-c", "-k", key, "", "last arg"]
