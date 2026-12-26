"""Check installer and runtime contracts as data. Never execute a shell or a release."""

from __future__ import annotations

import ast
from configparser import ConfigParser
from pathlib import Path
import re

import pytest


ROOT = Path(__file__).resolve().parents[1]
INSTALLER = (ROOT / "deploy/sh/link42-agent.sh").read_text(encoding="utf-8")
UDP2RAW = (ROOT / "udp2raw_sh/udp2raw.sh").read_text(encoding="utf-8")
UPGRADE = (ROOT / "apps/agent/link42_agent/upgrade.py").read_text(encoding="utf-8")
SOURCE_CHECK = INSTALLER.split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]


def section(text: str, start: str, end: str) -> str:
    assert text.count(start) == 1
    remainder = text.split(start, 1)[1]
    assert end in remainder
    return remainder.split(end, 1)[0]


def assignments(module: ast.Module) -> dict[str, ast.expr]:
    return {
        name.id: statement.value
        for statement in module.body if isinstance(statement, ast.Assign)
        for name in statement.targets if isinstance(name, ast.Name)
    }


def function(module: ast.Module, name: str) -> ast.FunctionDef:
    return next(node for node in module.body if isinstance(node, ast.FunctionDef) and node.name == name)


def test_source_bootstrap_checks_the_same_archive_limits_as_self_upgrade():
    # Parse using the oldest supported source-mode Python grammar. No imports
    # from the installer and no evaluation of the archive-handling expressions.
    bootstrap = ast.parse(SOURCE_CHECK, feature_version=(3, 9))
    runtime = ast.parse(UPGRADE, feature_version=(3, 9))
    for key in ("MAX_SOURCE_MEMBERS", "MAX_SOURCE_BYTES"):
        assert ast.dump(assignments(bootstrap)[key]) == ast.dump(assignments(runtime)[key])
    for module in (bootstrap, runtime):
        validator = function(module, "_extract_members")
        expressions = {ast.unparse(node) for node in ast.walk(validator)}
        assert {
            "member.size < 0", "count > MAX_SOURCE_MEMBERS", "total > MAX_SOURCE_BYTES",
            "path.is_absolute()", "'..' in path.parts", "len(path.parts) > 32",
            "len(member.name) > 512", "member.sparse is not None", "member.islnk()",
            "member.issym()", "member.isdir() and member.size != 0", "os.O_EXCL",
            "os.O_NOFOLLOW", "normalized_name in seen_members",
        } <= expressions
        reader = next(node for node in module.body if isinstance(node, ast.ClassDef) and node.name == "_ArchiveReader")
        assert "MAX_SOURCE_BYTES + 16 * 1024 * 1024" in ast.unparse(reader)
        assert "self.remaining < 0" in ast.unparse(reader)
        assert "mode='r|'" in ast.unparse(validator)
        for unsafe in (".extractall(", ".getmembers(", ".extract("):
            assert unsafe not in ast.unparse(validator)


def test_source_bootstrap_validates_layout_and_metadata_before_stopping_a_service():
    parser = function(ast.parse(SOURCE_CHECK), "release_version")
    expressions = {ast.unparse(node) for node in ast.walk(parser)}
    assert {
        "not main.is_file()", "not version_file.is_file()", "version_file.stat().st_size > 65536",
        "len(assignments) != 1", "not isinstance(assignments[0].value, ast.Constant)",
        "name.id == 'AGENT_VERSION'", "version != requested",
    } <= expressions
    assert not any(isinstance(node, (ast.Import, ast.ImportFrom)) for node in ast.walk(parser))
    order = [
        'download_file "$url"', 'download_file "$sha_url"', '[ "$expected" = "$actual" ]',
        "_extract_members(Path(sys.argv[1]), destination)", "print(release_version(",
        'staged_version="$(PYTHONPATH=', '[ "$staged_version" = "$source_metadata" ]',
        "begin_install_transaction\n", "stop_existing_service\n", 'mv "$staged_source" "$INSTALL_DIR/src"',
    ]
    body = section(INSTALLER, "\ndownload_agent() {", "\nrollback_source_install() {")
    positions = [body.index(step) for step in order]
    assert positions == sorted(positions)
    assert 'rm -rf "$backup_source"' not in body


@pytest.mark.parametrize("version", ["0.7.0", "1.12.1-rc.2+linux", "0.0.1+meta", "1", "0..1", "1.2.3/", "v1.2.3"])
def test_bootstrap_accepts_the_same_version_grammar_as_runtime(version):
    pattern = assignments(ast.parse(UPGRADE))["RELEASE_VERSION"]
    assert isinstance(pattern, ast.Call)
    runtime_pattern = ast.literal_eval(pattern.args[0])
    bootstrap_pattern = section(INSTALLER, "LC_ALL=C grep -Eq '", "'\n")
    assert bool(re.fullmatch(runtime_pattern, version)) == bool(re.fullmatch(bootstrap_pattern, version))


def test_service_template_and_installer_agree_on_launch_and_permissions():
    unit = ConfigParser(interpolation=None)
    template = ROOT / "deploy/systemd/link42-agent.service"
    unit.read_string(template.read_text(encoding="utf-8"))
    generated = ConfigParser(interpolation=None)
    rendered = section(INSTALLER, 'write_atomic "/etc/systemd/system/$SERVICE_NAME.service" 0644 <<EOF\n', "\nEOF")
    generated.read_string(rendered.replace("$systemd_bin_path", "/usr/local/bin/link42-agent")
                         .replace("$systemd_env_file", "/etc/link42/agent.env"))
    assert generated.sections() == unit.sections() == ["Unit", "Service", "Install"]
    for name in unit.sections():
        assert dict(generated[name]) == dict(unit[name])
    assert unit["Service"]["UMask"] == "0077"
    assert unit["Service"]["EnvironmentFile"] == "/etc/link42/agent.env"
    assert "Environment" not in unit["Service"]
    assert "LINK42_AGENT_TOKEN" not in rendered + template.read_text(encoding="utf-8")


def test_secret_input_is_not_propagated_to_downloader_or_procd():
    assert INSTALLER.index("unset LINK42_AGENT_TOKEN\n") < INSTALLER.index('SCRIPT_URL="')
    assert "stty -echo </dev/tty" in INSTALLER
    assert 'check_owned_path "$secret_path" private' in INSTALLER
    assert 'LINK42_AGENT_TOKEN) LINK42_AGENT_TOKEN="$env_value"' in INSTALLER
    procd = section(INSTALLER, "\ninstall_openwrt_service() {", '\nlog "installing dependencies"')
    assert "LINK42_AGENT_TOKEN" not in procd
    assert "procd_set_param file" in procd
    wrapper = section(INSTALLER, 'cat > "$staged_bin" <<EOF\n', "\nEOF")
    assert "load_env_file $source_env_file" in wrapper
    assert "--version" in wrapper
    assert "LINK42_AGENT_TOKEN" not in wrapper


def test_install_metadata_survives_the_standalone_env_loader():
    writer = section(INSTALLER, "\nwrite_env_file() {", "\nstop_existing_service() {")
    loader = section(INSTALLER, "<<'LINK42_ENV_LOADER'\n", "\nLINK42_ENV_LOADER\n")
    keys = set(re.findall(r"printf '(LINK42_[A-Z0-9_]+)=%s", writer))
    accepted = set(re.findall(r"\bLINK42_[A-Z0-9_]+\b", loader))
    assert keys == accepted
    assert {
        "LINK42_AGENT_SERVICE_NAME", "LINK42_AGENT_BIN", "LINK42_INSTALL_DIR", "LINK42_ENV_DIR",
        "LINK42_AGENT_UPGRADE_DIR", "LINK42_LINK_MONITOR_WORKERS", "LINK42_UDP2RAW_CONFIG_DIR",
        "LINK42_MIMIC_CONFIG_DIR", "LINK42_MIMIC_SYSTEM_CONFIG_DIR",
    } <= keys
    assert 'commit_write "$ENV_FILE" 0600' in writer
    assert 'write_atomic "$ENV_DIR/load-env.sh" 0600' in INSTALLER
    assert ' > "$ENV_FILE"' not in INSTALLER
    assert "eval " not in INSTALLER


def test_installer_rollback_uses_owned_targets_only():
    assert 'rm -rf "$INSTALL_DIR"' not in INSTALLER
    assert 'mkdir "$INSTALL_DIR/.link42-install.lock"' in INSTALLER
    assert 'mktemp -d "$staged_source.XXXXXX"' in INSTALLER
    assert ".rollback-new" not in INSTALLER
    assert 'check_regular_target "$backup_path"' in INSTALLER
    assert 'check_install_directory "$MIMIC_CONFIG_DIR"' in INSTALLER
    assert "# BEGIN Link42 managed mimic filters" in INSTALLER
    assert "# END Link42 managed mimic filters" in INSTALLER
    assert "keeping shared UDP2RAW binary" in INSTALLER
    assert INSTALLER.index("INSTALL_COMMITTED=1") < INSTALLER.index('rm -rf "$backup_source"')


@pytest.mark.parametrize("script", [INSTALLER, UDP2RAW], ids=["agent", "udp2raw"])
def test_downloaders_limit_transfer_and_disallow_redirects(script):
    assert "umask 077" in script
    curl = [line for line in script.splitlines() if "curl -q " in line]
    wget = [line for line in script.splitlines() if "wget --max-redirect=" in line]
    assert curl and all("--max-redirs 0" in line and "--globoff" in line and "--retry 2" in line for line in curl)
    assert wget and all("--max-redirect=0" in line and "-T 30" in line for line in wget)
    assert "ulimit -f" in script
    assert "--max-filesize" in script
    assert "sha256sum " in script


def test_udp2raw_private_rule_format_is_data_on_both_backends():
    assert "eval " not in UDP2RAW
    assert 'awk -v name="$name" -v args=' not in UDP2RAW
    assert 'chmod 0700 "$CONFIG_DIR"' in UDP2RAW
    assert 'write_asset "$file" 0600' in UDP2RAW
    assert 'set -- "$@" "${word#:}"' in UDP2RAW
    assert '"$WRAPPER" --check "$mode" "$name"' in UDP2RAW
    assert 'systemctl status "$unit"' not in UDP2RAW
    assert not re.search(r"echo .*\$(old_)?args", UDP2RAW)
    index = section(UDP2RAW, "\nwrite_rule_index() {", "\nselect_rule() {")
    assert 'print mode "\\t" key "\\t" $0' not in index
    assert "stty -echo" in UDP2RAW
