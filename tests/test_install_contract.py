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


def test_installer_help_and_deployment_examples_never_stream_network_content_to_a_shell():
    hint = section(INSTALLER, "\nrun_as_root_hint() {", "\n}")
    assert "<<'EOF'" in hint and "LINK42_AGENT_TOKEN_PROMPT=1" in hint
    docs = [
        (ROOT / "docs" / filename).read_text(encoding="utf-8")
        for filename in ("agent-public-deployment.md", "agent-binary-build.md")
    ]
    for examples, count in zip([hint, *docs], (1, 4, 1), strict=True):
        assert examples.count("code=$(curl -qfsS --max-redirs 0 --globoff --proto '=https'") == count
        assert examples.count("umask 077 && installer=$(mktemp /tmp/link42-") == count
        assert examples.count("""trap 'rm -f "$installer"' 0 && trap 'exit 1' HUP INT TERM &&""") == count
        assert examples.count("""-o "$installer" -w '%{http_code}'""") == count
        assert examples.count('[ "$code" = 200 ] && [ -s "$installer" ] &&') == count
        assert examples.count('sh "$installer"') == count
        assert not re.search(r"curl [^\n]*\|", examples)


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


def test_installer_and_upgrader_use_the_same_instance_and_workspace_names():
    writer = section(INSTALLER, "\nwrite_env_file() {", "\nstop_existing_service() {")
    assert 'printf \'LINK42_AGENT_SERVICE_NAME=%s\\n\' "$(shell_quote "$SERVICE_NAME")"' in writer
    assert 'printf \'LINK42_AGENT_UPGRADE_DIR=%s\\n\' "$(shell_quote "$UPGRADE_ROOT")"' in writer
    assert 'UPGRADE_DIR="$UPGRADE_ROOT/instances/$SERVICE_NAME"' in INSTALLER
    assert 'UPGRADE_ROOT="$INSTALL_DIR/.link42-agent-upgrade"' in INSTALLER
    assert 'UPGRADE_ROOT=/var/lib/link42/agent' in INSTALLER
    for suffix in ("new", "bak"):
        assert f'"$INSTALL_DIR/.link42-agent-src.$SERVICE_NAME.{suffix}"' in INSTALLER
    for line in INSTALLER.splitlines():
        if "systemctl " in line and "$SERVICE_NAME" in line:
            assert '"$SERVICE_NAME.service"' in line
    transaction = section(INSTALLER, "\nbegin_install_transaction() {", "\nrollback_install() {")
    assert 'systemctl list-unit-files --no-legend --no-pager --plain --type=service' in transaction
    assert 'awk -v wanted="$SERVICE_NAME.service"' in transaction
    assert transaction.index("systemctl list-unit-files") < transaction.index("INSTALL_MUTATED=1")


def test_registration_and_each_install_target_are_locked_and_checked_before_mutation():
    ownership = section(INSTALLER, "\ncheck_existing_installation() (", "\ncheck_file_layout() (")
    assert 'owner_file="$INSTALL_DIR/.link42-agent-owner"' in ownership
    assert 'check_service_owner "$owner_file" LINK42_INSTALL_DIR' in ownership
    assert 'check_service_owner "$UPGRADE_DIR/.link42-upgrade-owner" LINK42_AGENT_UPGRADE_DIR' in ownership
    marker = section(INSTALLER, "\ncheck_service_owner() (", "\ncheck_existing_installation() (")
    assert 'check_managed_file "$owner_file"' in marker
    assert 'grep -Fxq "$SERVICE_NAME" "$owner_file"' in marker
    assert '[ -e "$owner_file" ] || [ -e "$INSTALL_DIR/src" ]' in ownership
    assert INSTALLER.count('owner) backup_path="$INSTALL_DIR/.link42-agent-owner"') == 2
    assert 'write_atomic "$INSTALL_DIR/.link42-agent-owner" 0600 <<EOF\n$SERVICE_NAME\nEOF' in INSTALLER
    locks = section(INSTALLER, "\nacquire_target_locks() {", "\nrelease_install_locks() {")
    assert 'binary_lock="$(dirname "$BIN_PATH")/.${BIN_PATH##*/}.link42-install.lock"' in locks
    for path, assigned in (("binary_lock", "BIN"), ("ENV_FILE.link42-install.lock", "ENV"),
                           ("SERVICE_UNIT_PATH.link42-install.lock", "UNIT")):
        assert locks.index(f'mkdir "${path}"') < locks.index(f'{assigned}_LOCK="${path}"')
    for start, end in (("begin_install_transaction() {", "rollback_install() {"),
                       ("uninstall_agent() {", '\ncase "$ACTION" in')):
        body = section(INSTALLER, "\n" + start, end)
        assert "acquire_target_locks\n  check_existing_installation" in body
    assert 'for lock in "$UNIT_LOCK" "$ENV_LOCK" "$BIN_LOCK" "$INSTALL_LOCK"' in INSTALLER
    assert 'rmdir "$lock"' in INSTALLER
    assert 'rm -rf "$lock"' not in INSTALLER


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


def test_owner_checks_precede_packages_backup_and_service_operations():
    restore = section(INSTALLER, "\nload_env_file() {\n  REGISTERED_KEYS=", "\nregistered() {")
    assert 'REGISTERED_KEYS="$REGISTERED_KEYS:$env_key:"' in restore
    assert 'REGISTERED_NODE_ID="$env_value"' in restore
    assert "duplicate setting in agent.env" in restore
    ownership = section(INSTALLER, "\ncheck_existing_installation() (", "\ncheck_file_layout() (")
    for key, path in {
        "LINK42_AGENT_BIN": "BIN_PATH", "LINK42_INSTALL_DIR": "INSTALL_DIR", "LINK42_ENV_DIR": "ENV_DIR",
        "LINK42_UDP2RAW_BIN": "UDP2RAW_BIN", "LINK42_MIMIC_SYSTEM_CONFIG_DIR": "MIMIC_SYSTEM_CONFIG_DIR",
        "LINK42_UDP2RAW_CONFIG_DIR": "UDP2RAW_CONFIG_DIR", "LINK42_MIMIC_CONFIG_DIR": "MIMIC_CONFIG_DIR",
    }.items():
        assert f'check_registered_path {key} "${{{key}-}}" "${path}"' in ownership
    assert 'registered "$1" || return 0' in INSTALLER
    assert 'recorded_path="$(normalize_install_path "$2")"' in INSTALLER
    assert '[ "$recorded_path" = "$3" ]' in INSTALLER
    for target in ("$BIN_PATH", "$ENV_FILE", "$ENV_DIR/load-env.sh", "$SERVICE_UNIT_PATH"):
        assert f'check_managed_file "{target}"' in ownership
    assert '[ -e "$BIN_PATH" ]' in ownership
    assert 'case "$REGISTERED_NODE_ID" in' in ownership
    assert 'verify_agent_unit' in ownership
    unit = section(INSTALLER, "\nverify_agent_unit() (", "\ncheck_service_owner() (")
    for directive in ("EnvironmentFile", "ExecStart", "description", "command", "AGENT_ENV_FILE", "USE_PROCD"):
        assert "unit_setting " + directive in unit
    assert 'load_env_file $env_path' in unit  # 0.6.34 OpenRC
    assert 'procd_set_param command $(shell_quote "$BIN_PATH")' in unit
    assert '"$BIN_PATH" --version' not in unit
    main = section(INSTALLER, '\nARCH="$(uname -m)"', '\ndependency_install_failed() {')
    assert "select_service_unit\ncheck_file_layout\ncheck_existing_installation" in main
    transaction = section(INSTALLER, "\nbegin_install_transaction() {", "\nrollback_install() {")
    assert transaction.index("check_existing_installation") < transaction.index('ROLLBACK_DIR="$(mktemp') < transaction.index("systemctl is-active")
    uninstall = section(INSTALLER, "\nuninstall_agent() {", '\ncase "$ACTION" in')
    order = ["check_existing_installation", "acquire_install_lock", "check_udp2raw_ownership",
             "uninstall_mimic_systemd check", "uninstall_systemd_service", "uninstall_middleware", 'rm -f "$BIN_PATH"']
    assert [uninstall.index(step) for step in order] == sorted(uninstall.index(step) for step in order)


def test_uninstall_checks_the_registered_middleware_before_deleting_shared_files():
    checks = section(INSTALLER, "\ncheck_udp2raw_ownership() {", "\nuninstall_udp2raw_systemd() {")
    assert 'config_dir=$(shell_quote "$UDP2RAW_CONFIG_DIR")' in checks
    assert 'bin=$quoted_binary' in checks and 'exec $quoted_binary' in checks
    assert 'ExecStart=$UDP2RAW_LIBEXEC $mode %i' in checks
    assert 'CONFIG=$(shell_quote "$UDP2RAW_CONFIG_DIR/$mode")' in checks
    assert 'UDP2RAW_BIN=$quoted_binary' in checks
    assert 'grep -Fxq "# instance ${snippet_name%.*}" "$snippet"' in INSTALLER
    cleanup = section(INSTALLER, "\nuninstall_middleware() {", "\nuninstall_agent() {")
    assert cleanup.index('if [ "$UDP2RAW_BIN_OWNED" != 1 ]') < cleanup.index('rm -f "$UDP2RAW_BIN"')
    for line in INSTALLER.splitlines():
        if 'disable --now "$unit"' in line or '"$script" stop' in line:
            assert "|| true" not in line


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


def test_standalone_udp2raw_assets_match_the_downloadable_installer():
    assets = ROOT / "udp2raw_sh/systemd"
    for name, target, permissions in (
        ("udp2raw-systemd", "$LIBEXEC_DIR", "0755"),
        ("udp2raw-server@.service", "$SYSTEMD_DIR", "0644"),
        ("udp2raw-client@.service", "$SYSTEMD_DIR", "0644"),
    ):
        start = f'''write_asset "{target}/{name}" {permissions} <<'EOF'\n'''
        embedded = section(UDP2RAW, start, "\nEOF\n") + "\n"
        assert (assets / name).read_text(encoding="utf-8") == embedded
        assert "eval " not in embedded


def test_new_menu_requires_a_safe_launcher_before_rule_changes():
    for component in ("wrapper", "rc.common"):
        assert UDP2RAW.count(f"# Link42 standalone UDP2RAW {component} v2") == 2
    check = section(UDP2RAW, "\nensure_installed_for_menu() {", "\nmode_file() {")
    assert check.index("check_service_assets") < check.index("managed_service_installed") < check.index("init_configs")
    assert "exit 0" in check.split("n|N)", 1)[1].split(";;", 1)[0]
    install = section(UDP2RAW, "\ninstall_all() {", "\nprint_next_steps() {")
    assert install.index("check_service_assets") < install.index("install_udp2raw_bin")


def test_classic_openwrt_init_exposes_rc_common_actions_and_propagates_stop_failures():
    init = section(UDP2RAW, '''write_asset "$OPENWRT_INIT" 0755 <<'EOF'\n''', "\nEOF\n")
    assert init.startswith("#!/bin/sh /etc/rc.common\n")
    assert "USE_PROCD=" not in init
    assert "start() { all_instances start_one server client; }" in init
    assert "stop() { all_instances stop_one client server; }" in init
    assert '"$operation" "$mode" "$name" || failed=1' in init
    assert 'return "$failed"' in init
    assert "restart() { stop && start; }" in init
    assert 'stop_one "$1" "$2" && start_one "$1" "$2"' in init
    assert 'readlink "/proc/$running_pid/exe"' in init
    assert 'while kill -0 "$running_pid"' in init


def test_udp2raw_logs_never_print_legacy_messages_or_credential_fields():
    for side, end in [("server", "build_client_args"), ("client", "add_or_edit_rule")]:
        wizard = section(UDP2RAW, f"\nbuild_{side}_args() {{", f"\n{end}() {{")
        assert "--log-level 3" in wizard
    wrapper = (ROOT / "udp2raw_sh/systemd/udp2raw-systemd").read_text(encoding="utf-8")
    assert 'set -- --log-level 3 "$@"' in wrapper
    assert "-k) expect=key" in wrapper
    assert "4|5|6) option=3" in wrapper
    assert "--log-level=[4-6]) has_level=1; option=--log-level=3" in wrapper
    logs = section(UDP2RAW, "\n        logs)", "\nedit_raw_file() {")
    assert logs.count("| log_summary") == 2
    assert "logread 2>/dev/null" in logs
    assert 'journalctl -u "$unit" -n 80 --no-pager -o cat 2>/dev/null' in logs
    summary = section(UDP2RAW, "\nlog_summary() {", "\nservice_action_for() {")
    outputs = [line.strip() for line in summary.splitlines() if "print" in line]
    assert len(outputs) == 2
    assert all(line.startswith('printf "') and "$" not in line and "line" not in line for line in outputs)
