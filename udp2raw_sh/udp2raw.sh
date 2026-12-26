#!/bin/sh
set +x +a
set -eu
umask 077

unset LINK42_AGENT_TOKEN key args line token value
BASE_URL=""
BIN_DIR_URL=""
INSTALL_BIN="/usr/local/bin/udp2raw"
LIBEXEC_DIR="/usr/local/libexec"
CONFIG_DIR="/etc/udp2raw"
SYSTEMD_DIR="/etc/systemd/system"
OPENWRT_INIT="/etc/init.d/udp2raw"

die() {
    echo "错误：$*" >&2
    exit 1
}

configure_download_urls() {
  controller_url="${LINK42_SERVER_URL:-}"
  controller_url="${controller_url%/}"
  case "$controller_url" in
    *[[:cntrl:]]*|*' '*) die "invalid controller URL" ;;
  esac
  scheme="$(printf '%s' "${controller_url%%:*}" | tr '[:upper:]' '[:lower:]')"
  controller_url="$scheme:${controller_url#*:}"
  case "$controller_url" in
    http://*) authority="${controller_url#http://}" ;;
    https://*) authority="${controller_url#https://}" ;;
    *) die "LINK42_SERVER_URL must be an absolute HTTP(S) URL" ;;
  esac
  # Accept host names, IPv4 and bracketed IPv6, including IPv4-mapped IPv6.
  # URL userinfo, paths and curl's glob syntax must never reach the downloader.
  if ! printf '%s\n' "$authority" | LC_ALL=C awk '
    function ipv4(s, fields, i) {
      if (split(s, fields, "[.]") != 4) return 0
      for (i=1; i<=4; i++)
        if (fields[i] !~ /^[0-9]+$/ || length(fields[i]) > 3 || fields[i]+0 > 255) return 0
      return 1
    }
    function ipv6(s, fields, n, i, groups, compressed) {
      sub(/%[A-Za-z0-9_.-]+$/, "", s)
      if (s ~ /[^0-9A-Fa-f:.]/ || s !~ /:/ || s ~ /:::/ || s ~ /^:[^:]/ || s ~ /[^:]:$/) return 0
      compressed = sub(/::/, ":_:", s)
      if (s ~ /::/) return 0
      n = split(s, fields, ":")
      for (i=1; i<=n; i++) {
        if (fields[i] == "" || fields[i] == "_") continue
        if (fields[i] ~ /^[0-9A-Fa-f]+$/ && length(fields[i]) <= 4) groups++
        else if (i == n && ipv4(fields[i])) groups += 2
        else return 0
      }
      return compressed ? groups < 8 : groups == 8
    }
    {
      host=$0
      if (match(host, /:[0-9]+$/)) {
        port=substr(host, RSTART+1)+0
        if (port < 1 || port > 65535) exit 1
        host=substr(host, 1, RSTART-1)
      }
      if (host ~ /^\[[0-9A-Za-z_.:%-]+\]$/) {
        if (!ipv6(substr(host, 2, length(host)-2))) exit 1
      } else {
        sub(/[.]$/, "", host)
        if (length(host) > 253 || host !~ /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/ || host ~ /[.][.]/) exit 1
        if (host ~ /^[0-9.]+$/ && host ~ /[.]/ && !ipv4(host)) exit 1
      }
    }
  '; then
    die "invalid HTTP(S) controller host or port"
  fi
  LINK42_SERVER_URL="$controller_url"
  BASE_URL="$controller_url/sh"
  BIN_DIR_URL="$BASE_URL/udp2raw_bin"
}

info() {
    echo "==> $*"
}

need_root() {
    [ "$(id -u)" -eq 0 ] || die "请使用 root 用户运行"
}

have_cmd() {
    command -v "$1" >/dev/null 2>&1
}

download() (
    dl_url="$1"; dl_output="$2"; dl_limit="${3:-33554432}"
    # Bound writes even when using BusyBox wget (which has no --max-filesize).
    ulimit -f "$(((dl_limit + 1023) / 1024))" || die "无法设置下载大小限制"
    if have_cmd curl; then
        curl -q -fsSL --max-redirs 0 --globoff --retry 2 --retry-max-time 300 \
            --connect-timeout 10 --max-time 300 --max-filesize "$dl_limit" \
            "$dl_url" -o "$dl_output" || die "下载失败：$dl_url"
    elif have_cmd wget; then
        wget --max-redirect=0 -t 3 -T 30 -qO "$dl_output" "$dl_url" ||
            die "下载失败，请使用 curl 或支持 --max-redirect 的 wget"
    else
        die "需要安装 curl 或 wget"
    fi
    [ -s "$dl_output" ] || die "下载文件为空"
    [ "$(wc -c < "$dl_output")" -le "$dl_limit" ] || die "下载文件超过大小限制"
)

check_target() (
    path="$1"
    case "$path" in /*) ;; *) die "安装路径必须是绝对路径" ;; esac
    [ ! -e "$path" ] || [ -f "$path" ] || die "目标不是普通文件"
    owner="$(id -u)"
    while [ -n "$path" ] && [ "$path" != / ]; do
        [ ! -L "$path" ] || die "安装路径不能包含符号链接"
        if [ -e "$path" ] && [ "$path" != /tmp ] && [ "$path" != /var/tmp ]; then
            metadata="$(LC_ALL=C ls -ldn "$path")" || die "无法检查安装路径的权限"
            printf '%s\n' "$metadata" | awk -v owner="$owner" '
                NR == 1 {
                    if ($3 != owner && $3 != 0) exit 1
                    if (substr($1, 6, 1) == "w" || substr($1, 9, 1) == "w") exit 1
                    if (substr($1, 1, 1) == "-" && $2 != 1) exit 1
                    ok=1
                }
                END { if (!ok) exit 1 }
            ' || die "安装文件或目录的所有者、权限或硬链接不安全"
        fi
        path="${path%/*}"
    done
)

write_asset() (
    dst="$1"; dst_dir="${1%/*}"
    check_target "$dst"
    (umask 022; mkdir -p "$dst_dir")
    staged="$(mktemp "$dst_dir/.udp2raw.XXXXXX")"
    trap 'rm -f "$staged"' EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    if [ "$#" -eq 3 ]; then cat < "$3" > "$staged"; else cat > "$staged"; fi
    chmod "$2" "$staged"
    mv -f "$staged" "$dst"
)

copy_executable() {
    write_asset "$2" 0755 < "$1"
}

cpu_has_aes() {
    [ -r /proc/cpuinfo ] && grep -qi ' aes ' /proc/cpuinfo
}

machine_endian() {
    if have_cmd lscpu && lscpu 2>/dev/null | grep -qi 'little endian'; then
        echo le
        return
    fi

    case "$(printf '\001\000' | od -An -tu2 2>/dev/null | tr -d ' ')" in
        1) echo le ;;
        256) echo be ;;
        *) die "无法识别字节序，请手动指定 UDP2RAW_BIN" ;;
    esac
}

detect_udp2raw_bin() {
    if [ -n "${UDP2RAW_BIN:-}" ]; then
        echo "$UDP2RAW_BIN"
        return
    fi

    arch="$(uname -m)"
    case "$arch" in
        x86_64|amd64)
            if cpu_has_aes; then echo udp2raw_amd64_hw_aes; else echo udp2raw_amd64; fi
            ;;
        i386|i486|i586|i686)
            if cpu_has_aes; then echo udp2raw_x86_asm_aes; else echo udp2raw_x86; fi
            ;;
        armv5*|armv6*|armv7*|armhf|arm)
            echo udp2raw_arm
            ;;
        aarch64|arm64)
            echo udp2raw_arm
            ;;
        mips*|MIPS*)
            endian="$(machine_endian)"
            if [ "$endian" = le ]; then echo udp2raw_mips24kc_le; else echo udp2raw_mips24kc_be; fi
            ;;
        *)
            die "暂不支持架构 '$arch'，请手动指定 UDP2RAW_BIN，例如 UDP2RAW_BIN=udp2raw_amd64"
            ;;
    esac
}

is_openwrt() {
    [ -r /etc/openwrt_release ] || { [ -x /sbin/procd ] && [ -x /etc/rc.common ]; }
}

service_backend() {
    if is_openwrt; then
        echo openwrt
    elif have_cmd systemctl; then
        echo systemd
    else
        echo none
    fi
}

install_udp2raw_bin() {
    configure_download_urls
    bin_name="$(detect_udp2raw_bin)"
    case "$bin_name" in
        udp2raw_amd64|udp2raw_amd64_hw_aes|udp2raw_x86|udp2raw_x86_asm_aes|udp2raw_arm|udp2raw_arm_asm_aes|udp2raw_mips24kc_le|udp2raw_mips24kc_le_asm_aes|udp2raw_mips24kc_be|udp2raw_mips24kc_be_asm_aes) ;;
        *) die "不支持的 UDP2RAW 二进制名称" ;;
    esac
    download_tmp="$(mktemp -d)"
    trap 'rm -rf "$download_tmp"' EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    command -v sha256sum >/dev/null 2>&1 || die "需要 sha256sum 校验下载资源"
    info "下载并校验 $bin_name"
    download "$BIN_DIR_URL/$bin_name" "$download_tmp/binary"
    download "$BIN_DIR_URL/$bin_name.sha256" "$download_tmp/checksum" 4096
    expected="$(awk 'NR == 1 {print $1}' "$download_tmp/checksum" | tr 'A-F' 'a-f')"
    case "$expected" in ''|*[!0-9a-f]*) die "无效的 SHA256 校验文件" ;; esac
    [ "${#expected}" -eq 64 ] || die "无效的 SHA256 校验文件"
    actual="$(sha256sum "$download_tmp/binary" | awk '{print $1}')"
    [ "$actual" = "$expected" ] || die "UDP2RAW SHA256 校验失败，保留原程序"
    info "覆盖安装 $INSTALL_BIN"
    copy_executable "$download_tmp/binary" "$INSTALL_BIN"
    rm -rf "$download_tmp"
    trap - EXIT HUP INT TERM
}

install_wrapper() {
    info "覆盖安装 $LIBEXEC_DIR/udp2raw-systemd"
    write_asset "$LIBEXEC_DIR/udp2raw-systemd" 0755 <<'EOF'
#!/bin/sh
# Link42 standalone UDP2RAW wrapper v2
set +x +a
set -eu
umask 077
unset LINK42_AGENT_TOKEN line words word option

usage() {
    echo "用法：$0 server|client 实例名" >&2
    exit 2
}

validate_only=0
if [ "${1:-}" = --check ]; then validate_only=1; shift; fi
[ "$#" -eq 2 ] || usage

mode="$1"
instance="$2"
case "$instance" in ''|*[!A-Za-z0-9_.:-]*) usage ;; esac

case "$mode" in
    server|client) ;;
    *) usage ;;
esac

config="/etc/udp2raw/$mode"

if [ ! -f "$config" ] || [ -L "$config" ] || [ -L /etc/udp2raw ]; then
    echo "udp2raw：配置文件不存在或不可读：$config" >&2
    exit 1
fi

line=$(
    LC_ALL=C awk -v name="$instance" '
        /^[[:space:]]*($|#)/ { next }
        {
            key = $1
            sub(/=$/, "", key)
            if ("=" key == "=" name) {
                sub(/^[[:space:]]*[^[:space:]=]+[[:space:]]*=?[[:space:]]*/, "")
                print
                found = 1
                exit
            }
        }
        END {
            if (!found) exit 1
        }
    ' "$config"
) || {
    echo "udp2raw：实例 '$instance' 不存在于 $config" >&2
    exit 1
}

if [ -z "$line" ]; then
    echo "udp2raw：实例 '$instance' 的参数为空" >&2
    exit 1
fi

# Read the established single/double-quote argument format as data. No
# variable expansion, command substitution, redirection or pathname expansion.
words="$(printf '%s\n' "$line" | LC_ALL=C awk '
    function emit() { if (started) print ":" word; started=0; word="" }
    {
        single=sprintf("%c", 39)
        for (i=1; i<=length($0); i++) {
            c=substr($0,i,1)
            if (c=="\\" && quote!=single) {
                if (++i > length($0)) exit 1
                c=substr($0,i,1)
                if (quote=="\"" && c !~ /[\\$"`]/) word=word "\\"
                word=word c; started=1
            } else if (quote!="") {
                if (c==quote) quote=""
                else word=word c
            } else if (c=="\"" || c==single) {
                quote=c; started=1
            } else if (c ~ /[[:space:]]/) {
                emit()
            } else {
                word=word c; started=1
            }
        }
        if (quote!="") exit 1
        emit()
    }
')" || { echo "udp2raw：参数引号或转义不完整" >&2; exit 1; }
[ -n "$words" ] || exit 1
set --
while IFS= read -r word; do
    set -- "$@" "${word#:}"
done <<WORDS
$words
WORDS
# Older rules have no log level. udp2raw's info output can contain the
# complete command line. Clamp old verbose settings without rewriting files.
expect=option
has_level=0
for option do
    # The loop iterates over the original positional arguments. Rotate each
    # argument once to keep quotes, empty words and passwords intact.
    shift
    case "$expect" in
        key) expect=option ;;
        level)
            case "$option" in
                0|1|2|3) ;;
                4|5|6) option=3 ;;
                *) echo 'udp2raw：日志等级无效' >&2; exit 1 ;;
            esac
            expect=option
            ;;
        option)
            case "$option" in
                -k) expect=key ;;
                --log-level) has_level=1; expect=level ;;
                --log-level=[0-3]) has_level=1 ;;
                --log-level=[4-6]) has_level=1; option=--log-level=3 ;;
                --log-level=*) echo 'udp2raw：日志等级无效' >&2; exit 1 ;;
            esac
            ;;
    esac
    set -- "$@" "$option"
done
[ "$expect" = option ] || { echo 'udp2raw：参数缺少值' >&2; exit 1; }
[ "$has_level" = 1 ] || set -- --log-level 3 "$@"
[ "$validate_only" = 0 ] || exit 0
exec /usr/local/bin/udp2raw "$@"
EOF
}

install_units() {
    info "覆盖安装 systemd 模板服务"

    write_asset "$SYSTEMD_DIR/udp2raw-server@.service" 0644 <<'EOF'
[Unit]
Description=udp2raw server instance %i
Documentation=https://github.com/wangyu-/udp2raw
After=network.target
Wants=network.target

[Service]
Type=simple
ExecStart=/usr/local/libexec/udp2raw-systemd server %i
User=root
Group=root
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
EOF

    write_asset "$SYSTEMD_DIR/udp2raw-client@.service" 0644 <<'EOF'
[Unit]
Description=udp2raw client instance %i
Documentation=https://github.com/wangyu-/udp2raw
After=network.target
Wants=network.target

[Service]
Type=simple
ExecStart=/usr/local/libexec/udp2raw-systemd client %i
User=root
Group=root
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
EOF
}

install_openwrt_init() {
    info "覆盖安装 OpenWrt init 脚本 $OPENWRT_INIT"
    write_asset "$OPENWRT_INIT" 0755 <<'EOF'
#!/bin/sh /etc/rc.common
# Link42 standalone UDP2RAW rc.common v2

START=99
STOP=10

BIN="/usr/local/bin/udp2raw"
WRAPPER="/usr/local/libexec/udp2raw-systemd"
CONFIG_DIR="/etc/udp2raw"
PID_DIR="/var/run/udp2raw"

EXTRA_COMMANDS="start_instance stop_instance restart_instance status_instance"
EXTRA_HELP="        start_instance <server|client> <name>   Start one udp2raw rule
        stop_instance <server|client> <name>    Stop one udp2raw rule
        restart_instance <server|client> <name> Restart one udp2raw rule
        status_instance <server|client> <name>  Show one udp2raw rule status"

pid_file() {
    case "$1" in server|client) ;; *) return 1 ;; esac
    case "$2" in ''|*[!A-Za-z0-9_.:-]*) return 1 ;; esac
    printf '%s\n' "$PID_DIR/udp2raw-$1-$2.pid"
}

# This is a classic rc.common service. start-stop-daemon backgrounds the
# wrapper which execs BIN, so matching a running process by WRAPPER is wrong.
read_instance_pid() {
    [ ! -L "$PID_DIR" ] && [ ! -L "$1" ] || return 1
    [ -e "$1" ] || return 0
    [ -f "$1" ] || return 1
    running_pid="$(cat "$1")" || return 1
    case "$running_pid" in ''|0*|1|*[!0-9]*) return 1 ;; esac
    if ! kill -0 "$running_pid" 2>/dev/null; then
        running_pid=""
        return 0
    fi
    executable="$(readlink "/proc/$running_pid/exe")" || return 1
    case "$executable" in "$BIN"|"$BIN (deleted)") ;; *) return 1 ;; esac
}

start_one() {
    mode="$1"
    name="$2"
    pid="$(pid_file "$mode" "$name")" || return 1
    [ -x "$BIN" ] || { echo "udp2raw: binary not executable: $BIN" >&2; return 1; }
    "$WRAPPER" --check "$mode" "$name" || return 1
    running_pid=""
    read_instance_pid "$pid" || return 1
    [ -z "$running_pid" ] || return 0
    mkdir -p "$PID_DIR" || return 1
    chmod 0700 "$PID_DIR" || return 1
    rm -f "$pid" || return 1
    start-stop-daemon -S -q -b -m -p "$pid" -x "$WRAPPER" -- "$mode" "$name"
}

stop_one() {
    mode="$1"
    name="$2"
    pid="$(pid_file "$mode" "$name")" || return 1
    running_pid=""
    read_instance_pid "$pid" || return 1
    if [ -n "$running_pid" ]; then
        # The executable may already have been atomically updated on disk.
        # Wait for the old process to release its sockets before a restart.
        if [ "$executable" = "$BIN" ]; then
            start-stop-daemon -K -q -p "$pid" -x "$BIN" || return 1
        else
            kill -TERM "$running_pid" || return 1
        fi
        attempts=0
        while kill -0 "$running_pid" 2>/dev/null; do
            [ "$attempts" -lt 5 ] || return 1
            sleep 1
            attempts=$((attempts + 1))
        done
    fi
    rm -f "$pid"
}

status_one() {
    mode="$1"
    name="$2"
    pid="$(pid_file "$mode" "$name")" || return 1
    running_pid=""
    read_instance_pid "$pid" || return 1
    if [ -n "$running_pid" ]; then
        echo "running: udp2raw-$mode@$name pid $running_pid"
    else
        echo "stopped: udp2raw-$mode@$name"
        return 1
    fi
}

each_rule() {
    mode="$1"
    config="$CONFIG_DIR/$mode"
    [ ! -L "$CONFIG_DIR" ] && [ ! -L "$config" ] || return 1
    [ -e "$config" ] || return 0
    [ -f "$config" ] && [ -r "$config" ] || return 1
    awk '
        /^[[:space:]]*($|#)/ { next }
        {
            key = $1
            sub(/=$/, "", key)
            if (key ~ /^[A-Za-z0-9_.:-]+$/) print key
        }
    ' "$config"
}

all_instances() {
    operation="$1"
    shift
    failed=0
    for mode do
        names="$(each_rule "$mode")" || { failed=1; continue; }
        for name in $names; do
            "$operation" "$mode" "$name" || failed=1
        done
    done
    return "$failed"
}

start() { all_instances start_one server client; }
stop() { all_instances stop_one client server; }
restart() { stop && start; }
status() { all_instances status_one server client; }

start_instance() {
    [ "$#" -eq 2 ] || {
        echo "usage: $0 start_instance <server|client> <name>" >&2
        return 2
    }
    start_one "$1" "$2"
}

stop_instance() {
    [ "$#" -eq 2 ] || {
        echo "usage: $0 stop_instance <server|client> <name>" >&2
        return 2
    }
    stop_one "$1" "$2"
}

restart_instance() {
    [ "$#" -eq 2 ] || {
        echo "usage: $0 restart_instance <server|client> <name>" >&2
        return 2
    }
    stop_one "$1" "$2" && start_one "$1" "$2"
}

status_instance() {
    [ "$#" -eq 2 ] || {
        echo "usage: $0 status_instance <server|client> <name>" >&2
        return 2
    }
    status_one "$1" "$2"
}
EOF
}

init_configs() {
    info "初始化 $CONFIG_DIR"
    check_target "$CONFIG_DIR/server"
    check_target "$CONFIG_DIR/client"
    mkdir -p "$CONFIG_DIR"
    chmod 0700 "$CONFIG_DIR"

    refresh_config_file server
    refresh_config_file client
}

refresh_config_file() {
    mode="$1"
    file="$CONFIG_DIR/$mode"
    if [ -f "$file" ]; then
        # Preserve administrator comments and mode-independent literal text.
        write_asset "$file" 0600 "$file"
        return 0
    fi
    write_asset "$file" 0600 <<'EOF'
# 每行写一条规则，依次填写名称和 udp2raw 参数。
# 参数支持单引号、双引号和反斜线转义。变量与命令按字面量处理。
EOF
}

reload_systemd() {
    if [ "$(service_backend)" = openwrt ]; then
        return
    elif have_cmd systemctl; then
        info "重新加载 systemd"
        systemctl daemon-reload
    else
        info "未找到 systemctl，跳过 daemon-reload"
    fi
}

managed_service_installed() {
    # The menu is downloaded anew, while the launcher survives upgrades.
    # Do not feed new rules to a legacy launcher that interprets shell code.
    [ -x "$INSTALL_BIN" ] || return 1
    [ -x "$LIBEXEC_DIR/udp2raw-systemd" ] || return 1
    grep -Fxq '# Link42 standalone UDP2RAW wrapper v2' "$LIBEXEC_DIR/udp2raw-systemd" || return 1
    case "$(service_backend)" in
        openwrt)
            [ -x "$OPENWRT_INIT" ] && grep -Fxq '# Link42 standalone UDP2RAW rc.common v2' "$OPENWRT_INIT" ;;
        systemd)
            [ -f "$SYSTEMD_DIR/udp2raw-server@.service" ] && [ -f "$SYSTEMD_DIR/udp2raw-client@.service" ] ;;
        *) return 1 ;;
    esac
}

check_service_assets() (
    check_target "$INSTALL_BIN"
    wrapper="$LIBEXEC_DIR/udp2raw-systemd"
    check_target "$wrapper"
    if [ -f "$wrapper" ] && ! grep -Fxq "config=\"/etc/udp2raw/\$mode\"" "$wrapper"; then
        die "已有启动器不属于本安装，保留原文件"
    fi
    case "$1" in
        openwrt)
            check_target "$OPENWRT_INIT"
            if [ -f "$OPENWRT_INIT" ] && ! grep -Fxq 'CONFIG_DIR="/etc/udp2raw"' "$OPENWRT_INIT"; then
                die "已有 OpenWrt 服务使用其他配置，保留原文件"
            fi
            ;;
        systemd)
            for mode in server client; do
                unit="$SYSTEMD_DIR/udp2raw-$mode@.service"
                check_target "$unit"
                if [ -f "$unit" ] && ! grep -Fxq "ExecStart=$wrapper $mode %i" "$unit"; then
                    die "已有 systemd 模板使用其他启动器，保留原文件"
                fi
            done
            ;;
    esac
)

install_all() {
    need_root
    backend="$(service_backend)"
    [ "$backend" != none ] || die "未检测到支持的服务管理器：需要 systemd 或 OpenWrt procd/rc.common"
    check_service_assets "$backend"
    check_target "$CONFIG_DIR/server"
    check_target "$CONFIG_DIR/client"
    check_target /usr/local/bin/udp2raw-menu
    if [ -f /usr/local/bin/udp2raw-menu ] && ! grep -Fq '/sh/udp2raw.sh' /usr/local/bin/udp2raw-menu; then
        die "菜单命令已被其他程序占用，保留原文件"
    fi
    install_udp2raw_bin
    install_wrapper
    case "$backend" in
        openwrt) install_openwrt_init ;;
        systemd) install_units ;;
    esac
    init_configs
    install_menu_command
    reload_systemd
}

print_next_steps() {
    cat <<EOF

安装完成。

进入管理菜单：
  udp2raw-menu
  sh $0 menu

配置文件位置：
  $CONFIG_DIR/server
  $CONFIG_DIR/client
EOF
}

pause() {
    printf '\n按 Enter 返回菜单... '
    read -r _ans || true
}

clear_screen() {
    if have_cmd clear; then clear >/dev/null 2>&1 || true; fi
}

ensure_installed_for_menu() {
    check_service_assets "$(service_backend)"
    if ! managed_service_installed; then
        echo "udp2raw 服务文件缺失或版本过旧。更新会保留规则，运行中的实例需重启才能应用新启动器。"
        printf "现在安装/覆盖安装？[Y/n]: "
        read -r ans || ans=n
        case "$ans" in
            n|N) echo "已取消，未启动旧版服务。"; exit 0 ;;
            *) install_all ;;
        esac
    else
        init_configs >/dev/null
    fi
}

mode_file() {
    case "$1" in
        server|client) echo "$CONFIG_DIR/$1" ;;
        *) return 1 ;;
    esac
}

unit_name() {
    mode="$1"
    name="$2"
    printf 'udp2raw-%s@%s' "$mode" "$name"
}

valid_name() {
    case "$1" in
        ''|*[!A-Za-z0-9_.:-]*)
            return 1
            ;;
        *)
            return 0
            ;;
    esac
}

valid_port() {
    case "$1" in
        ''|*[!0-9]*)
            return 1
            ;;
    esac
    [ "$1" -ge 1 ] 2>/dev/null && [ "$1" -le 65535 ] 2>/dev/null
}

shell_quote() {
    printf "'%s'" "$(printf "%s" "$1" | sed "s/'/'\\\\''/g")"
}

prompt_required() {
    text="$1"
    value=""
    while [ -z "$value" ]; do
        printf "%s: " "$text" >&2
        IFS= read -r value || return 1
    done
    printf '%s\n' "$value"
}

prompt_secret() (
    if [ -t 0 ]; then
        tty_mode="$(stty -g)" || return 1
        trap 'stty "$tty_mode"; printf "\n" >&2' EXIT
        trap 'exit 129' HUP
        trap 'exit 130' INT
        trap 'exit 143' TERM
        stty -echo || return 1
    fi
    prompt_required "$1"
)

prompt_default() {
    text="$1"
    default="$2"
    printf "%s [%s]: " "$text" "$default" >&2
    IFS= read -r value || value=""
    if [ -z "$value" ]; then
        printf '%s\n' "$default"
    else
        printf '%s\n' "$value"
    fi
}

prompt_port() {
    text="$1"
    default="${2:-}"
    while :; do
        if [ -n "$default" ]; then
            value="$(prompt_default "$text" "$default")"
        else
            value="$(prompt_required "$text")" || return 1
        fi
        if valid_port "$value"; then
            printf '%s\n' "$value"
            return
        fi
        echo "端口必须是 1-65535 的数字。" >&2
    done
}

read_mode() {
    printf "类型：1) server  2) client [1/2]: " >&2
    read -r mode
    case "$mode" in
        1|s|server|服务端) echo server ;;
        2|c|client|客户端) echo client ;;
        *) echo "类型无效" >&2; return 1 ;;
    esac
}

rule_exists() {
    mode="$1"
    name="$2"
    file="$(mode_file "$mode")"
    awk -v name="$name" '
        /^[[:space:]]*($|#)/ { next }
        {
            key = $1
            sub(/=$/, "", key)
            if ("=" key == "=" name) found = 1
        }
        END { exit found ? 0 : 1 }
    ' "$file"
}

update_rule() (
    action="$1"
    name="$3"
    valid_name "$name" || die "名称无效"
    file="$(mode_file "$2")" || die "类型无效"
    check_target "$file"
    tmp="$(mktemp "$CONFIG_DIR/.udp2raw.XXXXXX")"
    trap 'rm -f "$tmp"' EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    # Pass the literal line over stdin. awk -v decodes backslash escapes and
    # places secrets in the process arguments.
    printf '%s\n' "${4:-}" | awk -v name="$name" -v action="$action" '
        NR == 1 { args = $0; next }
        /^[[:space:]]*($|#)/ { print; next }
        {
            key = $1
            sub(/=$/, "", key)
            if ("=" key != "=" name) print
            else if (action == "set" && !written) {
                print name " " args
                written = 1
            }
        }
        END { if (action == "set" && !written) print name " " args }
    ' - "$file" > "$tmp" || die "写入规则失败"
    chmod 0600 "$tmp"
    mv -f "$tmp" "$file"
)

set_rule() {
    update_rule set "$1" "$2" "$3"
}

delete_rule_line() {
    update_rule delete "$1" "$2"
}

other_rules_exist() {
    deleting_mode="$1"
    deleting_name="$2"
    for other_mode in server client; do
        other_file="$(mode_file "$other_mode")"
        awk -v candidate_mode="$other_mode" -v deleting_mode="$deleting_mode" -v deleting_name="$deleting_name" '
            /^[[:space:]]*($|#)/ { next }
            {
                key = $1
                sub(/=$/, "", key)
                if (!(candidate_mode == deleting_mode && "=" key == "=" deleting_name)) found = 1
            }
            END { exit found ? 0 : 1 }
        ' "$other_file" && return 0
    done
    return 1
}

disable_deleted_rule_autostart() {
    mode="$1"
    name="$2"
    case "$(service_backend)" in
        openwrt)
            if other_rules_exist "$mode" "$name"; then
                echo "仍有其他规则，保留 OpenWrt 开机自启。"
            else
                echo "没有其他规则，取消开机自启..."
                service_action_for "$mode" "$name" disable || true
            fi
            ;;
        *)
            echo "取消开机自启..."
            service_action_for "$mode" "$name" disable || true
            ;;
    esac
}

list_rules() {
    clear_screen
    echo "udp2raw 规则列表"
    echo
    for mode in server client; do
        file="$(mode_file "$mode")"
        if [ "$mode" = server ]; then title="服务端"; else title="客户端"; fi
        echo "[$title] $file"
        awk '
            /^[[:space:]]*($|#)/ { next }
            {
                key = $1
                sub(/=$/, "", key)
                if (key ~ /^[A-Za-z0-9_.:-]+$/) printf "  %s\n", key
            }
        ' "$file"
        echo
    done
}

write_rule_index() {
    index_output="$1"
    index_source_tmp="$(mktemp)"
    : > "$index_source_tmp"

    for mode in server client; do
        file="$(mode_file "$mode")"
        awk -v mode="$mode" '
            /^[[:space:]]*($|#)/ { next }
            {
                key = $1
                sub(/=$/, "", key)
                if (key ~ /^[A-Za-z0-9_.:-]+$/) print mode "\t" key
            }
        ' "$file" >> "$index_source_tmp"
    done

    awk -F '\t' '{ print NR "\t" $0 }' "$index_source_tmp" > "$index_output"
    rm -f "$index_source_tmp"
}

select_rule() {
    select_index_tmp="$(mktemp)"
    write_rule_index "$select_index_tmp"

    if [ ! -s "$select_index_tmp" ]; then
        rm -f "$select_index_tmp"
        echo "当前没有规则，请先创建规则。" >&2
        return 1
    fi

    echo "请选择要管理的规则：" >&2
    awk -F '\t' '
        {
            title = ($2 == "server") ? "服务端" : "客户端"
            printf "  %2d) %-6s %s\n", $1, title, $3
        }
    ' "$select_index_tmp" >&2
    printf "输入编号（直接回车取消）: " >&2
    read -r choice || {
        rm -f "$select_index_tmp"
        return 1
    }

    case "$choice" in
        '') rm -f "$select_index_tmp"; echo "已取消。" >&2; return 1 ;;
        *[!0-9]*)
            rm -f "$select_index_tmp"
            echo "编号无效。" >&2
            return 1
            ;;
    esac

    selected="$(awk -F '\t' -v choice="$choice" '$1 == choice { print $2 " " $3; found = 1 } END { exit found ? 0 : 1 }' "$select_index_tmp")" || {
        rm -f "$select_index_tmp"
        echo "编号不存在。" >&2
        return 1
    }
    rm -f "$select_index_tmp"
    echo "$selected"
}

enable_and_start_rule() {
    mode="$1"
    name="$2"

    echo "设置开机自启..."
    service_action_for "$mode" "$name" enable || return 1

    if rule_is_active "$mode" "$name"; then
        echo "规则已在运行，正在重启使配置生效..."
        restart_rule_service "$mode" "$name"
    else
        echo "正在启动规则..."
        service_action_for "$mode" "$name" start
    fi
}

validate_rule_options() {
    printf '%s\n' "$1" | LC_ALL=C grep -Eq '^(\[[a-zA-Z0-9_.:%-]+\]|[a-zA-Z0-9_.:%-]+)$' || die "主机地址格式无效"
    case "$2" in faketcp|udp|icmp) ;; *) die "raw-mode 必须是 faketcp、udp 或 icmp" ;; esac
    case "$3" in aes128cbc|xor|none) ;; *) die "cipher-mode 必须是 aes128cbc、xor 或 none" ;; esac
}

udp_endpoint_host() (
    case "$1" in
        \[*\]) host="$1" ;;
        *:*) host="[$1]" ;;
        *) host="$1" ;;
    esac
    LINK42_SERVER_URL="http://$host" configure_download_urls
    printf '%s' "$host"
)

build_server_args() {
    listen_port="$(prompt_port "监听 TCP 端口")"
    target_host="$(prompt_default "目标 UDP 地址" "127.0.0.1")"
    target_port="$(prompt_port "目标 UDP 端口")"
    key="$(prompt_secret "密码/密钥")" || return 1
    case "$key" in *[[:cntrl:]]*) die "密码不能包含控制字符" ;; esac
    raw_mode="$(prompt_default "raw-mode" "faketcp")"
    cipher_mode="$(prompt_default "cipher-mode" "xor")"
    printf "自动添加 iptables 规则 -a？[Y/n]: " >&2
    read -r auto_rule || auto_rule=y

    validate_rule_options "$target_host" "$raw_mode" "$cipher_mode"
    target_host="$(udp_endpoint_host "$target_host")" || return 1
    args="-s $(shell_quote "-l0.0.0.0:$listen_port") $(shell_quote "-r$target_host:$target_port") -k $(shell_quote "$key") --raw-mode $(shell_quote "$raw_mode") --cipher-mode $(shell_quote "$cipher_mode") --log-level 3"
    case "$auto_rule" in
        n|N) ;;
        *) args="$args -a" ;;
    esac
    printf '%s\n' "$args"
}

build_client_args() {
    local_port="$(prompt_port "本地 UDP 端口")"
    remote_host="$(prompt_required "远程 server 地址")"
    remote_port="$(prompt_port "远程 server TCP 端口")"
    key="$(prompt_secret "密码/密钥")" || return 1
    case "$key" in *[[:cntrl:]]*) die "密码不能包含控制字符" ;; esac
    raw_mode="$(prompt_default "raw-mode" "faketcp")"
    cipher_mode="$(prompt_default "cipher-mode" "xor")"
    printf "自动添加 iptables 规则 -a？[Y/n]: " >&2
    read -r auto_rule || auto_rule=y

    validate_rule_options "$remote_host" "$raw_mode" "$cipher_mode"
    remote_host="$(udp_endpoint_host "$remote_host")" || return 1
    args="-c $(shell_quote "-l127.0.0.1:$local_port") $(shell_quote "-r$remote_host:$remote_port") -k $(shell_quote "$key") --raw-mode $(shell_quote "$raw_mode") --cipher-mode $(shell_quote "$cipher_mode") --log-level 3"
    case "$auto_rule" in
        n|N) ;;
        *) args="$args -a" ;;
    esac
    printf '%s\n' "$args"
}

add_or_edit_rule() {
    mode="$(read_mode)" || return
    printf "规则名称（例如 homelab）: "
    read -r name
    valid_name "$name" || {
        echo "名称无效。只能使用字母、数字、点、下划线、冒号或横线。"
        return
    }

    if rule_exists "$mode" "$name"; then
        printf '当前规则：%s（参数已隐藏）\n' "$name"
        printf "覆盖这条规则？[Y/n]: "
        read -r ans || ans=y
        case "$ans" in
            n|N) echo "已取消。"; return ;;
        esac
    fi

    echo
    if [ "$mode" = server ]; then
        echo "创建服务端规则：对外监听 TCP，转发到本机/内网 UDP 服务。"
        args="$(build_server_args)" || return 0
    else
        echo "创建客户端规则：本地监听 UDP，连接远程 udp2raw server。"
        args="$(build_client_args)" || return 0
    fi

    set_rule "$mode" "$name" "$args"
    echo
    printf '已保存：%s\n' "$name"
    enable_and_start_rule "$mode" "$name"
}

add_raw_rule() {
    mode="$(read_mode)" || return
    printf "规则名称: "
    read -r name
    valid_name "$name" || {
        echo "名称无效。"
        return
    }
    args="$(prompt_secret "完整 udp2raw 参数（不含规则名称）")" || return 1
    [ -n "$args" ] || {
        echo "参数为空，已取消。"
        return
    }
    set_rule "$mode" "$name" "$args"
    printf '已保存：%s\n' "$name"
    enable_and_start_rule "$mode" "$name"
}

delete_rule() {
    selection="$(select_rule)" || return
    mode="${selection%% *}"
    name="${selection#* }"
    valid_name "$name" || return 1

    unit="$(unit_name "$mode" "$name")"
    if rule_is_active "$mode" "$name"; then
        printf '%s 正在运行。删除前停止它？[Y/n]: ' "$unit"
        read -r ans || ans=y
        case "$ans" in
            n|N) echo "已取消。"; return ;;
            *) service_action_for "$mode" "$name" stop ;;
        esac
    fi

    printf "确认删除 %s 规则 '%s'？[y/N]: " "$mode" "$name"
    read -r confirm || confirm=n
    case "$confirm" in
        y|Y)
            disable_deleted_rule_autostart "$mode" "$name"
            delete_rule_line "$mode" "$name"
            echo "已删除。"
            ;;
        *) echo "已取消。" ;;
    esac
}

show_status() {
    mode="$1"
    name="$2"
    unit="$(unit_name "$mode" "$name")"
    case "$(service_backend)" in
        openwrt)
            "$OPENWRT_INIT" status_instance "$mode" "$name" || true
            ;;
        systemd)
            systemctl show "$unit" --no-pager --property=ActiveState,SubState,MainPID,Result || true
            ;;
        *)
            echo "未检测到支持的服务管理器"
            ;;
    esac
}

rule_is_active() {
    mode="$1"
    name="$2"
    case "$(service_backend)" in
        openwrt) "$OPENWRT_INIT" status_instance "$mode" "$name" >/dev/null 2>&1 ;;
        systemd) systemctl is-active --quiet "$(unit_name "$mode" "$name")" ;;
        *) return 1 ;;
    esac
}

restart_rule_service() {
    mode="$1"
    name="$2"
    case "$(service_backend)" in
        openwrt) "$OPENWRT_INIT" restart_instance "$mode" "$name" ;;
        systemd) systemctl restart "$(unit_name "$mode" "$name")" ;;
        *) echo "未检测到支持的服务管理器"; return 1 ;;
    esac
}

service_action() {
    action="$1"
    selection="$(select_rule)" || return
    mode="${selection%% *}"
    name="${selection#* }"
    valid_name "$name" || return 1

    service_action_for "$mode" "$name" "$action"
}

# Older udp2raw versions log complete arguments, sometimes on multiple
# lines. Only emit fixed descriptions and counts, never any input text.
log_summary() {
    LC_ALL=C awk '
        {
            line=tolower($0)
            if (line ~ /(fatal|error|failed|failure)/) errors++
            else if (line ~ /warn/) warnings++
            else if (line ~ /(stopped|stopping|exited|terminated)/) stops++
            else if (line ~ /(started|starting|listening)/) starts++
            else if (line ~ /(connected|connection|handshake)/) connections++
            else other++
        }
        END {
            printf "最近 %d 条记录（隐藏原文）\n", NR
            printf "启动 %d，停止 %d，连接 %d，警告 %d，错误 %d，其他 %d\n", starts, stops, connections, warnings, errors, other
        }
    '
}

service_action_for() {
    mode="$1"
    name="$2"
    action="$3"
    unit="$(unit_name "$mode" "$name")"

    case "$action" in
        start)
            case "$(service_backend)" in
                openwrt) "$OPENWRT_INIT" start_instance "$mode" "$name" ;;
                systemd) systemctl start "$unit" ;;
                *) echo "未检测到支持的服务管理器"; return 1 ;;
            esac
            ;;
        stop)
            case "$(service_backend)" in
                openwrt) "$OPENWRT_INIT" stop_instance "$mode" "$name" ;;
                systemd) systemctl stop "$unit" ;;
                *) echo "未检测到支持的服务管理器"; return 1 ;;
            esac
            ;;
        restart)
            restart_rule_service "$mode" "$name"
            ;;
        enable)
            case "$(service_backend)" in
                openwrt) "$OPENWRT_INIT" enable ;;
                systemd) systemctl enable "$unit" ;;
                *) echo "未检测到支持的服务管理器"; return 1 ;;
            esac
            ;;
        disable)
            case "$(service_backend)" in
                openwrt) "$OPENWRT_INIT" disable ;;
                systemd) systemctl disable "$unit" ;;
                *) echo "未检测到支持的服务管理器"; return 1 ;;
            esac
            ;;
        status) show_status "$mode" "$name" ;;
        logs)
            case "$(service_backend)" in
                openwrt)
                    if have_cmd logread; then
                        echo "OpenWrt 系统日志汇总所有 udp2raw 实例。"
                        { logread 2>/dev/null || echo "无法读取系统日志" >&2; } |
                            grep -i udp2raw | tail -n 80 | log_summary
                    else
                        echo "未找到 logread"
                    fi
                    ;;
                systemd)
                    { journalctl -u "$unit" -n 80 --no-pager -o cat 2>/dev/null ||
                        echo "无法读取服务日志" >&2; } | log_summary
                    ;;
                *)
                    echo "未检测到支持的服务管理器"
                    ;;
            esac
            ;;
    esac
}

edit_raw_file() {
    mode="$(read_mode)" || return
    file="$(mode_file "$mode")"
    editor="${EDITOR:-}"
    if [ -z "$editor" ]; then
        if have_cmd nano; then editor="nano"
        elif have_cmd vi; then editor="vi"
        else die "未找到编辑器，请设置 EDITOR=/path/to/editor"
        fi
    fi
    "$editor" "$file"
}

install_menu_command() {
    target="/usr/local/bin/udp2raw-menu"
    info "覆盖安装 $target"
    saved_controller="$(shell_quote "$LINK42_SERVER_URL")"
    {
    cat <<EOF
#!/bin/sh
set -eu
export LINK42_SERVER_URL=$saved_controller
EOF
    cat <<'EOF'
# 保存安装时的主控地址；旧 UDP2RAW_* 下载覆盖变量不再生效。
script_url="$LINK42_SERVER_URL/sh/udp2raw.sh"
tmp_script="$(mktemp)"
trap 'rm -f "$tmp_script"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
if command -v curl >/dev/null 2>&1; then
    (ulimit -f 1024; curl -q -fsSL --max-redirs 0 --globoff --retry 2 --retry-max-time 60 --connect-timeout 10 --max-time 60 --max-filesize 1048576 "$script_url" -o "$tmp_script")
elif command -v wget >/dev/null 2>&1; then
    (ulimit -f 1024; wget --max-redirect=0 -t 3 -T 30 -qO "$tmp_script" "$script_url")
else
    echo "错误：需要安装 curl 或 wget" >&2
    exit 1
fi
[ -s "$tmp_script" ] || exit 1
[ "$(wc -c < "$tmp_script")" -le 1048576 ] || exit 1
sh "$tmp_script" menu "$@"
EOF
    } | write_asset "$target" 0755
}

menu() {
    need_root
    if [ ! -t 0 ] && ( : </dev/tty ) 2>/dev/null; then
        exec </dev/tty
    fi
    ensure_installed_for_menu

    while :; do
        clear_screen
        cat <<EOF
udp2raw 管理菜单

1) 覆盖安装/更新 udp2raw 和服务文件
2) 查看规则
3) 向导式创建/覆盖规则
4) 删除规则
5) 启动规则
6) 停止规则
7) 重启规则
8) 查看服务状态
9) 设置开机自启
10) 取消开机自启
11) 查看日志摘要（隐藏原文）
12) 编辑原始配置文件
13) 高级：直接填写完整参数
0) 退出

EOF
        printf "请选择: "
        read -r choice || exit 0
        case "$choice" in
            1) install_all; print_next_steps; pause ;;
            2) list_rules; pause ;;
            3) add_or_edit_rule; pause ;;
            4) delete_rule; pause ;;
            5) service_action start; pause ;;
            6) service_action stop; pause ;;
            7) service_action restart; pause ;;
            8) service_action status; pause ;;
            9) service_action enable; pause ;;
            10) service_action disable; pause ;;
            11) service_action logs; pause ;;
            12) edit_raw_file; pause ;;
            13) add_raw_rule; pause ;;
            0) exit 0 ;;
            *) echo "选择无效。"; pause ;;
        esac
    done
}

usage() {
    cat <<EOF
用法：
  sh udp2raw.sh              打开中文交互菜单
  sh udp2raw.sh menu         打开中文交互菜单
  sh udp2raw.sh install      仅执行覆盖安装/更新

环境变量：
  UDP2RAW_BIN=udp2raw_amd64
  LINK42_SERVER_URL=http://controller:8000

下载仅使用上述主控地址；旧 UDP2RAW_* URL 覆盖变量已停用。
EOF
}

main() {
    cmd="${1:-menu}"
    case "$cmd" in
        menu) menu ;;
        install)
            install_all
            print_next_steps
            ;;
        help|-h|--help) usage ;;
        *)
            usage
            exit 2
            ;;
    esac
}

main "$@"
