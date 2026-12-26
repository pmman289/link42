"""两个服务后端使用同一 POSIX 参数解析器。配置内容始终作为数据传递。"""

from __future__ import annotations

import shlex

# 同步独立安装包 udp2raw_sh/udp2raw.sh 的兼容格式。冒号保留空参数，便于逐行还原。
_ARGUMENTS = r"""words="$(printf '%s\n' "$line" | LC_ALL=C awk '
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
"""

_LAUNCH = r"""set -eu
case "$instance" in ""|.|..|*[!A-Za-z0-9._:-]*) exit 1 ;; esac
[ -f "$config" ] && [ ! -L "$config" ] || exit 1
line=$(LC_ALL=C awk -v name="$instance" '
    NF && $1 !~ /^#/ {
        key=$1
        sub(/=$/, "", key)
        if ("=" key == "=" name) {
            sub(/^[[:space:]]*[^[:space:]=]+[[:space:]]*=?[[:space:]]*/, "")
            print
            found=1
            exit
        }
    }
    END { if (!found) exit 1 }
' "$config")
""" + _ARGUMENTS + 'exec "$bin" "$@"\n'


def systemd_wrapper(config_dir: str, binary: str) -> str:
    """参数已在生成服务时校验并转义，仅接受 server 和 client 两个配置文件。"""

    return f"""#!/bin/sh
set -eu
mode="$1"
instance="$2"
case "$mode" in server|client) ;; *) exit 1 ;; esac
config_dir={config_dir}
config="$config_dir/$mode"
bin={binary}
""" + _LAUNCH


def procd_command() -> str:
    """通过 procd 的位置参数传值，外层 shell 只展开已知的本地文件名。"""

    command = 'instance="$1"\nconfig="$2"\nbin="$3"\n' + _LAUNCH
    return f'procd_set_param command /bin/sh -c {shlex.quote(command)} -- "$INSTANCE" "$CONFIG" "$UDP2RAW_BIN"'
