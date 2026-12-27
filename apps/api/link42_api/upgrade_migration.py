"""给已有 Ansible 清单生成一次性的旧 Agent 迁移剧本。主控不接收 SSH 凭据。"""

from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
from typing import Any

from fastapi import HTTPException
from sqlalchemy.orm import Session

from .schemas.upgrade_batches import UpgradeMigration, UpgradeSelection
from .upgrade_selection import verify_selection


def _identity_check(label: str, key: str, field: str) -> dict:
    # 匹配安装器识别的原文，grep -q 不把 agent.env 内容传回管理机。安装器还会拒绝重复字段。
    argv = ["grep", "-Fqx"]
    for prefix in ("", "export "):
        for quote in ("'", '"', ""):
            argv.extend(["-e", f"{prefix}{key}={quote}{{{{ link42_target.{field} }}}}{quote}"])
    return {
        "name": f"核对本机{label}",
        "ansible.builtin.command": {"argv": [*argv, "{{ link42_config }}/agent.env"]},
        "changed_when": False, "check_mode": False, "no_log": True,
    }


def _preflight() -> list[dict[str, Any]]:
    return [
        {
            "name": "限制在本次选择的节点内，清单中每个 ID 只能出现一次",
            "ansible.builtin.assert": {
                "that": [
                    "link42_node_id is defined",
                    "('node_' ~ link42_node_id) in link42_targets",
                    "(ansible_play_hosts_all | map('extract', hostvars, 'link42_node_id') "
                    "| map('string') | unique | length) == (ansible_play_hosts_all | length)",
                    "link42_config.startswith('/')", "link42_program.startswith('/')",
                ],
                "fail_msg": "请核对清单中的 link42_node_id、配置目录和程序路径。",
            },
        },
        {
            "name": "检查配置和现有 Agent 文件归属",
            "ansible.builtin.stat": {"path": "{{ item }}", "follow": False, "get_checksum": False, "get_mime": False},
            "loop": ["{{ link42_config }}/agent.env", "{{ link42_program }}"],
            "register": "link42_files",
        },
        {
            "name": "拒绝缺少配置、符号链接、非 root 文件和可被其他用户修改的程序",
            "ansible.builtin.assert": {
                "that": [
                    "item.stat.exists", "item.stat.isreg", "item.stat.uid == 0",
                    "not item.stat.wgrp", "not item.stat.woth",
                    "item.item == link42_program or item.stat.mode in ['0600', '0400']",
                ],
            },
            "loop": "{{ link42_files.results }}",
            "loop_control": {"label": "{{ item.item }}"},
        },
        _identity_check("节点 ID", "LINK42_NODE_ID", "id"),
        _identity_check("主控地址", "LINK42_SERVER_URL", "origin"),
        {
            "name": "确认仍为导出时的旧版本",
            "ansible.builtin.command": {"argv": ["{{ link42_program }}", "--version"]},
            "changed_when": False, "check_mode": False, "register": "link42_version",
            "failed_when": "link42_version.rc != 0 or (link42_version.stdout | trim) != link42_target.version",
        },
    ]


def _install(version: str, digest: str) -> dict:
    path = "{{ link42_tmp.path }}/install.sh"
    return {
        "name": "逐台覆盖安装，沿用节点本地凭据，失败即停止",
        "when": "not ansible_check_mode",
        "block": [
            {
                "name": "创建私有临时目录",
                "ansible.builtin.tempfile": {"state": "directory", "prefix": "link42-upgrade."},
                "register": "link42_tmp",
            },
            {
                "name": "从原主控下载完整安装器，禁止重定向",
                "ansible.builtin.uri": {
                    "url": "{{ link42_target.origin }}/sh/link42-agent.sh", "dest": path,
                    "follow_redirects": "none", "status_code": 200, "timeout": 120,
                    "mode": "0600", "validate_certs": True, "use_netrc": False,
                },
            },
            {
                "name": "读取安装器摘要",
                "ansible.builtin.stat": {"path": path, "checksum_algorithm": "sha256", "get_mime": False},
                "register": "link42_installer",
            },
            {
                "name": "只执行导出时校验过的安装器",
                "ansible.builtin.assert": {"that": [f"link42_installer.stat.checksum == '{digest}'"]},
            },
            {
                "name": f"安装 Link42 Agent {version}",
                "ansible.builtin.command": {"argv": ["/bin/sh", path]},
                "environment": {
                    "LINK42_AGENT_VERSION": version,
                    "LINK42_ENV_DIR": "{{ link42_config }}",
                    "LINK42_AGENT_BIN": "{{ link42_program }}",
                    "LINK42_AGENT_SERVICE_NAME": "{{ link42_service_name | default('link42-agent') }}",
                },
                "no_log": True,
            },
            {
                "name": "确认本机升级后的版本",
                "ansible.builtin.command": {"argv": ["{{ link42_program }}", "--version"]},
                "changed_when": False, "register": "link42_result",
                "failed_when": f"link42_result.rc != 0 or (link42_result.stdout | trim) != '{version}'",
            },
        ],
        "always": [{
            "name": "移除本次临时文件",
            "ansible.builtin.file": {"path": "{{ link42_tmp.path }}", "state": "absent"},
            "when": "link42_tmp.path is defined",
        }],
    }


def migration_export(db: Session, request: UpgradeSelection, installer: Path) -> UpgradeMigration:
    """JSON 是 Ansible 可读取的 YAML 子集。模板只使用已校验的编号、地址和版本。"""
    selected = verify_selection(db, request.nodes, request.target_version, "manual")
    try:
        if not 0 < installer.stat().st_size <= 1024 * 1024:
            raise HTTPException(status_code=409, detail="主控安装脚本大小异常")
        digest = sha256(installer.read_bytes()).hexdigest()
    except OSError as exc:
        raise HTTPException(status_code=409, detail="无法读取主控安装脚本") from exc
    version = request.target_version
    targets = {
        f"node_{c.node.id}": {"id": c.node.id, "origin": c.controller_url, "version": c.node.agent_version}
        for c in selected
    }
    play = {
        "name": f"Link42 Agent 迁移至 {version}",
        "hosts": "link42_agents", "gather_facts": False, "become": True, "serial": 1, "any_errors_fatal": True,
        "vars": {
            "link42_targets": targets,
            "link42_target": "{{ link42_targets['node_' ~ link42_node_id] }}",
            "link42_config": "{{ link42_env_dir | default('/etc/link42') }}",
            "link42_program": "{{ link42_agent_bin | default('/usr/local/bin/link42-agent') }}",
        },
        "tasks": [*_preflight(), _install(version, digest)],
    }
    inventory = ["[link42_agents]"]
    for c in selected:
        inventory.append(f"node_{c.node.id} ansible_host=node-{c.node.id}.invalid link42_node_id={c.node.id}")
    return UpgradeMigration(
        filename=f"link42-migration-{version}.json", content=json.dumps([play], ensure_ascii=False, indent=2) + "\n",
        inventory="\n".join(inventory) + "\n",
    )
