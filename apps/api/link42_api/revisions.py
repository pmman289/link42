"""资源的乐观并发检查。旧客户端未携带版本头时保留原有写入行为。"""

from __future__ import annotations

import hmac
import json
from typing import Annotated

from fastapi import Depends, Header, HTTPException, Response

from . import models
from .secret_store import load_master_key


def _http_response(response: Response) -> Response:
    return response


HttpResponse = Annotated[Response | None, Depends(_http_response)]

RevisionHeader = Annotated[str | None, Header(alias="X-Link42-If-Revision", include_in_schema=False)]


def resource_revision(*values: object) -> str:
    """仅对受操作影响的配置取版本。密钥字段与低熵口令不能从对外版本离线比对。"""

    body = json.dumps(values, default=str, sort_keys=True, separators=(",", ":")).encode("utf-8")
    key = hmac.digest(load_master_key(), b"link42-resource-revision-v1", "sha256")
    return hmac.digest(key, body, "sha256").hex()


def set_revision(response: Response | None, value: str) -> None:
    if response is not None:
        response.headers["X-Link42-Revision"] = value


def check_revision(expected: str | None, current: str) -> None:
    """调用方持有写事务，先检查再修改，状态轮询不令正在编辑的配置过期。"""

    if expected is not None and (not expected.isascii() or not hmac.compare_digest(expected, current)):
        raise HTTPException(status_code=412, detail="resource revision changed")


def token_revision(token: models.IntegrationApiKey) -> str:
    """绑定令牌身份和授权设置，正常调用产生的使用时间与地址不使草稿失效。"""

    return resource_revision(
        "integration-token", token.id, token.created_at, token.token_prefix, token.token_hash,
        token.name, token.scopes, token.enabled, token.expires_at, token.revoked_at,
    )


def node_revision(node: models.Node) -> str:
    """节点登记信息与凭据影响编辑和删除。心跳以及拓扑上的拖动不改变版本。"""

    return resource_revision(
        "node", node.id, node.created_at, node.agent_token_hash, node.name, node.hostname,
        node.region, node.management_ip, node.public_ip, node.endpoint_ips, node.topology_endpoint,
        node.github_proxy_url, node.agent_controller_url, sorted(node.internal_ipv4s),
    )


def _configuration(
    item: models.WireGuardInterface | models.WireGuardPeer | models.ConnectionEndpoint,
) -> dict[str, object]:
    """包含不回显的密钥与配置实例，排除 Agent 回报和部署状态的变动。"""

    data = {
        column.name: getattr(item, column.name) for column in item.__table__.columns
        if column.name not in {"updated_at", "runtime_status", "deployed_config", "extras", "warnings"}
    }
    if isinstance(item.extras, dict):
        data["extras"] = {
            key: value for key, value in item.extras.items()
            if key not in {
                "previous_interface_name", "previous_outer_ip_version", "node_config_owned", "last_error",
                "replacing_import", "legacy_replacement", "deployed_on_uci", "uci_managed", "file_guarded",
                "middleware_cleanup_id",
            }
        }
    return data


def wireguard_revision(*interfaces: models.WireGuardInterface) -> str:
    """同时绑定本端、对端、朝向、共享口令。"""

    return resource_revision("wireguard", [
        (_configuration(item), [_configuration(peer) for peer in sorted(item.peers, key=lambda p: p.id)])
        for item in interfaces
    ])


def gre_revision(connection: models.Connection) -> str:
    return resource_revision(
        "gre", connection.id, connection.name, connection.source, connection.managed, connection.created_at,
        [_configuration(endpoint) for endpoint in sorted(connection.endpoints, key=lambda ep: ep.id)],
    )
