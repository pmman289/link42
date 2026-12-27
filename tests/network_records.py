"""仅用于隔离测试的网络数据。所有地址来自文档网段，所有状态通过 SQLite 进入真实 HTTP 读模型。"""

from datetime import timedelta
from math import sin

from sqlalchemy.orm import Session

from link42_api import models
from link42_common.time import utc_now
from link42_common.version import AGENT_PROTOCOL_VERSION, AGENT_VERSION


def sample_nodes(db: Session, count: int) -> list[models.Node]:
    """构造含 IPv4 和 IPv6 的节点，固定编号便于前后版本比较。"""

    now = utc_now()
    locations = [("杭州", "华东"), ("上海", "华东"), ("南京", "华东"), ("广州", "华南"), ("深圳", "华南")]
    nodes = []
    for index in range(count):
        number = index + 1
        ipv6 = f"2001:db8:42::{number:x}"
        addresses = [f"192.0.2.{number}", ipv6] if number < 255 and number != 3 else [ipv6]
        name, region = locations[index] if index < len(locations) else (f"node-{number}", "华北")
        node = models.Node(
            id=number, name=name, hostname=f"node-{number}", region=region,
            endpoint_ips=addresses, status="online", last_seen_at=now,
            agent_version=AGENT_VERSION, agent_protocol_version=AGENT_PROTOCOL_VERSION,
            agent_capabilities=["wireguard", "gre", "service:systemd", "node_plugin.port_inventory"],
            agent_platform={"service_manager": "systemd"}, agent_token_hash="never-valid",
        )
        nodes.append(node)
    db.add_all(nodes)
    db.flush()
    return nodes


def _wireguard(db: Session, number: int, nodes: tuple[models.Node, models.Node]):
    ends = []
    for side, node in enumerate(nodes):
        interface = models.WireGuardInterface(
            name=f"wg{number}", source="managed-node", node_id=node.id, public_key=f"public-{number}-{side}",
            tunnel_ips=[f"10.42.{number % 256}.{side + 1}/30"], listen_port=51000 + (number % 1000),
            runtime_status="running",
        )
        ends.append(interface)
    db.add_all(ends)
    db.flush()
    for side, interface in enumerate(ends):
        other = ends[1 - side]
        db.add(models.WireGuardPeer(
            interface_id=interface.id, peer_node_id=other.node_id, peer_interface_id=other.id,
            public_key=other.public_key, source="managed-node", endpoint_host=nodes[1 - side].endpoint_ips[0],
            endpoint_port=other.listen_port, allowed_ips=[f"10.42.{number % 256}.{2 - side}/32"],
        ))
    return ends


def _gre(db: Session, number: int, nodes: tuple[models.Node, models.Node]):
    connection = models.Connection(protocol_type="gre", name=f"gre{number}", status="running")
    db.add(connection)
    db.flush()
    ends = [
        models.ConnectionEndpoint(
            connection_id=connection.id, node_id=node.id, interface_name=connection.name,
            role="local" if side == 0 else "peer", runtime_status="running",
            tunnel_ips=[f"10.42.{number % 256}.{side + 1}/30"],
            protocol_config={"local": node.endpoint_ips[0], "remote": nodes[1 - side].endpoint_ips[0]},
        )
        for side, node in enumerate(nodes)
    ]
    db.add_all(ends)
    db.flush()
    return ends


def sample_links(
    db: Session, nodes: list[models.Node], samples: int = 120, *, endpoints: list[tuple[int, int]] | None = None,
) -> None:
    """默认星形网络加一条互联链路。指定端点时按节点编号建立多中心或并行线路。"""

    now = utc_now()
    if endpoints is None:
        pairs = [(nodes[0], peer) for peer in nodes[1:]]
        if len(nodes) >= 5:
            pairs.append((nodes[3], nodes[4]))
    else:
        by_id = {node.id: node for node in nodes}
        pairs = [(by_id[a], by_id[b]) for a, b in endpoints]
    for number, pair in enumerate(pairs, 1):
        gre = number % 3 == 0
        ends = (_gre if gre else _wireguard)(db, number, pair)
        for side, endpoint in enumerate(ends):
            monitor = models.LinkMonitor(
                node_id=endpoint.node_id, name=f"专线 {number} · {pair[1 - side].name}",
                interface_id=None if gre else endpoint.id, connection_endpoint_id=endpoint.id if gre else None,
                target_host=f"10.42.{number % 256}.{2 - side}", retention_days=13, interval_seconds=15,
                last_checked_at=now,
            )
            db.add(monitor)
            db.flush()
            points = []
            for i in range(samples):
                dropped = number == 3 and side == 1 and i % 15 == 7
                delay = 4.3 * number + 0.4 * side + 1.15 * sin(i / 9) + 0.6 * sin(i / 1.5)
                points.append({
                    "monitor_id": monitor.id, "checked_at": now - timedelta(seconds=i * 15),
                    "success": not dropped, "latency_ms": None if dropped else round(delay, 1),
                })
            if points:
                db.execute(models.LinkMonitorSample.__table__.insert(), points)
    db.flush()


def sample_tasks(db: Session, nodes: list[models.Node], count: int = 26) -> None:
    now = utc_now()
    actions = ["wireguard.apply_config", "wireguard.import_scan", "looking_glass.bird.protocols",
               "node_plugin.port_inventory.scan", "gre.apply_config"]
    for index in range(count):
        state = ["succeeded", "failed", "succeeded", "succeeded", "cancelled"][index % 5]
        if index == 0:
            state = "running"
        elif index == 1:
            state = "pending"
        created = now - timedelta(seconds=13 + index * 92)
        started = created + timedelta(seconds=3) if state != "pending" else None
        finished = created + timedelta(seconds=4) if state not in {"pending", "running"} else None
        db.add(models.AgentTask(
            id=count - index, type=actions[index % len(actions)], node_id=nodes[index % len(nodes)].id,
            queue="query" if index % 5 == 2 else "control", status=state, created_at=created,
            started_at=started, finished_at=finished, payload={"test": "task-never-render-this-payload"},
        ))
    db.flush()
