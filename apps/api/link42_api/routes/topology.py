"""拓扑读取和布局。"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import or_, update
from sqlalchemy.orm import Session

from .. import models, schemas
from ..database import get_db
from ..node_runtime import node_read_with_runtime_status
from ..schemas.validation import PathId
from ..topology import build_topology

router = APIRouter(tags=["拓扑"])


@router.get("/api/topology", response_model=schemas.TopologyRead)
def get_topology(db: Session = Depends(get_db)) -> schemas.TopologyRead:
    """返回首页拓扑图所需的节点和受管链路。"""

    return build_topology(db)


@router.patch("/api/nodes/{node_id}/topology-position", response_model=schemas.NodeRead)
def update_node_topology_position(
    node_id: PathId,
    payload: schemas.TopologyPositionUpdate,
    db: Session = Depends(get_db),
) -> schemas.NodeRead:
    """保存用户在拓扑图中拖拽后的节点位置。"""

    node = db.get(models.Node, node_id)
    if node is None:
        raise HTTPException(status_code=404, detail="node not found")
    if (payload.x is None) != (payload.y is None):
        raise HTTPException(status_code=400, detail="topology x and y must be provided together")
    node.topology_x = payload.x
    node.topology_y = payload.y
    node.topology_locked = True if payload.locked is None else payload.locked
    db.commit()
    db.refresh(node)
    return node_read_with_runtime_status(node)


@router.post("/api/topology/layout/reset", response_model=schemas.TopologyRead)
def reset_topology_layout(db: Session = Depends(get_db)) -> schemas.TopologyRead:
    """清空所有自定义拓扑坐标，让前端回到自动布局。"""

    node = models.Node
    db.execute(
        update(node)
        .where(or_(node.topology_x.is_not(None), node.topology_y.is_not(None), node.topology_locked.is_(True)))
        .values(topology_x=None, topology_y=None, topology_locked=False)
        .execution_options(synchronize_session="fetch")
    )
    db.commit()
    return build_topology(db)
