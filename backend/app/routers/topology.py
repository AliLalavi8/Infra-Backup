from fastapi import APIRouter, Depends
from celery.result import AsyncResult
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import TopologyEdge, Device
from ..security import require_roles, get_current_user
from ..tasks import discover_topology
from ..celery_app import celery_app

router = APIRouter(prefix="/api/topology", tags=["topology"])


@router.post("/scan", dependencies=[Depends(require_roles("admin", "operator"))])
def start_topology_scan():
    task = discover_topology.delay()
    return {"task_id": task.id}


@router.get("/scan/{task_id}", dependencies=[Depends(get_current_user)])
def topology_scan_status(task_id: str):
    result = AsyncResult(task_id, app=celery_app)
    if result.state == "PENDING":
        return {"state": "pending"}
    if result.state == "PROGRESS":
        return {"state": "progress", **(result.info or {})}
    if result.state == "SUCCESS":
        return {"state": "success", **(result.result or {})}
    if result.state == "FAILURE":
        return {"state": "failed", "error": str(result.info)}
    return {"state": result.state}


@router.get("/graph", dependencies=[Depends(get_current_user)])
def get_graph(db: Session = Depends(get_db)):
    devices = db.query(Device).all()
    edges = db.query(TopologyEdge).all()

    nodes = []
    for d in devices:
        nodes.append({
            "id": f"device:{d.id}",
            "label": d.name,
            "type": "managed",
            "device_type": d.device_type.value if hasattr(d.device_type, "value") else d.device_type,
            "ip": d.host,
        })

    device_by_ip = {d.host: d for d in devices}
    neighbor_node_map = {}
    edge_list = []

    for e in edges:
        if e.neighbor_ip and e.neighbor_ip in device_by_ip:
            target_id = f"device:{device_by_ip[e.neighbor_ip].id}"
        else:
            key = e.neighbor_ip or e.neighbor_name or f"unknown-{e.id}"
            if key not in neighbor_node_map:
                nid = f"neighbor:{key}"
                neighbor_node_map[key] = nid
                nodes.append({
                    "id": nid,
                    "label": e.neighbor_name or e.neighbor_ip or "نامشخص",
                    "type": "unmanaged",
                    "device_type": e.neighbor_platform or "unknown",
                    "ip": e.neighbor_ip,
                })
            target_id = neighbor_node_map[key]

        edge_list.append({
            "source": f"device:{e.device_id}",
            "target": target_id,
            "local_interface": e.local_interface,
            "remote_interface": e.remote_interface,
            "protocol": e.protocol,
        })

    return {"nodes": nodes, "edges": edge_list}
