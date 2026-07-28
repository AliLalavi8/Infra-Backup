from fastapi import APIRouter, Depends
from pydantic import BaseModel
from celery.result import AsyncResult

from ..security import require_roles
from ..tasks import scan_network
from ..celery_app import celery_app

router = APIRouter(prefix="/api/discovery", tags=["discovery"], dependencies=[Depends(require_roles("admin", "operator"))])


class ScanRequest(BaseModel):
    network: str
    port: int = 22


@router.post("/scan")
def start_scan(data: ScanRequest):
    task = scan_network.delay(data.network, data.port)
    return {"task_id": task.id}


@router.get("/scan/{task_id}")
def get_scan_status(task_id: str):
    result = AsyncResult(task_id, app=celery_app)
    if result.state == "PENDING":
        return {"state": "pending"}
    if result.state == "PROGRESS":
        return {"state": "progress", **(result.info or {})}
    if result.state == "SUCCESS":
        payload = result.result or {}
        if "error" in payload:
            return {"state": "failed", "error": payload["error"]}
        return {"state": "success", **payload}
    if result.state == "FAILURE":
        return {"state": "failed", "error": str(result.info)}
    return {"state": result.state}
