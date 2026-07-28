import os
import json
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Backup, Device
from ..schemas import BackupOut
from ..security import get_current_user, require_roles
from ..tasks import run_backup

router = APIRouter(prefix="/api/backups", tags=["backups"])


@router.get("/", response_model=List[BackupOut], dependencies=[Depends(get_current_user)])
def list_backups(device_id: Optional[int] = None, db: Session = Depends(get_db)):
    query = db.query(Backup)
    if device_id:
        query = query.filter(Backup.device_id == device_id)
    return query.order_by(Backup.created_at.desc()).all()


@router.get("/{backup_id}/compliance", dependencies=[Depends(get_current_user)])
def get_compliance(backup_id: int, db: Session = Depends(get_db)):
    backup = db.query(Backup).filter(Backup.id == backup_id).first()
    if not backup:
        raise HTTPException(status_code=404, detail="بکاپ پیدا نشد")
    if backup.compliance_score is None or not backup.compliance_findings:
        raise HTTPException(status_code=404, detail="برای این بکاپ گزارش مطابقتی موجود نیست")
    return {
        "score": backup.compliance_score,
        "findings": json.loads(backup.compliance_findings),
    }


@router.get("/{backup_id}/startup-diff", dependencies=[Depends(get_current_user)])
def get_startup_diff(backup_id: int, db: Session = Depends(get_db)):
    backup = db.query(Backup).filter(Backup.id == backup_id).first()
    if not backup:
        raise HTTPException(status_code=404, detail="بکاپ پیدا نشد")
    if backup.has_startup_mismatch is None:
        raise HTTPException(status_code=404, detail="برای این بکاپ مقایسه‌ای انجام نشده است")
    return {
        "has_mismatch": backup.has_startup_mismatch,
        "diff_text": backup.startup_diff_text,
    }


@router.get("/download-startup/{backup_id}", dependencies=[Depends(get_current_user)])
def download_startup_config(backup_id: int, db: Session = Depends(get_db)):
    backup = db.query(Backup).filter(Backup.id == backup_id).first()
    if not backup or not backup.startup_file_path or not os.path.exists(backup.startup_file_path):
        raise HTTPException(status_code=404, detail="فایل startup-config برای این بکاپ موجود نیست")
    return FileResponse(backup.startup_file_path, filename=os.path.basename(backup.startup_file_path))


@router.post("/trigger/{device_id}", dependencies=[Depends(require_roles("admin", "operator"))])
def trigger_backup(device_id: int, db: Session = Depends(get_db)):
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="دستگاه پیدا نشد")
    run_backup.delay(device_id)
    return {"detail": "درخواست بکاپ ارسال شد. چند لحظه دیگر نتیجه را در لاگ‌ها ببینید."}


@router.get("/download/{backup_id}", dependencies=[Depends(get_current_user)])
def download_backup(backup_id: int, db: Session = Depends(get_db)):
    backup = db.query(Backup).filter(Backup.id == backup_id).first()
    if not backup or not os.path.exists(backup.file_path):
        raise HTTPException(status_code=404, detail="فایل بکاپ پیدا نشد")
    return FileResponse(backup.file_path, filename=os.path.basename(backup.file_path))


@router.delete("/{backup_id}", dependencies=[Depends(require_roles("admin"))])
def delete_backup(backup_id: int, db: Session = Depends(get_db)):
    backup = db.query(Backup).filter(Backup.id == backup_id).first()
    if not backup:
        raise HTTPException(status_code=404, detail="بکاپ پیدا نشد")
    if os.path.exists(backup.file_path):
        try:
            os.remove(backup.file_path)
        except OSError:
            pass
    db.delete(backup)
    db.commit()
    return {"detail": "بکاپ حذف شد"}
