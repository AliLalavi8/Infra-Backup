from typing import List

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import BackupLog
from ..schemas import LogOut
from ..security import get_current_user

router = APIRouter(prefix="/api/logs", tags=["logs"], dependencies=[Depends(get_current_user)])


@router.get("/", response_model=List[LogOut])
def list_logs(db: Session = Depends(get_db)):
    return db.query(BackupLog).order_by(BackupLog.created_at.desc()).limit(200).all()
