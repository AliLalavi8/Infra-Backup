from typing import List

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Device
from ..schemas import DeviceCreate, DeviceOut, DeviceUpdate
from ..security import encrypt_value, get_current_user, require_roles
from ..tasks import check_all_device_status

router = APIRouter(prefix="/api/devices", tags=["devices"])


@router.get("/", response_model=List[DeviceOut], dependencies=[Depends(get_current_user)])
def list_devices(db: Session = Depends(get_db)):
    return db.query(Device).all()


@router.post("/check-status", dependencies=[Depends(require_roles("admin", "operator"))])
def trigger_status_check():
    check_all_device_status.delay()
    return {"detail": "بررسی وضعیت اتصال دستگاه‌ها آغاز شد"}


@router.post("/", response_model=DeviceOut, dependencies=[Depends(require_roles("admin", "operator"))])
def create_device(data: DeviceCreate, db: Session = Depends(get_db)):
    existing = db.query(Device).filter(Device.name == data.name).first()
    if existing:
        raise HTTPException(status_code=400, detail="دستگاهی با این نام قبلاً ثبت شده است")

    device = Device(
        name=data.name,
        host=data.host,
        port=data.port,
        device_type=data.device_type,
        username=data.username,
        encrypted_password=encrypt_value(data.password),
        encrypted_api_token=encrypt_value(data.api_token) if data.api_token else None,
        encrypted_enable_password=encrypt_value(data.enable_password) if data.enable_password else None,
        backup_interval_hours=data.backup_interval_hours,
    )
    db.add(device)
    db.commit()
    db.refresh(device)
    return device


@router.patch("/{device_id}", response_model=DeviceOut, dependencies=[Depends(require_roles("admin", "operator"))])
def update_device(device_id: int, data: DeviceUpdate, db: Session = Depends(get_db)):
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="دستگاه پیدا نشد")

    if data.name is not None and data.name != device.name:
        existing = db.query(Device).filter(Device.name == data.name, Device.id != device_id).first()
        if existing:
            raise HTTPException(status_code=400, detail="دستگاهی با این نام قبلاً ثبت شده است")
        device.name = data.name

    if data.host is not None:
        device.host = data.host
    if data.port is not None:
        device.port = data.port
    if data.device_type is not None:
        device.device_type = data.device_type
    if data.username is not None:
        device.username = data.username
    if data.password:
        device.encrypted_password = encrypt_value(data.password)
    if data.api_token:
        device.encrypted_api_token = encrypt_value(data.api_token)
    if data.enable_password:
        device.encrypted_enable_password = encrypt_value(data.enable_password)
    if data.backup_interval_hours is not None:
        device.backup_interval_hours = data.backup_interval_hours
    if data.is_active is not None:
        device.is_active = data.is_active

    db.commit()
    db.refresh(device)
    return device


@router.delete("/{device_id}", dependencies=[Depends(require_roles("admin", "operator"))])
def delete_device(device_id: int, db: Session = Depends(get_db)):
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="دستگاه پیدا نشد")
    db.delete(device)
    db.commit()
    return {"detail": "دستگاه حذف شد"}
