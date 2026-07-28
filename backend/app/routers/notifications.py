import json
from typing import List

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import NotificationChannel
from ..schemas import NotificationChannelCreate, NotificationChannelUpdate, NotificationChannelOut
from ..security import require_roles, encrypt_value, decrypt_value
from ..notifications import dispatch_to_channel

router = APIRouter(prefix="/api/notifications", tags=["notifications"], dependencies=[Depends(require_roles("admin"))])

REQUIRED_FIELDS = {
    "bale": ["bot_token", "chat_id"],
    "telegram": ["bot_token", "chat_id"],
    "email": ["smtp_host", "smtp_port", "from_email", "to_email"],
    "webhook": ["webhook_url"],
}


def _build_config(data) -> dict:
    if data.channel_type not in REQUIRED_FIELDS:
        raise HTTPException(status_code=400, detail="نوع کانال نامعتبر است")
    config = {}
    for field in ["bot_token", "chat_id", "smtp_host", "smtp_port", "smtp_user",
                  "smtp_password", "from_email", "to_email", "webhook_url"]:
        value = getattr(data, field, None)
        if value is not None:
            config[field] = value
    missing = [f for f in REQUIRED_FIELDS[data.channel_type] if not config.get(f)]
    if missing:
        raise HTTPException(status_code=400, detail=f"این فیلدها اجباری هستند: {', '.join(missing)}")
    return config


@router.get("/", response_model=List[NotificationChannelOut])
def list_channels(db: Session = Depends(get_db)):
    return db.query(NotificationChannel).order_by(NotificationChannel.created_at.asc()).all()


@router.post("/", response_model=NotificationChannelOut)
def create_channel(data: NotificationChannelCreate, db: Session = Depends(get_db)):
    config = _build_config(data)
    channel = NotificationChannel(
        name=data.name,
        channel_type=data.channel_type,
        encrypted_config=encrypt_value(json.dumps(config)),
        notify_on=data.notify_on,
        is_active=data.is_active,
    )
    db.add(channel)
    db.commit()
    db.refresh(channel)
    return channel


@router.patch("/{channel_id}", response_model=NotificationChannelOut)
def update_channel(channel_id: int, data: NotificationChannelUpdate, db: Session = Depends(get_db)):
    channel = db.query(NotificationChannel).filter(NotificationChannel.id == channel_id).first()
    if not channel:
        raise HTTPException(status_code=404, detail="کانال پیدا نشد")

    if data.name is not None:
        channel.name = data.name
    if data.notify_on is not None:
        channel.notify_on = data.notify_on
    if data.is_active is not None:
        channel.is_active = data.is_active

    config_fields = ["bot_token", "chat_id", "smtp_host", "smtp_port", "smtp_user",
                      "smtp_password", "from_email", "to_email", "webhook_url"]
    provided = {f: getattr(data, f) for f in config_fields if getattr(data, f) is not None}
    if provided:
        try:
            current_config = json.loads(decrypt_value(channel.encrypted_config))
        except Exception:
            current_config = {}
        current_config.update(provided)
        missing = [f for f in REQUIRED_FIELDS.get(channel.channel_type, []) if not current_config.get(f)]
        if missing:
            raise HTTPException(status_code=400, detail=f"این فیلدها اجباری هستند: {', '.join(missing)}")
        channel.encrypted_config = encrypt_value(json.dumps(current_config))

    db.commit()
    db.refresh(channel)
    return channel


@router.delete("/{channel_id}")
def delete_channel(channel_id: int, db: Session = Depends(get_db)):
    channel = db.query(NotificationChannel).filter(NotificationChannel.id == channel_id).first()
    if not channel:
        raise HTTPException(status_code=404, detail="کانال پیدا نشد")
    db.delete(channel)
    db.commit()
    return {"detail": "کانال حذف شد"}


@router.post("/{channel_id}/test")
def test_channel(channel_id: int, db: Session = Depends(get_db)):
    channel = db.query(NotificationChannel).filter(NotificationChannel.id == channel_id).first()
    if not channel:
        raise HTTPException(status_code=404, detail="کانال پیدا نشد")
    try:
        config = json.loads(decrypt_value(channel.encrypted_config))
        dispatch_to_channel(channel.channel_type, config, "این یک پیام تستی از سیستم مدیریت بکاپ است ✅")
        return {"detail": "پیام تستی با موفقیت ارسال شد"}
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"ارسال ناموفق بود: {exc}")
