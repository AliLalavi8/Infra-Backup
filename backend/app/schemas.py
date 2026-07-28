import datetime
from typing import Optional

from pydantic import BaseModel, Field

from .models import DeviceType, UserRole


class DeviceCreate(BaseModel):
    name: str = Field(min_length=1)
    host: str = Field(min_length=1)
    port: int = Field(default=22, ge=1, le=65535)
    device_type: DeviceType
    username: str = Field(min_length=1)
    password: str = Field(min_length=1)
    api_token: Optional[str] = None
    enable_password: Optional[str] = None
    backup_interval_hours: int = Field(default=24, ge=1, le=8760)


class DeviceOut(BaseModel):
    id: int
    name: str
    host: str
    port: int
    device_type: DeviceType
    username: str
    backup_interval_hours: int
    is_active: bool
    last_backup_at: Optional[datetime.datetime]
    last_status: Optional[str] = None
    ping_status: Optional[str] = None
    port_status: Optional[str] = None
    ssh_status: Optional[str] = None
    last_checked_at: Optional[datetime.datetime] = None
    config_mismatch: Optional[bool] = None
    created_at: datetime.datetime

    class Config:
        from_attributes = True


class DeviceUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1)
    host: Optional[str] = Field(default=None, min_length=1)
    port: Optional[int] = Field(default=None, ge=1, le=65535)
    device_type: Optional[DeviceType] = None
    username: Optional[str] = Field(default=None, min_length=1)
    password: Optional[str] = Field(default=None, min_length=1)
    api_token: Optional[str] = None
    enable_password: Optional[str] = None
    backup_interval_hours: Optional[int] = Field(default=None, ge=1, le=8760)
    is_active: Optional[bool] = None


class UserCreate(BaseModel):
    username: str
    password: str
    role: UserRole = UserRole.viewer


class UserUpdate(BaseModel):
    password: Optional[str] = None
    role: Optional[UserRole] = None
    is_active: Optional[bool] = None


class UserOut(BaseModel):
    id: int
    username: str
    role: UserRole
    is_active: bool
    created_at: datetime.datetime

    class Config:
        from_attributes = True


class ComplianceRuleCreate(BaseModel):
    title: str = Field(min_length=1)
    pattern: str = Field(min_length=1)
    match_type: str = Field(default="must_contain")
    severity: str = Field(default="medium")
    recommendation: Optional[str] = None
    is_active: bool = True


class ComplianceRuleUpdate(BaseModel):
    title: Optional[str] = Field(default=None, min_length=1)
    pattern: Optional[str] = Field(default=None, min_length=1)
    match_type: Optional[str] = None
    severity: Optional[str] = None
    recommendation: Optional[str] = None
    is_active: Optional[bool] = None


class ComplianceRuleOut(BaseModel):
    id: int
    title: str
    pattern: str
    match_type: str
    severity: str
    recommendation: Optional[str]
    is_active: bool
    created_at: datetime.datetime

    class Config:
        from_attributes = True


class NotificationChannelCreate(BaseModel):
    name: str = Field(min_length=1)
    channel_type: str
    notify_on: str = "failed"
    is_active: bool = True
    bot_token: Optional[str] = None
    chat_id: Optional[str] = None
    smtp_host: Optional[str] = None
    smtp_port: Optional[int] = None
    smtp_user: Optional[str] = None
    smtp_password: Optional[str] = None
    from_email: Optional[str] = None
    to_email: Optional[str] = None
    webhook_url: Optional[str] = None


class NotificationChannelUpdate(BaseModel):
    name: Optional[str] = None
    notify_on: Optional[str] = None
    is_active: Optional[bool] = None
    bot_token: Optional[str] = None
    chat_id: Optional[str] = None
    smtp_host: Optional[str] = None
    smtp_port: Optional[int] = None
    smtp_user: Optional[str] = None
    smtp_password: Optional[str] = None
    from_email: Optional[str] = None
    to_email: Optional[str] = None
    webhook_url: Optional[str] = None


class NotificationChannelOut(BaseModel):
    id: int
    name: str
    channel_type: str
    notify_on: str
    is_active: bool
    created_at: datetime.datetime

    class Config:
        from_attributes = True


class BackupOut(BaseModel):
    id: int
    device_id: int
    file_path: str
    file_hash: Optional[str]
    size_bytes: int
    compliance_score: Optional[int] = None
    has_startup_mismatch: Optional[bool] = None
    created_at: datetime.datetime

    class Config:
        from_attributes = True


class LogOut(BaseModel):
    id: int
    device_id: Optional[int]
    status: str
    message: Optional[str]
    created_at: datetime.datetime

    class Config:
        from_attributes = True


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: str
    username: str


class LoginRequest(BaseModel):
    username: str
    password: str
