import datetime
import enum

from sqlalchemy import Column, Integer, String, DateTime, Boolean, ForeignKey, Text, Enum
from sqlalchemy.orm import relationship

from .database import Base


class DeviceType(str, enum.Enum):
    cisco = "cisco"
    fortigate = "fortigate"


class UserRole(str, enum.Enum):
    admin = "admin"
    operator = "operator"
    viewer = "viewer"


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    role = Column(Enum(UserRole), nullable=False, default=UserRole.viewer)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)


class Device(Base):
    __tablename__ = "devices"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, unique=True, index=True, nullable=False)
    host = Column(String, nullable=False)
    port = Column(Integer, default=22)
    device_type = Column(Enum(DeviceType), nullable=False)
    username = Column(String, nullable=False)
    encrypted_password = Column(String, nullable=False)
    encrypted_api_token = Column(String, nullable=True)
    encrypted_enable_password = Column(String, nullable=True)
    backup_interval_hours = Column(Integer, default=24)
    is_active = Column(Boolean, default=True)
    last_backup_at = Column(DateTime, nullable=True)
    last_status = Column(String, nullable=True)
    ping_status = Column(String, nullable=True)
    port_status = Column(String, nullable=True)
    ssh_status = Column(String, nullable=True)
    last_checked_at = Column(DateTime, nullable=True)
    config_mismatch = Column(Boolean, nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

    backups = relationship("Backup", back_populates="device", cascade="all, delete-orphan")
    logs = relationship("BackupLog", back_populates="device", cascade="all, delete-orphan")


class Backup(Base):
    __tablename__ = "backups"

    id = Column(Integer, primary_key=True, index=True)
    device_id = Column(Integer, ForeignKey("devices.id"))
    file_path = Column(String, nullable=False)
    file_hash = Column(String, nullable=True)
    size_bytes = Column(Integer, default=0)
    compliance_score = Column(Integer, nullable=True)
    compliance_findings = Column(Text, nullable=True)
    version = Column(Integer, nullable=True)
    lines_added = Column(Integer, nullable=True)
    lines_removed = Column(Integer, nullable=True)
    diff_text = Column(Text, nullable=True)
    startup_file_path = Column(String, nullable=True)
    has_startup_mismatch = Column(Boolean, nullable=True)
    startup_diff_text = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

    device = relationship("Device", back_populates="backups")


class BackupLog(Base):
    __tablename__ = "backup_logs"

    id = Column(Integer, primary_key=True, index=True)
    device_id = Column(Integer, ForeignKey("devices.id"), nullable=True)
    status = Column(String, nullable=False)
    message = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

    device = relationship("Device", back_populates="logs")


class TopologyEdge(Base):
    __tablename__ = "topology_edges"

    id = Column(Integer, primary_key=True, index=True)
    device_id = Column(Integer, ForeignKey("devices.id"))
    local_interface = Column(String, nullable=True)
    neighbor_name = Column(String, nullable=True)
    neighbor_ip = Column(String, nullable=True)
    neighbor_platform = Column(String, nullable=True)
    remote_interface = Column(String, nullable=True)
    protocol = Column(String, nullable=True)
    discovered_at = Column(DateTime, default=datetime.datetime.utcnow)


class ComplianceRule(Base):
    __tablename__ = "compliance_rules"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String, nullable=False)
    pattern = Column(String, nullable=False)
    match_type = Column(String, nullable=False, default="must_contain")
    severity = Column(String, nullable=False, default="medium")
    recommendation = Column(Text, nullable=True)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)


class NotificationChannel(Base):
    __tablename__ = "notification_channels"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False)
    channel_type = Column(String, nullable=False)
    encrypted_config = Column(Text, nullable=False)
    notify_on = Column(String, nullable=False, default="failed")
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
