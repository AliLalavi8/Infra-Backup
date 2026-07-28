import os
import socket
import subprocess
import hashlib
import datetime
import ipaddress
from concurrent.futures import ThreadPoolExecutor, as_completed

import paramiko

from .celery_app import celery_app
from .database import SessionLocal
from .models import Device, Backup, BackupLog, TopologyEdge, DeviceType, ComplianceRule
from .security import decrypt_value
from .plugins import PLUGIN_MAP
from .config import settings
from .analyzer import analyze_cisco_config
from .config_compare import compare_configs
from .topology import parse_cdp_neighbors, parse_lldp_neighbors
from .notifications import dispatch_notifications
import json

BACKUP_DIR = "/app/backups_storage"


def _log(db, device_id, status, message):
    entry = BackupLog(device_id=device_id, status=status, message=message)
    db.add(entry)
    db.commit()

    try:
        prefix = ""
        if device_id:
            device = db.query(Device).filter(Device.id == device_id).first()
            if device:
                prefix = f"[{device.name}] "
        dispatch_notifications(db, decrypt_value, status, f"{prefix}{message}")
    except Exception:
        pass


@celery_app.task(bind=True, max_retries=3, default_retry_delay=60)
def run_backup(self, device_id: int):
    db = SessionLocal()
    try:
        device = db.query(Device).filter(Device.id == device_id).first()
        if not device:
            return

        plugin_cls = PLUGIN_MAP.get(device.device_type.value if hasattr(device.device_type, "value") else device.device_type)
        if not plugin_cls:
            _log(db, device.id, "failed", f"نوع دستگاه پشتیبانی نمی‌شود: {device.device_type}")
            return

        password = decrypt_value(device.encrypted_password)
        api_token = decrypt_value(device.encrypted_api_token) if device.encrypted_api_token else None
        enable_password = decrypt_value(device.encrypted_enable_password) if device.encrypted_enable_password else None
        plugin = plugin_cls(device.host, device.port, device.username, password, api_token=api_token, enable_password=enable_password)

        try:
            config_data = plugin.get_config()
        except Exception as exc:
            _log(db, device.id, "failed", str(exc))
            raise self.retry(exc=exc)

        device_dir = os.path.join(BACKUP_DIR, str(device.id))
        os.makedirs(device_dir, exist_ok=True)
        timestamp = datetime.datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        safe_name = "".join(c for c in device.name if c.isalnum() or c in ("-", "_")) or f"device{device.id}"
        file_path = os.path.join(device_dir, f"{safe_name}-{timestamp}.cfg")
        with open(file_path, "wb") as f:
            f.write(config_data)

        file_hash = hashlib.sha256(config_data).hexdigest()

        compliance_score = None
        compliance_findings = None
        device_type_value = device.device_type.value if hasattr(device.device_type, "value") else device.device_type
        if device_type_value == "cisco":
            try:
                config_text = config_data.decode("utf-8", errors="ignore")
                active_rules = db.query(ComplianceRule).filter(ComplianceRule.is_active == True).all()  # noqa: E712
                rules_data = [
                    {
                        "id": r.id,
                        "title": r.title,
                        "pattern": r.pattern,
                        "match_type": r.match_type,
                        "severity": r.severity,
                        "recommendation": r.recommendation,
                    }
                    for r in active_rules
                ]
                compliance_score, findings = analyze_cisco_config(config_text, rules_data)
                compliance_findings = json.dumps(findings, ensure_ascii=False)
            except Exception:
                compliance_score = None
                compliance_findings = None

        startup_file_path = None
        has_startup_mismatch = None
        startup_diff_text = None
        if device_type_value == "cisco":
            try:
                startup_data = plugin.get_startup_config()
                startup_path = os.path.join(device_dir, f"{safe_name}-{timestamp}-startup.cfg")
                with open(startup_path, "wb") as f:
                    f.write(startup_data)
                startup_file_path = startup_path

                running_text = config_data.decode("utf-8", errors="ignore")
                startup_text = startup_data.decode("utf-8", errors="ignore")
                has_startup_mismatch, startup_diff_text = compare_configs(running_text, startup_text)
                device.config_mismatch = has_startup_mismatch
            except Exception as exc:
                _log(db, device.id, "failed", f"دریافت startup-config ناموفق بود: {exc}")

        backup = Backup(
            device_id=device.id,
            file_path=file_path,
            file_hash=file_hash,
            size_bytes=len(config_data),
            compliance_score=compliance_score,
            compliance_findings=compliance_findings,
            startup_file_path=startup_file_path,
            has_startup_mismatch=has_startup_mismatch,
            startup_diff_text=startup_diff_text,
        )
        db.add(backup)
        device.last_backup_at = datetime.datetime.utcnow()
        db.commit()

        success_msg = "بکاپ با موفقیت گرفته شد"
        if has_startup_mismatch:
            success_msg += " — ⚠ هشدار: running-config با startup-config یکسان نیست (تغییرات ذخیره نشده روی دستگاه وجود دارد)"
        _log(db, device.id, "success", success_msg)
    finally:
        db.close()


@celery_app.task
def check_due_backups():
    db = SessionLocal()
    try:
        devices = db.query(Device).filter(Device.is_active == True).all()  # noqa: E712
        now = datetime.datetime.utcnow()
        for device in devices:
            due = False
            if device.last_backup_at is None:
                due = True
            else:
                delta = now - device.last_backup_at
                if delta.total_seconds() >= device.backup_interval_hours * 3600:
                    due = True
            if due:
                run_backup.delay(device.id)
    finally:
        db.close()


@celery_app.task
def cleanup_old_backups():
    db = SessionLocal()
    try:
        cutoff = datetime.datetime.utcnow() - datetime.timedelta(days=settings.retention_days)
        old_backups = db.query(Backup).filter(Backup.created_at < cutoff).all()
        deleted_count = 0
        for backup in old_backups:
            if os.path.exists(backup.file_path):
                try:
                    os.remove(backup.file_path)
                except OSError:
                    pass
            db.delete(backup)
            deleted_count += 1
        if deleted_count:
            _log(db, None, "success", f"{deleted_count} بکاپ قدیمی‌تر از {settings.retention_days} روز پاک‌سازی شد")
        db.commit()
    finally:
        db.close()


def _tcp_check(host: str, port: int, timeout: float = 3.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def _ping_check(host: str, count: int = 3, timeout: int = 1) -> bool:
    try:
        result = subprocess.run(
            ["ping", "-c", str(count), "-W", str(timeout), host],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=count * timeout + 5,
        )
        return result.returncode == 0
    except Exception:
        return False


def _ssh_auth_check(host: str, port: int, username: str, password: str, timeout: int = 6) -> bool:
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(
            host, port=port, username=username, password=password,
            timeout=timeout, banner_timeout=timeout, auth_timeout=timeout,
            look_for_keys=False, allow_agent=False,
        )
        return True
    except Exception:
        return False
    finally:
        client.close()


@celery_app.task
def check_all_device_status():
    db = SessionLocal()
    try:
        devices = db.query(Device).all()
        now = datetime.datetime.utcnow()
        for device in devices:
            device_type_value = device.device_type.value if hasattr(device.device_type, "value") else device.device_type

            ping_ok = _ping_check(device.host)
            port_ok = _tcp_check(device.host, device.port)

            ssh_ok = None
            if device_type_value == "cisco":
                if port_ok:
                    try:
                        password = decrypt_value(device.encrypted_password)
                        ssh_ok = _ssh_auth_check(device.host, device.port, device.username, password)
                    except Exception:
                        ssh_ok = False
                else:
                    ssh_ok = False

            device.ping_status = "online" if ping_ok else "offline"
            device.port_status = "online" if port_ok else "offline"
            device.ssh_status = ("online" if ssh_ok else "offline") if ssh_ok is not None else None

            checks = [ping_ok, port_ok] + ([ssh_ok] if ssh_ok is not None else [])
            if all(checks):
                device.last_status = "online"
            elif any(checks):
                device.last_status = "partial"
            else:
                device.last_status = "offline"

            device.last_checked_at = now
        db.commit()
    finally:
        db.close()


@celery_app.task(bind=True)
def scan_network(self, network_cidr: str, port: int = 22):
    try:
        network = ipaddress.ip_network(network_cidr, strict=False)
    except ValueError:
        return {"error": "آدرس شبکه معتبر نیست. مثال درست: 192.168.1.0/24"}

    hosts = list(network.hosts())
    if len(hosts) == 0:
        hosts = [network.network_address]
    if len(hosts) > 1024:
        return {"error": "رنج شبکه بیش از حد بزرگ است. حداکثر رنج مجاز /22 (۱۰۲۴ آی‌پی) است"}

    total = len(hosts)
    found = []
    done_count = 0

    def check(ip):
        return str(ip) if _tcp_check(str(ip), port, timeout=1.0) else None

    with ThreadPoolExecutor(max_workers=60) as executor:
        futures = {executor.submit(check, ip): ip for ip in hosts}
        for future in as_completed(futures):
            done_count += 1
            self.update_state(state="PROGRESS", meta={"current": done_count, "total": total, "found": len(found)})
            result = future.result()
            if result:
                found.append(result)

    found.sort(key=lambda ip: tuple(int(p) for p in ip.split(".")))
    return {"found": found, "total_scanned": total, "port": port}


@celery_app.task(bind=True)
def discover_topology(self):
    db = SessionLocal()
    try:
        devices = db.query(Device).filter(
            Device.device_type == DeviceType.cisco,
            Device.is_active == True,  # noqa: E712
        ).all()

        db.query(TopologyEdge).delete()
        db.commit()

        total = len(devices)
        processed = 0
        plugin_cls = PLUGIN_MAP.get("cisco")

        for device in devices:
            processed += 1
            self.update_state(state="PROGRESS", meta={"current": processed, "total": total})
            try:
                password = decrypt_value(device.encrypted_password)
                enable_password = decrypt_value(device.encrypted_enable_password) if device.encrypted_enable_password else None
                plugin = plugin_cls(device.host, device.port, device.username, password, enable_password=enable_password)
                raw = plugin.get_neighbors()

                neighbors = parse_cdp_neighbors(raw.get("cdp", "")) + parse_lldp_neighbors(raw.get("lldp", ""))
                for n in neighbors:
                    edge = TopologyEdge(
                        device_id=device.id,
                        local_interface=n["local_interface"],
                        neighbor_name=n["neighbor_name"],
                        neighbor_ip=n["neighbor_ip"],
                        neighbor_platform=n["neighbor_platform"],
                        remote_interface=n["remote_interface"],
                        protocol=n["protocol"],
                    )
                    db.add(edge)
                db.commit()
            except Exception as exc:
                _log(db, device.id, "failed", f"خطا در کشف توپولوژی: {exc}")

        return {"devices_scanned": total}
    finally:
        db.close()
