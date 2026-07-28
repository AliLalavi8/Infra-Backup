import json
import smtplib
from email.mime.text import MIMEText

import requests


def send_bale(config: dict, message: str):
    token = config["bot_token"]
    chat_id = config["chat_id"]
    url = f"https://tapi.bale.ai/bot{token}/sendMessage"
    response = requests.post(url, json={"chat_id": chat_id, "text": message}, timeout=10)
    response.raise_for_status()


def send_telegram(config: dict, message: str):
    token = config["bot_token"]
    chat_id = config["chat_id"]
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    response = requests.post(url, json={"chat_id": chat_id, "text": message}, timeout=10)
    response.raise_for_status()


def send_email(config: dict, message: str):
    msg = MIMEText(message, "plain", "utf-8")
    msg["Subject"] = "اعلان سیستم مدیریت بکاپ"
    msg["From"] = config["from_email"]
    msg["To"] = config["to_email"]
    with smtplib.SMTP(config["smtp_host"], int(config["smtp_port"]), timeout=15) as server:
        server.starttls()
        if config.get("smtp_user"):
            server.login(config["smtp_user"], config.get("smtp_password", ""))
        server.sendmail(config["from_email"], [config["to_email"]], msg.as_string())


def send_webhook(config: dict, message: str):
    response = requests.post(config["webhook_url"], json={"text": message}, timeout=10)
    response.raise_for_status()


SENDERS = {
    "bale": send_bale,
    "telegram": send_telegram,
    "email": send_email,
    "webhook": send_webhook,
}


def dispatch_to_channel(channel_type: str, config: dict, message: str):
    sender = SENDERS.get(channel_type)
    if not sender:
        raise ValueError(f"نوع کانال پشتیبانی نمی‌شود: {channel_type}")
    sender(config, message)


def dispatch_notifications(db, decrypt_value_func, status: str, message: str):
    from .models import NotificationChannel

    channels = db.query(NotificationChannel).filter(NotificationChannel.is_active == True).all()  # noqa: E712
    for channel in channels:
        if channel.notify_on == "failed" and status == "success":
            continue
        try:
            config = json.loads(decrypt_value_func(channel.encrypted_config))
            dispatch_to_channel(channel.channel_type, config, message)
        except Exception:
            continue
