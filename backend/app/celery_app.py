from celery import Celery
from celery.schedules import crontab

from .config import settings

celery_app = Celery(
    "backup_manager",
    broker=settings.redis_url,
    backend=settings.redis_url,
    include=["app.tasks"],
)

# هر ساعت راس ساعت چک می‌کند که کدام دستگاه‌ها به بکاپ نیاز دارند
celery_app.conf.beat_schedule = {
    "check-due-backups-every-hour": {
        "task": "app.tasks.check_due_backups",
        "schedule": crontab(minute=0),
    },
    "cleanup-old-backups-daily": {
        "task": "app.tasks.cleanup_old_backups",
        "schedule": crontab(hour=3, minute=0),
    },
    "check-device-status-every-minute": {
        "task": "app.tasks.check_all_device_status",
        "schedule": 60.0,
    },
}
celery_app.conf.timezone = "UTC"
