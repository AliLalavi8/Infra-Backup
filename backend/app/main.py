from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .config import settings
from .database import Base, engine, SessionLocal
from .models import User, UserRole, ComplianceRule
from .security import hash_password
from .analyzer import DEFAULT_RULES
from .routers import auth, devices, backups, logs, users, discovery, topology, compliance_rules, notifications

Base.metadata.create_all(bind=engine)


def bootstrap_admin():
    db = SessionLocal()
    try:
        if db.query(User).count() == 0:
            admin = User(
                username=settings.admin_username,
                hashed_password=hash_password(settings.admin_password),
                role=UserRole.admin,
            )
            db.add(admin)
            db.commit()
    finally:
        db.close()


def bootstrap_compliance_rules():
    db = SessionLocal()
    try:
        if db.query(ComplianceRule).count() == 0:
            for rule in DEFAULT_RULES:
                db.add(ComplianceRule(**rule))
            db.commit()
    finally:
        db.close()


bootstrap_admin()
bootstrap_compliance_rules()

app = FastAPI(title="Backup Manager")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["Content-Disposition"],
)

app.include_router(auth.router)
app.include_router(devices.router)
app.include_router(backups.router)
app.include_router(logs.router)
app.include_router(users.router)
app.include_router(discovery.router)
app.include_router(topology.router)
app.include_router(compliance_rules.router)
app.include_router(notifications.router)


@app.get("/api/health")
def health():
    return {"status": "ok"}
