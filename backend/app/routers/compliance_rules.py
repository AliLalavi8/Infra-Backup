import re
from typing import List

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import ComplianceRule
from ..schemas import ComplianceRuleCreate, ComplianceRuleUpdate, ComplianceRuleOut
from ..security import get_current_user, require_roles

router = APIRouter(prefix="/api/compliance-rules", tags=["compliance-rules"])

VALID_MATCH_TYPES = {"must_contain", "must_not_contain"}
VALID_SEVERITIES = {"high", "medium", "low"}


def _validate_pattern(pattern: str):
    try:
        re.compile(pattern)
    except re.error as exc:
        raise HTTPException(status_code=400, detail=f"الگوی وارد شده یک regex معتبر نیست: {exc}")


@router.get("/", response_model=List[ComplianceRuleOut], dependencies=[Depends(get_current_user)])
def list_rules(db: Session = Depends(get_db)):
    return db.query(ComplianceRule).order_by(ComplianceRule.created_at.asc()).all()


@router.post("/", response_model=ComplianceRuleOut, dependencies=[Depends(require_roles("admin"))])
def create_rule(data: ComplianceRuleCreate, db: Session = Depends(get_db)):
    if data.match_type not in VALID_MATCH_TYPES:
        raise HTTPException(status_code=400, detail="نوع بررسی نامعتبر است")
    if data.severity not in VALID_SEVERITIES:
        raise HTTPException(status_code=400, detail="شدت نامعتبر است")
    _validate_pattern(data.pattern)

    rule = ComplianceRule(
        title=data.title,
        pattern=data.pattern,
        match_type=data.match_type,
        severity=data.severity,
        recommendation=data.recommendation,
        is_active=data.is_active,
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)
    return rule


@router.patch("/{rule_id}", response_model=ComplianceRuleOut, dependencies=[Depends(require_roles("admin"))])
def update_rule(rule_id: int, data: ComplianceRuleUpdate, db: Session = Depends(get_db)):
    rule = db.query(ComplianceRule).filter(ComplianceRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="قانون پیدا نشد")

    if data.match_type is not None:
        if data.match_type not in VALID_MATCH_TYPES:
            raise HTTPException(status_code=400, detail="نوع بررسی نامعتبر است")
        rule.match_type = data.match_type
    if data.severity is not None:
        if data.severity not in VALID_SEVERITIES:
            raise HTTPException(status_code=400, detail="شدت نامعتبر است")
        rule.severity = data.severity
    if data.pattern is not None:
        _validate_pattern(data.pattern)
        rule.pattern = data.pattern
    if data.title is not None:
        rule.title = data.title
    if data.recommendation is not None:
        rule.recommendation = data.recommendation
    if data.is_active is not None:
        rule.is_active = data.is_active

    db.commit()
    db.refresh(rule)
    return rule


@router.delete("/{rule_id}", dependencies=[Depends(require_roles("admin"))])
def delete_rule(rule_id: int, db: Session = Depends(get_db)):
    rule = db.query(ComplianceRule).filter(ComplianceRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="قانون پیدا نشد")
    db.delete(rule)
    db.commit()
    return {"detail": "قانون حذف شد"}
