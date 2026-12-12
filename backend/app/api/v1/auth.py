from typing import Optional
import jwt
from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response, status
from sqlalchemy import asc, or_
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_user_roles, require_roles
from app.core.config import settings
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    verify_password,
)
from app.database.session import get_db
from app.models.auth import AuditLog, Role, User, UserRole
from app.schemas.auth import (
    RefreshRequest,
    TokenResponse,
    UserLoginRequest,
    UserProfileResponse,
    UserRegisterRequest,
)
from app.services.audit import compute_entry_hash, record_audit_log

router = APIRouter(prefix="/auth", tags=["Authentication"])

VALID_ROLES = {"admin", "analyst", "researcher", "viewer"}


def ensure_default_roles(db: Session) -> None:
    descriptions = {
        "admin": "Platform administrator with full system access",
        "analyst": "Security analyst with investigation and detection access",
        "researcher": "Researcher with experiment and adversarial testing access",
        "viewer": "Read-only viewer",
    }
    for name, desc in descriptions.items():
        if not db.query(Role).filter(Role.name == name).first():
            db.add(Role(name=name, description=desc))
    db.flush()


@router.post("/register", response_model=UserProfileResponse, status_code=status.HTTP_201_CREATED)
def register_user(payload: UserRegisterRequest, request: Request, db: Session = Depends(get_db)) -> UserProfileResponse:
    ensure_default_roles(db)
    existing = db.query(User).filter(or_(User.email == payload.email, User.username == payload.username)).first()
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email or username already registered")

    # First user becomes admin automatically; otherwise disallow self-elevating to admin
    user_count = db.query(User).count()
    requested_role = payload.role if payload.role in VALID_ROLES else "analyst"
    assigned_role = "admin" if user_count == 0 else ("analyst" if requested_role == "admin" else requested_role)

    user = User(
        email=payload.email,
        username=payload.username,
        hashed_password=hash_password(payload.password),
        full_name=payload.full_name,
    )
    db.add(user)
    db.flush()

    role_obj = db.query(Role).filter(Role.name == assigned_role).first()
    db.add(UserRole(user_id=user.id, role_id=role_obj.id))

    record_audit_log(
        db,
        user_id=user.id,
        action="user.register",
        resource_type="user",
        resource_id=user.id,
        ip_address=request.client.host if request.client else None,
        details={"username": user.username, "role": assigned_role},
    )
    db.commit()
    db.refresh(user)
    return UserProfileResponse(
        id=user.id,
        email=user.email,
        username=user.username,
        full_name=user.full_name,
        is_active=user.is_active,
        roles=[assigned_role],
        created_at=user.created_at,
    )


@router.post("/login", response_model=TokenResponse)
def login(payload: UserLoginRequest, request: Request, response: Response, db: Session = Depends(get_db)) -> TokenResponse:
    user = (
        db.query(User)
        .filter(or_(User.username == payload.username_or_email, User.email == payload.username_or_email))
        .first()
    )
    if not user or not verify_password(payload.password, user.hashed_password):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User account is disabled")

    roles = get_user_roles(db, user.id)
    access_token = create_access_token(user.id, roles)
    refresh_token = create_refresh_token(user.id)

    secure_cookie = settings.APP_ENV == "production"
    response.set_cookie(
        key="sx_access_token",
        value=access_token,
        httponly=True,
        samesite="lax",
        secure=secure_cookie,
        max_age=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )
    response.set_cookie(
        key="sx_refresh_token",
        value=refresh_token,
        httponly=True,
        samesite="lax",
        secure=secure_cookie,
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400,
    )

    record_audit_log(
        db,
        user_id=user.id,
        action="user.login",
        resource_type="user",
        resource_id=user.id,
        ip_address=request.client.host if request.client else None,
        details={"username": user.username},
    )
    db.commit()
    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in_minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES,
    )


@router.post("/refresh", response_model=TokenResponse)
def refresh_tokens(
    response: Response,
    payload: Optional[RefreshRequest] = None,
    refresh_cookie: Optional[str] = Cookie(default=None, alias="sx_refresh_token"),
    db: Session = Depends(get_db),
) -> TokenResponse:
    token = (payload.refresh_token if payload else None) or refresh_cookie
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token required")
    try:
        decoded = decode_token(token)
        if decoded.get("type") != "refresh":
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token type")
        user_id = decoded.get("sub")
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired refresh token") from exc

    user = db.query(User).filter(User.id == user_id, User.is_active == True).first()  # noqa: E712
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")

    roles = get_user_roles(db, user.id)
    new_access = create_access_token(user.id, roles)
    new_refresh = create_refresh_token(user.id)
    secure_cookie = settings.APP_ENV == "production"
    response.set_cookie("sx_access_token", new_access, httponly=True, samesite="lax", secure=secure_cookie)
    response.set_cookie("sx_refresh_token", new_refresh, httponly=True, samesite="lax", secure=secure_cookie)
    return TokenResponse(
        access_token=new_access,
        refresh_token=new_refresh,
        expires_in_minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES,
    )


@router.post("/logout")
def logout(response: Response, request: Request, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    response.delete_cookie("sx_access_token")
    response.delete_cookie("sx_refresh_token")
    record_audit_log(
        db,
        user_id=current_user.id,
        action="user.logout",
        resource_type="user",
        resource_id=current_user.id,
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    return {"status": "logged_out"}


@router.get("/me", response_model=UserProfileResponse)
def get_me(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> UserProfileResponse:
    return UserProfileResponse(
        id=current_user.id,
        email=current_user.email,
        username=current_user.username,
        full_name=current_user.full_name,
        is_active=current_user.is_active,
        roles=get_user_roles(db, current_user.id),
        created_at=current_user.created_at,
    )


@router.get("/audit-logs")
def list_audit_logs(
    limit: int = 50,
    offset: int = 0,
    search: Optional[str] = None,
    action: Optional[str] = None,
    resource_type: Optional[str] = None,
    user_id: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    _: User = Depends(require_roles(["admin", "analyst", "researcher"])),
    db: Session = Depends(get_db),
) -> dict:
    from datetime import datetime, timezone

    unfiltered_total = db.query(AuditLog).count()
    security_event_count = db.query(AuditLog).filter(AuditLog.action.like("user.%")).count()
    latest_row = db.query(AuditLog).order_by(AuditLog.created_at.desc()).first()

    query = db.query(AuditLog)
    if action:
        query = query.filter(AuditLog.action == action)
    if resource_type:
        query = query.filter(AuditLog.resource_type == resource_type)
    if user_id:
        query = query.filter(AuditLog.user_id == user_id)
    if date_from:
        try:
            dt_from = datetime.fromisoformat(date_from)
            if dt_from.tzinfo is None:
                dt_from = dt_from.replace(tzinfo=timezone.utc)
            query = query.filter(AuditLog.created_at >= dt_from)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid date_from format; expected ISO-8601")
    if date_to:
        try:
            dt_to = datetime.fromisoformat(date_to)
            if dt_to.tzinfo is None:
                dt_to = dt_to.replace(tzinfo=timezone.utc)
            query = query.filter(AuditLog.created_at <= dt_to)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid date_to format; expected ISO-8601")
    if search and search.strip():
        term = f"%{search.strip()}%"
        matching_user_ids = [u.id for u in db.query(User.id).filter(User.username.ilike(term)).all()]
        clauses = [
            AuditLog.action.ilike(term),
            AuditLog.resource_type.ilike(term),
            AuditLog.resource_id.ilike(term),
            AuditLog.ip_address.ilike(term),
            AuditLog.entry_hash.ilike(term),
        ]
        if matching_user_ids:
            clauses.append(AuditLog.user_id.in_(matching_user_ids))
        query = query.filter(or_(*clauses))

    total = query.count()
    items = query.order_by(AuditLog.created_at.desc()).offset(max(offset, 0)).limit(min(max(limit, 1), 200)).all()

    user_ids = {item.user_id for item in items if item.user_id}
    users_by_id = (
        {u.id: u.username for u in db.query(User).filter(User.id.in_(user_ids)).all()}
        if user_ids
        else {}
    )

    distinct_actions = [r[0] for r in db.query(AuditLog.action).distinct().order_by(AuditLog.action).all()]
    distinct_resources = [r[0] for r in db.query(AuditLog.resource_type).distinct().order_by(AuditLog.resource_type).all()]
    actor_rows = db.query(User.id, User.username).order_by(User.username).all()

    return {
        "total": total,
        "unfiltered_total": unfiltered_total,
        "security_event_count": security_event_count,
        "latest_created_at": latest_row.created_at.isoformat() if latest_row else None,
        "facets": {
            "actions": distinct_actions,
            "resource_types": distinct_resources,
            "actors": [{"id": uid, "username": uname} for uid, uname in actor_rows],
        },
        "items": [
            {
                "id": item.id,
                "user_id": item.user_id,
                "actor_username": users_by_id.get(item.user_id) if item.user_id else None,
                "action": item.action,
                "resource_type": item.resource_type,
                "resource_id": item.resource_id,
                "ip_address": item.ip_address,
                "details": item.details_json,
                "prev_hash": item.prev_hash,
                "entry_hash": item.entry_hash,
                "created_at": item.created_at.isoformat(),
            }
            for item in items
        ],
    }


@router.get("/audit-logs/verify-chain")
def verify_audit_hash_chain(
    _: User = Depends(require_roles(["admin", "analyst", "researcher"])),
    db: Session = Depends(get_db),
) -> dict:
    """Read-only verification of internal SHA-256 hash-chain consistency across persisted audit_logs."""
    rows = db.query(AuditLog).order_by(asc(AuditLog.created_at), asc(AuditLog.id)).all()
    broken_links: list[dict] = []
    hash_mismatches: list[dict] = []

    expected_prev: Optional[str] = None
    for idx, row in enumerate(rows):
        if idx > 0 and row.prev_hash != expected_prev:
            broken_links.append(
                {
                    "id": row.id,
                    "created_at": row.created_at.isoformat(),
                    "expected_prev_hash": expected_prev,
                    "actual_prev_hash": row.prev_hash,
                }
            )
        recomputed = compute_entry_hash(
            row.prev_hash,
            row.action,
            row.resource_type,
            row.resource_id,
            row.details_json or {},
        )
        if recomputed != row.entry_hash:
            hash_mismatches.append(
                {
                    "id": row.id,
                    "created_at": row.created_at.isoformat(),
                    "stored_entry_hash": row.entry_hash,
                    "recomputed_entry_hash": recomputed,
                }
            )
        expected_prev = row.entry_hash

    return {
        "checked_entries": len(rows),
        "valid": len(broken_links) == 0 and len(hash_mismatches) == 0,
        "broken_links": broken_links,
        "hash_mismatches": hash_mismatches,
        "head_entry_hash": rows[-1].entry_hash if rows else None,
        "verification_scope": "internal_sqlite_sha256_hash_chain",
        "note": (
            "Verifies internal SHA-256 prev_hash/entry_hash consistency across persisted audit_logs. "
            "Separate from external HMAC-signed integrity anchoring (integrity_anchors.jsonl) used by v2.4 experiment runs."
        ),
    }


@router.get("/users")
def list_users_and_roles(
    _: User = Depends(require_roles(["admin"])),
    db: Session = Depends(get_db),
) -> dict:
    """Read-only user and RBAC role listing for administrators (excludes password hashes)."""
    ensure_default_roles(db)
    users = db.query(User).order_by(User.created_at.asc()).all()
    roles = db.query(Role).order_by(Role.name.asc()).all()
    return {
        "users": [
            {
                "id": u.id,
                "email": u.email,
                "username": u.username,
                "full_name": u.full_name,
                "is_active": u.is_active,
                "roles": get_user_roles(db, u.id),
                "created_at": u.created_at.isoformat(),
            }
            for u in users
        ],
        "roles": [{"name": r.name, "description": r.description} for r in roles],
    }
