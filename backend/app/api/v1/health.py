from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.config import settings
from app.database.session import get_db
from app.models.auth import User

router = APIRouter(tags=["Health"])


@router.get("/health")
def health_check(db: Session = Depends(get_db)) -> dict:
    db_ok = False
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False

    return {
        "status": "healthy" if db_ok else "degraded",
        "service": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "database": "connected" if db_ok else "unreachable",
        "llm_provider": settings.LLM_PROVIDER,
    }


@router.get("/health/system-info")
def system_info(
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    """Read-only non-secret operational, security, and provider configuration metadata."""
    db_ok = False
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False

    db_url = settings.DATABASE_URL or ""
    db_type = "sqlite" if db_url.startswith("sqlite") else ("postgresql" if "postgres" in db_url else "other")

    provider = (settings.LLM_PROVIDER or "offline").lower().strip()
    gemini_configured = bool(settings.GEMINI_API_KEY)
    openai_configured = bool(settings.OPENAI_COMPATIBLE_API_KEY and settings.OPENAI_COMPATIBLE_BASE_URL)
    if provider in ("", "offline"):
        provider_status = "offline_deterministic"
        provider_error = None
    elif provider == "gemini":
        provider_status = "configured_untested" if gemini_configured else "misconfigured_missing_key"
        provider_error = None if gemini_configured else "LLM_PROVIDER='gemini' requires GEMINI_API_KEY."
    elif provider == "openai_compatible":
        provider_status = "configured_untested" if openai_configured else "misconfigured_missing_credentials"
        provider_error = (
            None
            if openai_configured
            else "LLM_PROVIDER='openai_compatible' requires OPENAI_COMPATIBLE_API_KEY and OPENAI_COMPATIBLE_BASE_URL."
        )
    else:
        provider_status = "unsupported_provider"
        provider_error = f"Unsupported LLM_PROVIDER '{settings.LLM_PROVIDER}'."

    return {
        "application": {
            "service": settings.APP_NAME,
            "version": settings.APP_VERSION,
            "environment": settings.APP_ENV,
            "max_upload_mb": settings.MAX_UPLOAD_MB,
        },
        "database": {
            "status": "connected" if db_ok else "unreachable",
            "type": db_type,
        },
        "security": {
            "auth_scheme": "JWT (HS256) + HttpOnly Cookies",
            "password_hashing": "Argon2id",
            "min_password_length": 8,
            "access_token_expire_minutes": settings.ACCESS_TOKEN_EXPIRE_MINUTES,
            "refresh_token_expire_days": settings.REFRESH_TOKEN_EXPIRE_DAYS,
            "secure_cookie_mode": settings.APP_ENV == "production",
            "rbac_roles": ["admin", "analyst", "researcher", "viewer"],
        },
        "llm_provider": {
            "active_provider": settings.LLM_PROVIDER,
            "offline_deterministic_mode": provider in ("", "offline"),
            "status": provider_status,
            "configuration_error": provider_error,
            "gemini_configured": gemini_configured,
            "gemini_model": settings.GEMINI_MODEL if provider == "gemini" or gemini_configured else None,
            "openai_compatible_configured": openai_configured,
            "openai_compatible_model": settings.OPENAI_COMPATIBLE_MODEL or None,
            "silent_fallback_disabled": True,
        },
    }
