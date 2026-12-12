import uuid
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from app.api.v1 import (
    adversarial,
    auth,
    correlation,
    datasets,
    detection,
    events,
    experiments,
    health,
    ingestion,
    investigations,
    overview,
    provenance,
)
from app.core.config import settings
from app.core.logging import request_id_ctx, setup_logging
from app.database.base import Base
from app.database.migrations import ensure_v24_schema
from app.database.session import SessionLocal, engine
from app.experiments.integrity import reconcile_pending_anchors
import app.models  # noqa: F401

setup_logging()
limiter = Limiter(key_func=get_remote_address, default_limits=["120/minute"])


@asynccontextmanager
async def lifespan(_: FastAPI):
    settings.ensure_dirs()
    Base.metadata.create_all(bind=engine)
    ensure_v24_schema(engine)
    with SessionLocal() as db:
        reconcile_pending_anchors(db)
    yield


app = FastAPI(
    title="SentinelX API",
    version=settings.APP_VERSION,
    description="Provenance-Aware Dual-Channel AI Framework for Injection-Resilient Cybersecurity Log Analysis",
    lifespan=lifespan,
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def add_security_and_request_id(request: Request, call_next):
    rid = request.headers.get("X-Request-ID") or str(uuid.uuid4())
    token = request_id_ctx.set(rid)
    try:
        response = await call_next(request)
        response.headers["X-Request-ID"] = rid
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
        return response
    finally:
        request_id_ctx.reset(token)


API_PREFIX = "/api/v1"
app.include_router(health.router, prefix=API_PREFIX)
app.include_router(auth.router, prefix=API_PREFIX)
app.include_router(overview.router, prefix=API_PREFIX)
app.include_router(datasets.router, prefix=API_PREFIX)
app.include_router(ingestion.router, prefix=API_PREFIX)
app.include_router(events.router, prefix=API_PREFIX)
app.include_router(provenance.router, prefix=API_PREFIX)
app.include_router(detection.router, prefix=API_PREFIX)
app.include_router(correlation.router, prefix=API_PREFIX)
app.include_router(adversarial.router, prefix=API_PREFIX)
app.include_router(investigations.router, prefix=API_PREFIX)
app.include_router(experiments.router, prefix=API_PREFIX)
