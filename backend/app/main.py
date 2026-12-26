import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI, Depends, status
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from sqlalchemy import text
from app.core.config import settings
from app.core.database import SessionLocal, engine, get_db
from app.core.migrate import require_current
from app.core.middleware import IPSFirewallMiddleware, IPSFirewallCache
from app.api.v1.auth import router as auth_router
from app.api.v1.events import router as events_router
from app.api.v1.detections import router as detections_router
from app.api.v1.incidents import router as incidents_router
from app.api.v1.audit import router as audit_router
from app.api.v1.grc import router as grc_router
from app.api.v1.ips import router as ips_router
from app.api.v1.risk import router as risk_router
from app.risk.engine import refresh_ranks

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Prime in-memory IPS firewall cache with active PostgreSQL ban records on startup."""
    require_current(engine)
    if not settings.AUDIT_SIGNING_KEY:
        logging.getLogger("bankshield.audit").warning("No AUDIT_SIGNING_KEY: the audit log is chained but not signed. Run scripts/audit_log.py key")
    with SessionLocal() as db:
        refresh_ranks(db)
    IPSFirewallCache.sync_cache(force=True)
    yield

app = FastAPI(
    title=settings.PROJECT_NAME,
    openapi_url=f"{settings.API_V1_STR}/openapi.json",
    docs_url=f"{settings.API_V1_STR}/docs",
    redoc_url=f"{settings.API_V1_STR}/redoc",
    lifespan=lifespan
)

# 1. Perimeter IPS Firewall Middleware (inspects client IP before reaching routes)
app.add_middleware(IPSFirewallMiddleware)

# 2. Enable CORS for React frontend on host / localhost (outermost wrapper so 403s include CORS headers)
if settings.BACKEND_CORS_ORIGINS:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.BACKEND_CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

# Include API Routers
app.include_router(auth_router, prefix=settings.API_V1_STR)
app.include_router(events_router, prefix=settings.API_V1_STR)
app.include_router(detections_router, prefix=settings.API_V1_STR)
app.include_router(incidents_router, prefix=settings.API_V1_STR)
app.include_router(audit_router, prefix=settings.API_V1_STR)
app.include_router(grc_router, prefix=settings.API_V1_STR)
app.include_router(ips_router, prefix=settings.API_V1_STR)
app.include_router(risk_router, prefix=settings.API_V1_STR)

@app.get("/health", status_code=status.HTTP_200_OK, tags=["Health"])
def health_check(db: Session = Depends(get_db)):
    """Verifies that the API service and PostgreSQL database are healthy."""
    db.execute(text("SELECT 1"))
    return {
        "status": "healthy",
        "service": settings.PROJECT_NAME,
        "database": "connected"
    }
