import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI, Depends, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from app.audit.monitor import monitor
from app.core.config import is_weak_key, settings
from app.core.database import SessionLocal, engine, get_db, is_database_down
from app.core.limits import BodyLimitMiddleware
from app.core.migrate import require_current
from app.core.middleware import IPSFirewallMiddleware, IPSFirewallCache
from app.utils.untrusted import protect_logs
from app.api.v1.auth import router as auth_router
from app.api.v1.events import router as events_router
from app.api.v1.detections import router as detections_router
from app.api.v1.incidents import router as incidents_router
from app.api.v1.audit import router as audit_router
from app.api.v1.grc import router as grc_router
from app.api.v1.ips import router as ips_router
from app.api.v1.risk import router as risk_router
from app.api.v1.metrics import router as metrics_router
from app.api.v1.lab_results import router as lab_results_router
from app.detection.engine import backlog
from app.risk.engine import refresh_ranks

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Loads what the server needs before it answers anything: block list and unfinished events. Without the database it does
    not start (fail closed): it would not know who is blocked."""
    protect_logs()
    if is_weak_key(settings.SECRET_KEY):
        raise RuntimeError("SECRET_KEY is missing, too short or the public example, so anyone could sign a login. Run: python scripts/mfa.py key")
    require_current(engine)
    if not settings.AUDIT_SIGNING_KEY:
        logging.getLogger("bankshield.audit").warning("No AUDIT_SIGNING_KEY: the audit log is chained but not signed. Run scripts/audit_log.py key")
    with SessionLocal() as db:
        refresh_ranks(db)
        backlog.load(db)
    if not IPSFirewallCache.sync_cache(force=True):
        raise RuntimeError("The block list could not be loaded")
    backlog.start(SessionLocal)
    monitor.start(SessionLocal)
    logging.getLogger("uvicorn.error").info("Rules that group alerts into incidents: version %s", settings.CORRELATION_VERSION)
    yield
    monitor.stop()
    backlog.stop()

app = FastAPI(
    title=settings.PROJECT_NAME,
    openapi_url=f"{settings.API_V1_STR}/openapi.json",
    docs_url=f"{settings.API_V1_STR}/docs",
    redoc_url=f"{settings.API_V1_STR}/redoc",
    lifespan=lifespan
)

@app.exception_handler(SQLAlchemyError)
def database_error(request, error):
    """Database down: refuse (nobody is logged in and nothing is done without it), and say that it is worth trying again."""
    if not is_database_down(error):
        raise error
    logging.getLogger("bankshield.database").error("%s %r refused, the database is down: %s", request.method, request.url.path, type(error).__name__)
    return JSONResponse({"detail": "The database is not available. Try again later."}, status.HTTP_503_SERVICE_UNAVAILABLE, {"Retry-After": "5"})

@app.exception_handler(ValueError)
def nul_character(request, error):
    """PostgreSQL cannot store or compare text with a NUL character (G62). Any other ValueError stays a fault of ours."""
    if "NUL" not in str(error):
        raise error
    return JSONResponse({"detail": "Text with a NUL character is not accepted."}, 422)

@app.exception_handler(RequestValidationError)
def invalid_request(request, error):
    """Says what is wrong without repeating the input: it can hold a password, or a value that JSON cannot express."""
    detail = [{k: e[k] for k in ("type", "loc", "msg")} for e in error.errors()]
    if request.url.path == f"{settings.API_V1_STR}/events" and request.method == "POST":
        # The sender has a valid token, so this is an event we will never see.
        logging.getLogger("bankshield.ingest").warning("Refused an invalid event: %s", [(d["loc"], d["msg"]) for d in detail][:5])
    return JSONResponse({"detail": detail}, 422)

# Innermost: a blocked client is refused before its body is read
app.add_middleware(BodyLimitMiddleware)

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
app.include_router(metrics_router, prefix=settings.API_V1_STR)
app.include_router(lab_results_router, prefix=settings.API_V1_STR)

@app.get("/health", status_code=status.HTTP_200_OK, tags=["Health"])
def health_check(db: Session = Depends(get_db)):
    """Verifies that the API service and PostgreSQL database are healthy."""
    try:
        db.execute(text("SELECT 1"))
    except SQLAlchemyError:
        return JSONResponse({"status": "unhealthy", "service": settings.PROJECT_NAME, "database": "unreachable"}, status.HTTP_503_SERVICE_UNAVAILABLE)
    return {
        "status": "healthy",
        "service": settings.PROJECT_NAME,
        "database": "connected"
    }
