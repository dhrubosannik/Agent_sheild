"""AgentShield FastAPI application entrypoint."""

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
import logging
import sys

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .api.approvals import router as approvals_router
from .api.demo import router as demo_router
from .api.evaluation import router as evaluation_router
from .api.events import router as events_router
from .api.health import router as health_router
from .api.policies import router as policies_router
from .api.admin import router as admin_router
from .api.me import router as me_router
from .api.security_events import router as security_events_router
from .api.users import router as users_router
from .core.config import get_settings
from .core.security_middleware import ACCESS_LOGGER_NAME, CORRELATION_HEADER, SecurityHardeningMiddleware
from .core.auth import DEV_IDENTITY_HEADER, validate_auth_configuration
from .core.deployment import api_docs_enabled, cors_origin_list, is_deployed, validate_deployment_configuration
from .core.rate_limit import validate_rate_limit_configuration
from .core.firebase_config import enforce_firebase_configuration

settings = get_settings()
# Startup validation: any unsafe combination stops the process before it serves.
validate_deployment_configuration(settings)
enforce_firebase_configuration(settings)
validate_auth_configuration(settings)
validate_rate_limit_configuration(settings)


def _configure_access_log() -> None:
    logger = logging.getLogger(ACCESS_LOGGER_NAME)
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False


_configure_access_log()


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    # SQLite is initialised only in SQLite mode; in Firestore mode nothing is
    # written to the local disk.
    if settings.database_mode.lower() == "sqlite":
        from .storage.database import get_database

        get_database()
    yield


docs_enabled = api_docs_enabled(settings)
app = FastAPI(
    title=settings.application_name,
    version=settings.application_version,
    lifespan=lifespan,
    docs_url="/docs" if docs_enabled else None,
    redoc_url="/redoc" if docs_enabled else None,
    openapi_url="/openapi.json" if docs_enabled else None,
)

# Bearer tokens travel in the Authorization header, never in cookies, so
# credentialed CORS is not needed. The development identity header is only
# allowed where development identities can work at all.
allowed_headers = ["Authorization", "Content-Type", CORRELATION_HEADER]
if not is_deployed(settings):
    allowed_headers.append(DEV_IDENTITY_HEADER)
# Order: the last middleware added is the outermost. CORS is outermost so
# that rejections from the hardening middleware (413, 429, 503) still carry
# CORS headers and the dashboard can show the real error.
app.add_middleware(SecurityHardeningMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origin_list(settings),
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=allowed_headers,
    expose_headers=[CORRELATION_HEADER, "Retry-After"],
    max_age=600,
)

# Register routers
app.include_router(health_router)
app.include_router(evaluation_router)
app.include_router(events_router)
app.include_router(approvals_router)
app.include_router(policies_router)
app.include_router(demo_router)
app.include_router(admin_router)
app.include_router(me_router)
app.include_router(security_events_router)
app.include_router(users_router)
