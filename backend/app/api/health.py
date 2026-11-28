"""Health endpoints (intentionally public, not rate limited).

* ``GET /health``: liveness. No dependencies; used as Render's health check.
* ``GET /health/ready``: readiness. Checks that the policy loads and, when
  Firebase is configured, that the Firebase Admin app initialises. It makes
  no network call and no Firestore read or write, so frequent probes cost
  nothing. Failures are reported by component name only; error details go to
  the server log, never to the caller.
"""

import logging

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from ..core.config import get_settings

router = APIRouter(tags=["Health"])
settings = get_settings()
logger = logging.getLogger("agentshield.health")


@router.get("/health")
def health() -> dict[str, str]:
    """Returns application name, status, and version."""
    return {
        "name": settings.application_name,
        "status": "healthy",
        "version": settings.application_version,
    }


@router.get("/health/ready")
def readiness() -> JSONResponse:
    checks: dict[str, str] = {}
    try:
        from ..core.policy_loader import load_policy

        load_policy()
        checks["policy"] = "ok"
    except Exception:
        logger.exception("readiness: policy failed to load")
        checks["policy"] = "error"

    try:
        from ..core.firebase import get_firebase_app
        from ..core.firebase_config import firebase_target

        if firebase_target(settings) == "none":
            checks["firebase"] = "not_configured"
        else:
            checks["firebase"] = "ok" if get_firebase_app() is not None else "error"
    except Exception:
        logger.exception("readiness: Firebase Admin failed to initialise")
        checks["firebase"] = "error"

    ready = all(value != "error" for value in checks.values())
    return JSONResponse(
        status_code=200 if ready else 503,
        content={"status": "ready" if ready else "not_ready", "checks": checks},
    )
