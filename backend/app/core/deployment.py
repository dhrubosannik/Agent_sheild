"""Startup validation for deployed environments (staging and production).

Staging and production get the same safety checks: a staging deployment is
publicly reachable and, in this project, uses the shared Firebase project, so
it must not run with development shortcuts. A RuntimeError at import time
makes the service fail to start (Render then keeps the previous deploy live)
instead of serving with an unsafe configuration.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from .config import Settings

KNOWN_ENVIRONMENTS = ("development", "test", "staging", "production")
DEPLOYED_ENVIRONMENTS = ("staging", "production")
LOCAL_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "::1", "[::1]"}


def environment_name(settings: Settings) -> str:
    return settings.environment.strip().lower()


def is_deployed(settings: Settings) -> bool:
    return environment_name(settings) in DEPLOYED_ENVIRONMENTS


def cors_origin_list(settings: Settings) -> list[str]:
    return [origin.strip() for origin in settings.cors_origins.split(",") if origin.strip()]


def api_docs_enabled(settings: Settings) -> bool:
    """Swagger UI, ReDoc and /openapi.json: on locally, off when deployed
    unless ENABLE_API_DOCS=true is set explicitly."""
    if settings.enable_api_docs is not None:
        return settings.enable_api_docs
    return not is_deployed(settings)


def _origin_problem(origin: str) -> str | None:
    if origin == "*" or "*" in origin:
        return "wildcard origins are not allowed"
    parts = urlsplit(origin)
    if parts.scheme != "https":
        return "must use https://"
    host = (parts.hostname or "").lower()
    if not host:
        return "has no host"
    if host in LOCAL_HOSTS or host.endswith(".localhost"):
        return "is a local development origin"
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        return "must be a bare origin (scheme://host[:port]) without a path"
    return None


def deployment_errors(settings: Settings) -> list[str]:
    """Returns every problem with a deployed configuration (empty if fine)."""
    env = environment_name(settings)
    errors: list[str] = []
    if env not in KNOWN_ENVIRONMENTS:
        errors.append(
            f"ENVIRONMENT must be one of {', '.join(KNOWN_ENVIRONMENTS)} (got {settings.environment!r})."
        )
        return errors
    if env not in DEPLOYED_ENVIRONMENTS:
        return errors

    label = f"ENVIRONMENT={env}"
    if settings.firebase_target.strip().lower() != "cloud":
        errors.append(f"{label} requires FIREBASE_TARGET=cloud.")
    if settings.database_mode.strip().lower() != "firestore":
        errors.append(f"{label} requires DATABASE_MODE=firestore (SQLite is local-only and not durable on Render).")
    if not settings.firebase_auth_required:
        errors.append(f"{label} requires FIREBASE_AUTH_REQUIRED=true.")
    if settings.dev_auth_identities.strip():
        errors.append(f"DEV_AUTH_IDENTITIES must not be set when {label}.")
    if settings.dev_auth_allow_remote:
        errors.append(f"DEV_AUTH_ALLOW_REMOTE must be false when {label}.")
    if settings.rate_limit_fail_open:
        errors.append(f"RATE_LIMIT_FAIL_OPEN must be false when {label}.")
    if settings.trusted_proxy_count < 1:
        errors.append(
            f"{label} runs behind the platform's proxy: set TRUSTED_PROXY_COUNT (Render: 1), "
            "otherwise every client shares the proxy's rate-limit budget."
        )
    if settings.firebase_auth_emulator_host or settings.firestore_emulator_host:
        errors.append(f"Emulator hosts must not be set when {label}.")

    origins = cors_origin_list(settings)
    if env == "production" and not origins:
        errors.append(f"{label} requires CORS_ORIGINS (the dashboard's https:// origin).")
    for origin in origins:
        problem = _origin_problem(origin)
        if problem:
            errors.append(f"CORS origin {origin!r} {problem}.")
    return errors


def validate_deployment_configuration(settings: Settings) -> None:
    errors = deployment_errors(settings)
    if errors:
        raise RuntimeError("Unsafe deployment configuration:\n- " + "\n- ".join(errors))
