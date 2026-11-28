"""Phase 14: staging/production startup validation, docs exposure, CORS,
health probes, correlation IDs and the access log."""

import importlib
import json
import logging
from pathlib import Path

from fastapi.testclient import TestClient
import pytest
import yaml

from backend.app.core.auth import _dev_mode, validate_auth_configuration
from backend.app.core.config import LOCAL_DEV_CORS_ORIGINS, Settings, get_settings
from backend.app.core.deployment import api_docs_enabled, cors_origin_list, deployment_errors, validate_deployment_configuration
from backend.app.core.rate_limit import InMemoryRateLimiter, validate_rate_limit_configuration
from backend.app.core.security_middleware import ACCESS_LOGGER_NAME, SecurityHardeningMiddleware, correlation_id_from

ROOT = Path(__file__).resolve().parents[2]
SHARED_ID = "agentsheild-febd5"
STAGING_ORIGIN = "https://agentshield-staging.vercel.app"


def _staging(**overrides) -> Settings:
    values = dict(
        _env_file=None,
        environment="staging",
        firebase_target="cloud",
        firebase_project_id=SHARED_ID,
        firebase_cloud_project_confirm=SHARED_ID,
        database_mode="firestore",
        firebase_auth_required=True,
        rate_limit_backend="firestore",
        trusted_proxy_count=1,
        dev_auth_identities="",
        cors_origins=STAGING_ORIGIN,
    )
    values.update(overrides)
    return Settings(**values)


def test_valid_staging_configuration_passes() -> None:
    assert deployment_errors(_staging()) == []
    validate_auth_configuration(_staging())
    validate_rate_limit_configuration(_staging())


@pytest.mark.parametrize("environment", ["staging", "production", "Staging "])
@pytest.mark.parametrize(
    "override, message",
    [
        ({"database_mode": "sqlite"}, "DATABASE_MODE=firestore"),
        ({"firebase_target": "emulator"}, "FIREBASE_TARGET=cloud"),
        ({"firebase_target": "none"}, "FIREBASE_TARGET=cloud"),
        ({"firebase_auth_required": False}, "FIREBASE_AUTH_REQUIRED=true"),
        ({"dev_auth_identities": "x:ADMIN"}, "DEV_AUTH_IDENTITIES"),
        ({"dev_auth_allow_remote": True}, "DEV_AUTH_ALLOW_REMOTE"),
        ({"rate_limit_fail_open": True}, "RATE_LIMIT_FAIL_OPEN"),
        ({"trusted_proxy_count": 0}, "TRUSTED_PROXY_COUNT"),
        ({"firestore_emulator_host": "127.0.0.1:8080"}, "Emulator hosts"),
        ({"cors_origins": "*"}, "wildcard"),
        ({"cors_origins": "https://*.vercel.app"}, "wildcard"),
        ({"cors_origins": "http://agentshield-staging.vercel.app"}, "https://"),
        ({"cors_origins": "http://localhost:5173"}, "https://"),
        ({"cors_origins": "http://127.0.0.1:5173"}, "https://"),
        ({"cors_origins": f"{STAGING_ORIGIN},http://localhost:5173"}, "https://"),
        ({"cors_origins": "https://localhost:5173"}, "local development origin"),
        ({"cors_origins": "https://127.0.0.1"}, "local development origin"),
        ({"cors_origins": f"{STAGING_ORIGIN}/app"}, "bare origin"),
    ],
)
def test_unsafe_deployed_configuration_is_refused(environment, override, message) -> None:
    errors = deployment_errors(_staging(environment=environment, **override))
    assert any(message in error for error in errors), errors
    with pytest.raises(RuntimeError):
        validate_deployment_configuration(_staging(environment=environment, **override))


def test_development_defaults_to_localhost_cors_origins(monkeypatch) -> None:
    monkeypatch.delenv("CORS_ORIGINS", raising=False)
    dev_settings = Settings(_env_file=None, environment="development")
    assert dev_settings.cors_origins == LOCAL_DEV_CORS_ORIGINS
    assert cors_origin_list(dev_settings) == ["http://127.0.0.1:5173", "http://localhost:5173"]
    assert deployment_errors(dev_settings) == []


def test_staging_allows_empty_and_unset_cors_origins(monkeypatch) -> None:
    monkeypatch.delenv("CORS_ORIGINS", raising=False)
    unset_staging = Settings(
        _env_file=None,
        environment="staging",
        firebase_target="cloud",
        firebase_project_id=SHARED_ID,
        firebase_cloud_project_confirm=SHARED_ID,
        database_mode="firestore",
        firebase_auth_required=True,
        rate_limit_backend="firestore",
        trusted_proxy_count=1,
    )
    assert unset_staging.cors_origins == ""
    assert cors_origin_list(unset_staging) == []
    assert deployment_errors(unset_staging) == []
    validate_deployment_configuration(unset_staging)

    empty_staging = _staging(cors_origins="  ")
    assert cors_origin_list(empty_staging) == []
    assert deployment_errors(empty_staging) == []
    validate_deployment_configuration(empty_staging)


@pytest.mark.parametrize("cors_value", ["", "   ", None])
def test_production_requires_non_empty_cors_origins(monkeypatch, cors_value) -> None:
    monkeypatch.delenv("CORS_ORIGINS", raising=False)
    kwargs = dict(
        _env_file=None,
        environment="production",
        firebase_target="cloud",
        firebase_project_id=SHARED_ID,
        database_mode="firestore",
        firebase_auth_required=True,
        rate_limit_backend="firestore",
        trusted_proxy_count=1,
    )
    if cors_value is not None:
        kwargs["cors_origins"] = cors_value
    prod_settings = Settings(**kwargs)
    assert cors_origin_list(prod_settings) == []
    errors = deployment_errors(prod_settings)
    assert any("requires CORS_ORIGINS" in error for error in errors), errors
    with pytest.raises(RuntimeError, match="requires CORS_ORIGINS"):
        validate_deployment_configuration(prod_settings)


def test_unknown_environment_is_refused() -> None:
    assert any("ENVIRONMENT must be one of" in e for e in deployment_errors(_staging(environment="prod")))


def test_development_is_not_subject_to_deployed_checks() -> None:
    assert deployment_errors(Settings(_env_file=None)) == []


def test_development_identities_cannot_work_in_staging() -> None:
    # Even if FIREBASE_AUTH_REQUIRED were false, staging never enters dev mode.
    assert _dev_mode(_staging(firebase_auth_required=False)) is False
    assert _dev_mode(Settings(_env_file=None, environment="development")) is True
    with pytest.raises(RuntimeError, match="DEV_AUTH_IDENTITIES"):
        validate_auth_configuration(_staging(dev_auth_identities="local-admin:ADMIN"))


def test_memory_rate_limiter_needs_acknowledgement_in_staging() -> None:
    with pytest.raises(RuntimeError):
        validate_rate_limit_configuration(_staging(rate_limit_backend="memory"))
    validate_rate_limit_configuration(_staging(rate_limit_backend="memory", rate_limit_single_instance=True))


def test_api_docs_default_off_when_deployed() -> None:
    assert api_docs_enabled(_staging()) is False
    assert api_docs_enabled(Settings(_env_file=None)) is True
    assert api_docs_enabled(_staging(enable_api_docs=True)) is True


def test_render_blueprint_values_pass_validation() -> None:
    """The committed render.yaml, with the dashboard-entered values filled in,
    must be accepted by the same startup validation Render will run."""
    blueprint = yaml.safe_load((ROOT / "render.yaml").read_text())
    (service,) = blueprint["services"]
    assert service["healthCheckPath"] == "/health"
    assert "--host 0.0.0.0" in service["startCommand"] and "--port $PORT" in service["startCommand"]
    assert "requirements-dev" not in service["buildCommand"]
    env = {}
    for item in service["envVars"]:
        if item.get("sync") is False:
            continue
        env[item["key"].lower()] = item["value"]
    assert "pytest" not in (ROOT / "backend" / "requirements.txt").read_text()
    entered = {"firebase_project_id": SHARED_ID, "firebase_cloud_project_confirm": SHARED_ID, "cors_origins": STAGING_ORIGIN}
    settings = Settings(_env_file=None, **{k: v for k, v in env.items() if k not in {"python_version", "google_application_credentials"}}, **entered)
    assert settings.environment == "staging"
    assert deployment_errors(settings) == []
    validate_rate_limit_configuration(settings)
    validate_auth_configuration(settings)
    assert api_docs_enabled(settings) is False
    # Blueprint also passes staging startup validation before Vercel CORS_ORIGINS is added.
    pre_vercel = Settings(
        _env_file=None,
        **{k: v for k, v in env.items() if k not in {"python_version", "google_application_credentials"}},
        firebase_project_id=SHARED_ID,
        firebase_cloud_project_confirm=SHARED_ID,
    )
    assert cors_origin_list(pre_vercel) == []
    assert deployment_errors(pre_vercel) == []
    # No secret material in the blueprint.
    text = (ROOT / "render.yaml").read_text()
    assert "PRIVATE KEY" not in text and "private_key" not in text


def test_correlation_id_is_sanitised() -> None:
    assert correlation_id_from({b"x-correlation-id": b"abc-123_X.y:z"}) == "abc-123_X.y:z"
    for bad in (b"has space", b"new\nline", b"<script>", b"x" * 129, b""):
        generated = correlation_id_from({b"x-correlation-id": bad})
        assert generated != bad.decode("latin-1") and len(generated) == 36


def _probe_app(limit: int):
    from fastapi import FastAPI

    app = FastAPI()

    @app.get("/health")
    def health():
        return {"ok": True}

    @app.get("/api/v1/thing")
    def thing():
        return {"ok": True}

    limiter = InMemoryRateLimiter(limit, 60)
    app.add_middleware(SecurityHardeningMiddleware, limiter=limiter)
    return app, limiter


def test_health_probes_do_not_consume_the_rate_limit() -> None:
    app, limiter = _probe_app(limit=2)
    client = TestClient(app)
    assert all(client.get("/health").status_code == 200 for _ in range(20))
    assert limiter._hits == {}
    assert [client.get("/api/v1/thing").status_code for _ in range(3)] == [200, 200, 429]
    assert client.get("/health").status_code == 200


def test_access_log_has_no_secrets(caplog) -> None:
    app, _ = _probe_app(limit=100)
    client = TestClient(app)
    logger = logging.getLogger(ACCESS_LOGGER_NAME)
    logger.propagate = True
    try:
        with caplog.at_level(logging.INFO, logger=ACCESS_LOGGER_NAME):
            response = client.get(
                "/api/v1/thing?token=secret-query-value",
                headers={"Authorization": "Bearer secret-token-value", "X-Correlation-ID": "trace-1"},
            )
    finally:
        logger.propagate = False
    assert response.headers["x-correlation-id"] == "trace-1"
    lines = [json.loads(r.getMessage()) for r in caplog.records if r.name == ACCESS_LOGGER_NAME]
    assert lines and lines[-1]["correlation_id"] == "trace-1"
    assert lines[-1]["path"] == "/api/v1/thing" and lines[-1]["status"] == 200 and lines[-1]["method"] == "GET"
    assert "duration_ms" in lines[-1] and "client" in lines[-1]
    raw = caplog.text
    assert "secret-token-value" not in raw and "secret-query-value" not in raw


def _reload_main(monkeypatch, **env):
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    get_settings.cache_clear()
    import backend.app.main as main

    return importlib.reload(main)


@pytest.fixture
def restore_main():
    yield
    get_settings.cache_clear()
    import backend.app.main as main

    importlib.reload(main)


def test_docs_are_not_served_when_disabled(monkeypatch, restore_main) -> None:
    main = _reload_main(monkeypatch, ENABLE_API_DOCS="false")
    client = TestClient(main.app)
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404


def test_cors_is_restricted(monkeypatch, restore_main) -> None:
    main = _reload_main(monkeypatch, CORS_ORIGINS="https://dashboard.example.org")
    client = TestClient(main.app)
    allowed = client.options(
        "/api/v1/events",
        headers={
            "Origin": "https://dashboard.example.org",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "authorization",
        },
    )
    assert allowed.status_code == 200
    assert allowed.headers["access-control-allow-origin"] == "https://dashboard.example.org"
    assert "access-control-allow-credentials" not in allowed.headers
    denied = client.options(
        "/api/v1/events",
        headers={"Origin": "https://evil.example.net", "Access-Control-Request-Method": "GET"},
    )
    assert denied.status_code == 400
    assert "access-control-allow-origin" not in denied.headers
    odd_header = client.options(
        "/api/v1/events",
        headers={
            "Origin": "https://dashboard.example.org",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "x-custom-anything",
        },
    )
    assert odd_header.status_code == 400
    # Errors keep CORS headers, so the dashboard can show them.
    unauth = client.get("/api/v1/events", headers={"Origin": "https://dashboard.example.org"})
    assert unauth.status_code == 401
    assert unauth.headers["access-control-allow-origin"] == "https://dashboard.example.org"
    assert "x-correlation-id" in unauth.headers["access-control-expose-headers"].lower()


def test_staging_starts_with_empty_cors_and_denies_arbitrary_origins(restore_main, monkeypatch, tmp_path: Path) -> None:
    sa_file = tmp_path / "firebase-admin.json"
    sa_file.write_text("{}")
    monkeypatch.delenv("CORS_ORIGINS", raising=False)
    monkeypatch.setenv("AGENTSHIELD_TEST_MODE", "0")
    main = _reload_main(
        monkeypatch,
        ENVIRONMENT="staging",
        FIREBASE_TARGET="cloud",
        FIREBASE_PROJECT_ID=SHARED_ID,
        FIREBASE_CLOUD_PROJECT_CONFIRM=SHARED_ID,
        GOOGLE_APPLICATION_CREDENTIALS=str(sa_file),
        DATABASE_MODE="firestore",
        FIREBASE_AUTH_REQUIRED="true",
        RATE_LIMIT_BACKEND="memory",
        RATE_LIMIT_SINGLE_INSTANCE="true",
        TRUSTED_PROXY_COUNT="1",
        DEV_AUTH_IDENTITIES="",
    )
    assert cors_origin_list(main.settings) == []
    client = TestClient(main.app)

    assert client.get("/health").status_code == 200
    for origin in ("https://evil.example.net", "http://localhost:5173", "https://agentshield-staging.vercel.app"):
        preflight = client.options(
            "/api/v1/events",
            headers={"Origin": origin, "Access-Control-Request-Method": "GET"},
        )
        assert preflight.status_code == 400
        assert "access-control-allow-origin" not in preflight.headers

        unauth = client.get("/api/v1/me", headers={"Origin": origin})
        assert unauth.status_code == 401
        assert "access-control-allow-origin" not in unauth.headers


def test_readiness_endpoint(monkeypatch, restore_main) -> None:
    main = _reload_main(monkeypatch)
    client = TestClient(main.app)
    response = client.get("/health/ready")
    assert response.status_code == 200
    assert response.json()["checks"]["policy"] == "ok"


def test_public_route_inventory() -> None:
    """Every API operation in the schema, called without credentials, is
    refused with 401, except the intentionally public health routes. A new
    route without a role dependency fails this test."""
    from backend.app.main import app

    public = {"/health", "/health/ready"}
    client = TestClient(app)
    operations = 0
    for path, methods in app.openapi()["paths"].items():
        concrete = path.replace("{", "").replace("}", "")
        for method in methods:
            operations += 1
            response = client.request(method.upper(), concrete, json={})
            if path in public:
                assert response.status_code == 200, path
            else:
                assert response.status_code == 401, (method, path, response.status_code)
    assert operations >= 10
