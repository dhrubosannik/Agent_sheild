"""Identity endpoint used for dashboard navigation (display only)."""

from fastapi.testclient import TestClient
import pytest

from backend.app.core.config import get_settings
from backend.app.main import app


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(get_settings(), "dev_auth_identities", "a:ADMIN,r:REVIEWER,v:VIEWER")
    with TestClient(app, client=("127.0.0.1", 1)) as c:
        yield c


@pytest.mark.parametrize("user,role,can_decide", [("a", "ADMIN", True), ("r", "REVIEWER", True), ("v", "VIEWER", False)])
def test_me_reports_role_and_permissions(client, user, role, can_decide) -> None:
    res = client.get("/api/v1/me", headers={"X-AgentShield-Dev-User": user})
    assert res.status_code == 200
    body = res.json()
    assert body["uid"] == f"dev:{user}" and body["role"] == role and body["auth_mode"] == "development"
    assert ("approvals:decide" in body["permissions"]) is can_decide
    assert ("settings:read" in body["permissions"]) is (role == "ADMIN")


def test_me_requires_authentication(client) -> None:
    assert client.get("/api/v1/me").status_code == 401


def test_hidden_ui_page_is_still_enforced_by_backend(client) -> None:
    """A VIEWER does not see the approval actions in the UI; calling the API
    directly is still refused by the backend."""
    res = client.post("/api/v1/approvals/apr-x/decision", headers={"X-AgentShield-Dev-User": "v"}, json={"decision": "APPROVED"})
    assert res.status_code == 403
