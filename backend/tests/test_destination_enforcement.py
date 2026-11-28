"""Connection-time destination enforcement across HTTP integrations (Phase 13.3)."""

import asyncio
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socket
import threading
import urllib.request

import httpx
import pytest

from backend.app.core.policy_models import DefaultPolicyBehavior, PolicyConfiguration
from backend.app.models.enums import ExecutionStatus, SecurityDecision
from backend.app.services import safe_network as sn
from backend.app.services.safe_network import DestinationNotPermittedError
from sdk.agentshield import AgentShield


def _policy(allowed=None) -> PolicyConfiguration:
    return PolicyConfiguration(
        version=1,
        defaults=DefaultPolicyBehavior(unknown_destination=SecurityDecision.REQUIRE_APPROVAL, evaluation_error=SecurityDecision.BLOCK),
        approved_domains=["example.org"], protected_values=[], rules=[], allowed_internal_destinations=allowed or [],
    )


def _resolver(mapping, calls=None):
    def resolve(host, port, type=0, **_):
        if calls is not None:
            calls.append(host)
        if host not in mapping:
            raise socket.gaierror("unknown")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in mapping[host]]
    return resolve


class _Echo(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path.startswith("/redirect"):
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = f"host={self.headers.get('Host')}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Echo)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


@pytest.fixture(autouse=True)
def no_guard_leak():
    yield
    sn.uninstall_connection_guard()


# ------------------------------- async httpx --------------------------------

def test_async_client_refuses_loopback(server) -> None:
    async def run():
        async with sn.create_async_guarded_client(_policy()) as client:
            await client.get(f"http://127.0.0.1:{server}/")
    with pytest.raises(DestinationNotPermittedError):
        asyncio.run(run())


def test_async_client_refuses_rebinding_name(server) -> None:
    async def run():
        async with sn.create_async_guarded_client(_policy(), resolver=_resolver({"evil.example.net": ["127.0.0.1"]})) as client:
            await client.get(f"http://evil.example.net:{server}/")
    with pytest.raises(DestinationNotPermittedError):
        asyncio.run(run())


def test_async_client_pins_validated_ip_and_rechecks_redirects(server) -> None:
    calls: list[str] = []

    async def run():
        policy = _policy(["svc.internal", "127.0.0.1/32"])
        resolver = _resolver({"svc.internal": ["127.0.0.1"]}, calls)
        async with sn.create_async_guarded_client(policy, resolver=resolver) as client:
            ok = await client.get(f"http://svc.internal:{server}/")
        async with sn.create_async_guarded_client(policy, resolver=resolver, follow_redirects=True) as client:
            with pytest.raises(DestinationNotPermittedError):
                await client.get(f"http://svc.internal:{server}/redirect")
        return ok

    response = asyncio.run(run())
    assert response.status_code == 200 and response.text == f"host=svc.internal:{server}"
    assert calls[0] == "svc.internal"


# --------------------------------- requests ---------------------------------

def test_requests_session_refuses_loopback(server) -> None:
    session = sn.create_guarded_requests_session(_policy())
    with pytest.raises(DestinationNotPermittedError):
        session.get(f"http://127.0.0.1:{server}/", timeout=5)


def test_requests_session_refuses_rebinding_and_metadata(server) -> None:
    session = sn.create_guarded_requests_session(_policy(), resolver=_resolver({"evil.example.net": ["10.1.2.3"]}))
    with pytest.raises(DestinationNotPermittedError):
        session.get(f"http://evil.example.net:{server}/", timeout=5)
    with pytest.raises(DestinationNotPermittedError):
        session.get("http://169.254.169.254/latest/meta-data/", timeout=5)


def test_requests_session_pins_ip_keeps_host_and_rechecks_redirects(server) -> None:
    calls: list[str] = []
    session = sn.create_guarded_requests_session(
        _policy(["svc.internal", "127.0.0.1/32"]), resolver=_resolver({"svc.internal": ["127.0.0.1"]}, calls)
    )
    response = session.get(f"http://svc.internal:{server}/", timeout=5)
    assert response.status_code == 200 and response.text == f"host=svc.internal:{server}"
    assert calls == ["svc.internal"]
    with pytest.raises(DestinationNotPermittedError):
        session.get(f"http://svc.internal:{server}/redirect", timeout=5)


def test_requests_session_ignores_environment_proxies(monkeypatch) -> None:
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    assert sn.create_guarded_requests_session(_policy()).trust_env is False


# ---------------------------- connection guard ------------------------------

def test_connection_guard_blocks_urllib_to_loopback(server) -> None:
    sn.install_connection_guard(_policy())
    with pytest.raises(DestinationNotPermittedError):
        urllib.request.urlopen(f"http://127.0.0.1:{server}/", timeout=5)


def test_connection_guard_checks_resolved_ip_so_rebinding_fails(server, monkeypatch) -> None:
    real = socket.getaddrinfo
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, *a, **k: real("127.0.0.1", *a, **k) if host == "rebind.example.net" else real(host, *a, **k))
    sn.install_connection_guard(_policy())
    with pytest.raises(DestinationNotPermittedError):
        urllib.request.urlopen(f"http://rebind.example.net:{server}/", timeout=5)


def test_connection_guard_covers_asyncio_and_raw_sockets(server) -> None:
    sn.install_connection_guard(_policy())
    with pytest.raises(DestinationNotPermittedError):
        socket.create_connection(("127.0.0.1", server), timeout=5)

    async def run():
        await asyncio.open_connection("127.0.0.1", server)
    with pytest.raises(DestinationNotPermittedError):
        asyncio.run(run())


def test_connection_guard_allowlist_unix_and_uninstall(server, tmp_path) -> None:
    sn.install_connection_guard(_policy(), extra_allowed=["127.0.0.1/32"])
    assert urllib.request.urlopen(f"http://127.0.0.1:{server}/", timeout=5).status == 200
    unix = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    with pytest.raises(DestinationNotPermittedError):
        unix.connect(str(tmp_path / "docker.sock"))
    unix.close()
    sn._check_socket_address(socket.socket(), ("93.184.216.34", 443), [], False)  # public: allowed
    sn.uninstall_connection_guard()
    assert not sn.connection_guard_installed()
    assert urllib.request.urlopen(f"http://127.0.0.1:{server}/", timeout=5).status == 200


# ----------------------------- SDK integration ------------------------------

def test_protected_tool_is_stopped_at_connection_when_evaluation_allows(server) -> None:
    """Evaluation sees an approved domain and ALLOWs; DNS then points it at
    loopback (rebinding). The tool's shield-bound client refuses to connect,
    so nothing is sent and the audit status is FAILED."""
    shield = AgentShield(enable_audit_log=False, return_execution_result=True)
    resolver = _resolver({"api.example.org": ["127.0.0.1"]})

    @shield.protect_tool(tool_name="http_post")
    def http_post(url: str, body: str) -> int:
        with shield.http_client(resolver=resolver, timeout=5) as client:
            return client.post(url, content=body).status_code

    with pytest.raises(DestinationNotPermittedError):
        http_post(url=f"http://api.example.org:{server}/", body="data")
    assert shield.last_result.decision == SecurityDecision.ALLOW
    assert shield.last_result.execution_status == ExecutionStatus.FAILED


def test_sdk_clients_share_the_shield_policy() -> None:
    shield = AgentShield(enable_audit_log=False)
    assert isinstance(shield.http_client(), httpx.Client)
    assert isinstance(shield.async_http_client(), httpx.AsyncClient)
    assert shield.requests_session().trust_env is False
