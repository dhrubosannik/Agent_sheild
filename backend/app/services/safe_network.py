"""Connection-time destination enforcement (DNS-rebinding defence).

Policy evaluation classifies the destination *names* in tool arguments, but a
public-looking name can resolve to an internal address, and the answer can
change between evaluation and connection (DNS rebinding). Tools that make
network requests must therefore validate the addresses they actually connect
to. This module provides:

* ``resolve_and_validate(host, port)``: resolves once, rejects the destination
  if *any* resolved address is internal/sensitive (unless allowlisted), and
  returns the validated addresses.
* ``create_guarded_client()``: an ``httpx.Client`` whose transport resolves
  and validates every connection (including redirects) and then connects to
  the already-validated IP, so the operating system never performs a second,
  attacker-influenced lookup. TLS certificate verification and SNI still use
  the original hostname.

Enforcement layers provided here:
* ``create_guarded_client`` / ``create_async_guarded_client``: httpx.
* ``create_guarded_requests_session``: requests (urllib3).
* ``install_connection_guard``: process-wide check of the *actual* peer IP in
  ``socket.connect``; covers urllib, http.client, requests, httpx and asyncio
  based clients that use Python sockets.

Limitation: sockets opened outside Python's socket module (C extensions such
as gRPC core or pycurl, subprocesses, other processes) are not covered, and
code running in the same process can remove the guard. See
docs/DESTINATION_ENFORCEMENT_REPORT.md.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
import ipaddress
import socket
import ssl
from typing import Any

import certifi
import httpcore
import httpx

from ..core.policy_models import PolicyConfiguration
from .destination_classifier import (
    hostname_internal_reason,
    ip_internal_reason,
    normalize_hostname,
    parse_ip,
)

Resolver = Callable[..., list[tuple[Any, ...]]]


class DestinationNotPermittedError(Exception):
    """Raised when a connection target is internal, sensitive or unresolvable.

    Deliberately *not* an OSError/ConnectionError: HTTP libraries (urllib3,
    httpcore) treat those as transient network failures and may retry or wrap
    them; a policy refusal must surface unchanged and must never be retried.
    """

    def __init__(self, host: str, reason: str) -> None:
        super().__init__(f"Connection to '{host}' refused by AgentShield: {reason}")
        self.host = host
        self.reason = reason


def _allowlisted(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, host: str | None, allowlist: Iterable[str]) -> bool:
    for entry in allowlist:
        try:
            if ip in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            if host is not None and host == entry:
                return True
    return False


def resolve_and_validate(
    host: str,
    port: int,
    policy: PolicyConfiguration | None = None,
    resolver: Resolver = socket.getaddrinfo,
) -> list[str]:
    """Resolves ``host`` once and returns its addresses if all are permitted.

    Fails closed: unresolvable names, malformed names and any internal address
    in the answer set (a mixed public/private answer is a rebinding pattern)
    raise ``DestinationNotPermittedError``.
    """
    allowlist = policy.allowed_internal_destinations if policy else []

    try:
        literal = parse_ip(host)
    except ValueError:
        raise DestinationNotPermittedError(host, "AMBIGUOUS_NUMERIC_HOST")

    if literal is not None:
        reason = ip_internal_reason(literal)
        if reason and not _allowlisted(literal, None, allowlist):
            raise DestinationNotPermittedError(host, reason)
        return [str(literal)]

    normalized = normalize_hostname(host)
    if normalized is None:
        raise DestinationNotPermittedError(host, "MALFORMED_HOST")

    name_reason = hostname_internal_reason(normalized)
    if name_reason and normalized not in allowlist:
        raise DestinationNotPermittedError(host, name_reason)

    try:
        infos = resolver(normalized, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise DestinationNotPermittedError(host, f"DNS_RESOLUTION_FAILED ({exc.__class__.__name__})")

    addresses: list[str] = []
    for info in infos:
        raw = info[4][0]
        try:
            ip = ipaddress.ip_address(str(raw).split("%", 1)[0])
        except ValueError:
            raise DestinationNotPermittedError(host, "UNPARSEABLE_RESOLVED_ADDRESS")
        reason = ip_internal_reason(ip)
        if reason and not _allowlisted(ip, normalized, allowlist):
            raise DestinationNotPermittedError(host, f"RESOLVES_TO_{reason}")
        if str(ip) not in addresses:
            addresses.append(str(ip))

    if not addresses:
        raise DestinationNotPermittedError(host, "NO_ADDRESSES_RESOLVED")
    return addresses


class GuardedNetworkBackend(httpcore.NetworkBackend):
    """httpcore backend that validates and pins resolved addresses."""

    def __init__(
        self,
        policy: PolicyConfiguration | None = None,
        resolver: Resolver = socket.getaddrinfo,
        inner: httpcore.NetworkBackend | None = None,
    ) -> None:
        self._policy = policy
        self._resolver = resolver
        self._inner = inner or httpcore.SyncBackend()

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        addresses = resolve_and_validate(host, port, self._policy, self._resolver)
        last_error: Exception | None = None
        for address in addresses:
            try:
                return self._inner.connect_tcp(
                    address,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except (httpcore.ConnectError, OSError) as exc:
                last_error = exc
        raise httpcore.ConnectError(f"Unable to connect to any validated address for {host}") from last_error

    def connect_unix_socket(self, *args: Any, **kwargs: Any) -> httpcore.NetworkStream:
        raise DestinationNotPermittedError("unix-socket", "UNIX_SOCKETS_NOT_PERMITTED")

    def sleep(self, seconds: float) -> None:
        self._inner.sleep(seconds)


class GuardedTransport(httpx.BaseTransport):
    """httpx transport using ``GuardedNetworkBackend`` for every connection."""

    def __init__(
        self,
        policy: PolicyConfiguration | None = None,
        resolver: Resolver = socket.getaddrinfo,
        ssl_context: ssl.SSLContext | None = None,
        inner_backend: httpcore.NetworkBackend | None = None,
    ) -> None:
        self.network_backend = GuardedNetworkBackend(policy, resolver, inner_backend)
        self._pool = httpcore.ConnectionPool(
            ssl_context=ssl_context or ssl.create_default_context(cafile=certifi.where()),
            network_backend=self.network_backend,
        )

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        core_request = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        try:
            core_response = self._pool.handle_request(core_request)
        except httpcore.ConnectError as exc:
            if isinstance(exc.__cause__, DestinationNotPermittedError):
                raise exc.__cause__
            raise httpx.ConnectError(str(exc), request=request) from exc

        return httpx.Response(
            status_code=core_response.status,
            headers=core_response.headers,
            stream=_ResponseStream(core_response),
            extensions=core_response.extensions,
        )

    def close(self) -> None:
        self._pool.close()


class _ResponseStream(httpx.SyncByteStream):
    def __init__(self, response: httpcore.Response) -> None:
        self._response = response

    def __iter__(self):
        yield from self._response.iter_stream()

    def close(self) -> None:
        self._response.close()


def create_guarded_client(
    policy: PolicyConfiguration | None = None,
    resolver: Resolver = socket.getaddrinfo,
    **client_kwargs: Any,
) -> httpx.Client:
    """Returns an httpx.Client that refuses internal/sensitive destinations at
    connection time. Environment proxies are disabled (a proxy would perform
    resolution outside AgentShield's control) and redirects are off by
    default; when enabled, every redirect hop is validated again."""
    client_kwargs.setdefault("follow_redirects", False)
    client_kwargs["trust_env"] = False
    return httpx.Client(transport=GuardedTransport(policy, resolver), **client_kwargs)


# --------------------------------------------------------------------------- #
# Async httpx
# --------------------------------------------------------------------------- #

class AsyncGuardedNetworkBackend(httpcore.AsyncNetworkBackend):
    def __init__(
        self,
        policy: PolicyConfiguration | None = None,
        resolver: Resolver = socket.getaddrinfo,
        inner: httpcore.AsyncNetworkBackend | None = None,
    ) -> None:
        self._policy = policy
        self._resolver = resolver
        self._inner = inner or httpcore.AnyIOBackend()

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        import anyio

        addresses = await anyio.to_thread.run_sync(resolve_and_validate, host, port, self._policy, self._resolver)
        last_error: Exception | None = None
        for address in addresses:
            try:
                return await self._inner.connect_tcp(
                    address, port, timeout=timeout, local_address=local_address, socket_options=socket_options
                )
            except (httpcore.ConnectError, OSError) as exc:
                last_error = exc
        raise httpcore.ConnectError(f"Unable to connect to any validated address for {host}") from last_error

    async def connect_unix_socket(self, *args, **kwargs):
        raise DestinationNotPermittedError("unix-socket", "UNIX_SOCKETS_NOT_PERMITTED")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class AsyncGuardedTransport(httpx.AsyncBaseTransport):
    def __init__(self, policy=None, resolver: Resolver = socket.getaddrinfo, ssl_context=None, inner_backend=None) -> None:
        self.network_backend = AsyncGuardedNetworkBackend(policy, resolver, inner_backend)
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=ssl_context or ssl.create_default_context(cafile=certifi.where()),
            network_backend=self.network_backend,
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        core_request = httpcore.Request(
            method=request.method,
            url=httpcore.URL(scheme=request.url.raw_scheme, host=request.url.raw_host, port=request.url.port, target=request.url.raw_path),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        try:
            core_response = await self._pool.handle_async_request(core_request)
        except httpcore.ConnectError as exc:
            raise httpx.ConnectError(str(exc), request=request) from exc
        return httpx.Response(
            status_code=core_response.status,
            headers=core_response.headers,
            stream=_AsyncResponseStream(core_response),
            extensions=core_response.extensions,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()


class _AsyncResponseStream(httpx.AsyncByteStream):
    def __init__(self, response) -> None:
        self._response = response

    async def __aiter__(self):
        async for chunk in self._response.aiter_stream():
            yield chunk

    async def aclose(self) -> None:
        await self._response.aclose()


def create_async_guarded_client(policy=None, resolver: Resolver = socket.getaddrinfo, **client_kwargs) -> httpx.AsyncClient:
    client_kwargs.setdefault("follow_redirects", False)
    client_kwargs["trust_env"] = False
    return httpx.AsyncClient(transport=AsyncGuardedTransport(policy, resolver), **client_kwargs)


# --------------------------------------------------------------------------- #
# requests / urllib3
# --------------------------------------------------------------------------- #

def create_guarded_requests_session(policy=None, resolver: Resolver = socket.getaddrinfo):
    """requests.Session whose connections resolve once, validate every
    address, and connect to the validated IP (TLS still verifies the original
    hostname). Environment proxies are ignored. Every redirect hop opens or
    reuses a connection through the same check."""
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.connection import HTTPConnection, HTTPSConnection
    from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
    from urllib3.exceptions import NewConnectionError
    from urllib3.poolmanager import PoolManager

    def _guarded_new_conn(self):
        addresses = resolve_and_validate(self._dns_host, self.port, policy, resolver)
        last_error: Exception | None = None
        for address in addresses:
            family = socket.AF_INET6 if ":" in address else socket.AF_INET
            sock = socket.socket(family, socket.SOCK_STREAM)
            try:
                for option in self.socket_options or []:
                    sock.setsockopt(*option)
                if isinstance(self.timeout, (int, float)):
                    sock.settimeout(self.timeout)
                if self.source_address:
                    sock.bind(self.source_address)
                sock.connect((address, self.port))
                return sock
            except OSError as exc:
                sock.close()
                last_error = exc
        raise NewConnectionError(self, f"Failed to connect to validated addresses for {self._dns_host}: {last_error}")

    class GuardedHTTPConnection(HTTPConnection):
        _new_conn = _guarded_new_conn

    class GuardedHTTPSConnection(HTTPSConnection):
        _new_conn = _guarded_new_conn

    class GuardedHTTPConnectionPool(HTTPConnectionPool):
        ConnectionCls = GuardedHTTPConnection

    class GuardedHTTPSConnectionPool(HTTPSConnectionPool):
        ConnectionCls = GuardedHTTPSConnection

    class GuardedAdapter(HTTPAdapter):
        def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
            self.poolmanager = PoolManager(num_pools=connections, maxsize=maxsize, block=block, **pool_kwargs)
            self.poolmanager.pool_classes_by_scheme = {
                "http": GuardedHTTPConnectionPool,
                "https": GuardedHTTPSConnectionPool,
            }

        def proxy_manager_for(self, *args, **kwargs):
            raise DestinationNotPermittedError("proxy", "PROXIES_NOT_PERMITTED")

    session = requests.Session()
    session.trust_env = False
    adapter = GuardedAdapter()
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


# --------------------------------------------------------------------------- #
# Process-wide connection guard
# --------------------------------------------------------------------------- #

_GUARD_STATE: dict[str, Any] = {}


def _check_socket_address(sock, address, allowlist, allow_unix) -> None:
    family = getattr(sock, "family", None)
    if family == socket.AF_UNIX:
        if not allow_unix:
            raise DestinationNotPermittedError(str(address), "UNIX_SOCKETS_NOT_PERMITTED")
        return
    if family not in (socket.AF_INET, socket.AF_INET6) or not isinstance(address, tuple):
        return
    host = str(address[0]).split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        # Name passed directly to connect(): resolve and validate here.
        resolve_and_validate(host, int(address[1]), _GUARD_STATE.get("policy"))
        return
    reason = ip_internal_reason(ip)
    if reason and not _allowlisted(ip, None, allowlist):
        raise DestinationNotPermittedError(str(ip), reason)


def install_connection_guard(
    policy: PolicyConfiguration | None = None,
    extra_allowed: Iterable[str] = (),
    allow_unix_sockets: bool = False,
) -> None:
    """Checks the actual peer address of every outgoing Python socket
    connection in this process (connect/connect_ex, including asyncio and
    TLS sockets). Internal, private, loopback, link-local and metadata
    addresses are refused unless allowlisted. Because the check runs on the
    resolved IP at connect time, DNS rebinding cannot bypass it.

    Not a sandbox: code in the same process can uninstall it, and sockets
    created outside Python's socket module are not seen."""
    allowlist = list(policy.allowed_internal_destinations if policy else []) + list(extra_allowed)
    _GUARD_STATE.update(policy=policy, allowlist=allowlist, allow_unix=allow_unix_sockets)
    if "connect" in _GUARD_STATE:
        return
    original_connect = socket.socket.connect
    original_connect_ex = socket.socket.connect_ex

    def guarded_connect(self, address):
        _check_socket_address(self, address, _GUARD_STATE["allowlist"], _GUARD_STATE["allow_unix"])
        return original_connect(self, address)

    def guarded_connect_ex(self, address):
        _check_socket_address(self, address, _GUARD_STATE["allowlist"], _GUARD_STATE["allow_unix"])
        return original_connect_ex(self, address)

    _GUARD_STATE["connect"], _GUARD_STATE["connect_ex"] = original_connect, original_connect_ex
    socket.socket.connect = guarded_connect
    socket.socket.connect_ex = guarded_connect_ex


def uninstall_connection_guard() -> None:
    if "connect" in _GUARD_STATE:
        socket.socket.connect = _GUARD_STATE.pop("connect")
        socket.socket.connect_ex = _GUARD_STATE.pop("connect_ex")
    _GUARD_STATE.clear()


def connection_guard_installed() -> bool:
    return "connect" in _GUARD_STATE
