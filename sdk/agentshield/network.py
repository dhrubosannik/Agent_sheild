"""Connection-time destination enforcement for tools that make network calls.

Prefer the shield-bound helpers (``shield.http_client()``,
``shield.async_http_client()``, ``shield.requests_session()``), or install
the process-wide ``install_connection_guard()``. See
docs/DESTINATION_ENFORCEMENT_REPORT.md for what is and is not covered.
"""

from backend.app.services.safe_network import (
    AsyncGuardedTransport,
    DestinationNotPermittedError,
    GuardedTransport,
    connection_guard_installed,
    create_async_guarded_client,
    create_guarded_client,
    create_guarded_requests_session,
    install_connection_guard,
    resolve_and_validate,
    uninstall_connection_guard,
)

__all__ = [
    "AsyncGuardedTransport",
    "DestinationNotPermittedError",
    "GuardedTransport",
    "connection_guard_installed",
    "create_async_guarded_client",
    "create_guarded_client",
    "create_guarded_requests_session",
    "install_connection_guard",
    "resolve_and_validate",
    "uninstall_connection_guard",
]
