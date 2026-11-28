# Destination Enforcement Report (Phase 13.3 §3)

**Verdict: PASS for every supported integration · PARTIAL overall (by design).** AgentShield does **not** automatically protect arbitrary network activity from an agent process. It protects network calls made through the integrations below.

## Two enforcement points
1. **Evaluation time** (`destination_classifier.py`, Phase 13.2). Every destination-shaped value in the tool arguments is classified before the tool runs. Internal, private, loopback, link-local and metadata targets are blocked by default. No DNS lookup is performed here, because a lookup result could change before the connection is made.
2. **Connection time** (`safe_network.py`, this phase). Immediately before each TCP connection, the actual target address is validated. This stops DNS rebinding (a public-looking name that resolves, or later re-resolves, to an internal IP) and redirects to internal targets.

## Supported integrations
| Integration | How to use | Mechanism |
|---|---|---|
| **httpx (sync)** | `shield.http_client()` / `create_guarded_client()` | Resolves once; rejects the request if *any* answer is internal; connects to the **validated IP** (no second OS lookup); TLS verifies the original hostname; proxies disabled; every redirect hop re-validated |
| **httpx (async)**, new | `shield.async_http_client()` / `create_async_guarded_client()` | Same, through `AsyncGuardedNetworkBackend` |
| **requests**, new | `shield.requests_session()` / `create_guarded_requests_session()` | Custom urllib3 connection classes: resolve, validate, connect to the validated IP; TLS SNI and certificate check use the original host; proxies refused (`trust_env=False`); redirects re-validated |
| **urllib, http.client, raw sockets, asyncio streams, and any library on Python sockets**, new | `shield.install_connection_guard()` / `install_connection_guard(policy)` | Patches `socket.socket.connect` and `connect_ex` process-wide. Checks the **actual peer IP** being connected to, so it sees the post-DNS address and cannot be bypassed by rebinding. Unix sockets refused unless `allow_unix_sockets=True`. Opt-in, because it also governs the agent's other traffic. |

Blocked by every layer:
- loopback, RFC 1918 private ranges, CGNAT, link-local, unspecified and multicast addresses;
- IPv6 loopback, ULA (`fc00::/7`) and link-local, plus IPv4-mapped, 6to4, Teredo and NAT64 embeddings;
- cloud metadata endpoints (169.254.169.254, 169.254.170.2, 100.100.100.200, 192.0.0.192, fd00:ec2::254, `metadata.google.internal` …);
- internal hostnames.

Explicit exceptions come only from `allowed_internal_destinations` (exact hosts or CIDRs).

`DestinationNotPermittedError` is no longer an `OSError`. HTTP libraries (urllib3, httpcore) treat OSErrors as transient and may retry or wrap them; a policy refusal now surfaces unchanged and is never retried.

## Demonstrated end to end
`test_protected_tool_is_stopped_at_connection_when_evaluation_allows`:
1. A tool is called with `http://api.example.org:PORT/`.
2. Evaluation sees an approved domain and **ALLOWs** it.
3. DNS then answers `127.0.0.1` (rebinding).
4. The shield-bound client refuses to connect: nothing is sent, and the audit status is `FAILED`.

`examples/http_tool_example.py` shows both layers: evaluation blocks the metadata and `localhost` URLs, and a direct guarded call to loopback is refused at connection time.

## Tests (all pass)
- `backend/tests/test_destination_enforcement.py` (13):
  - async client: loopback refused, rebinding refused, validated IP pinned with one resolution and the original `Host` header, redirect to metadata refused;
  - requests: loopback, rebinding and metadata refused, IP pinned with the `Host` header kept, redirect refused, environment proxies ignored;
  - connection guard: urllib to loopback refused, rebinding caught at the resolved IP, `socket.create_connection` and `asyncio.open_connection` refused, allowlist honoured, Unix socket refused, uninstall restores behaviour;
  - SDK: the end-to-end rebinding case, and the clients bound to the shield policy.
- `backend/tests/test_destination_security.py` (99, from Phase 13.2): still passing after the error-type change.

## Unsupported or uncovered (documented, not claimed)
| Not covered | Why |
|---|---|
| Network code that does not use these clients **and** runs without the connection guard | Nothing intercepts it |
| Native code opening its own sockets: gRPC C-core, pycurl/libcurl, database drivers in C, Rust/Go extensions | Bypasses Python's `socket` module |
| Subprocesses (`curl`, `wget`, shell tools) and other processes | Outside the process |
| aiohttp | Not installed and not tested. It runs on asyncio sockets, so the connection guard should apply, but this is unverified. |
| Code in the same process that removes the guard or calls the unwrapped function | In-process enforcement can always be undone by in-process code (see SDK_SECURITY_BOUNDARY.md) |
| DNS-based data exfiltration (lookups themselves) | Only connections are checked, not resolutions |
| Non-HTTP protocols over permitted public IPs | Destination checks are IP-based, not content-based |

**Recommended for production agents:** run tools in a separate process or container whose network egress is restricted at the OS or network layer (egress firewall, or an allowlisting proxy, with no route to metadata or private ranges). Treat these in-process checks as defence in depth.
