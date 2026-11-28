"""Staging smoke test for a deployed (or locally rehearsed) AgentShield API.

Default mode is READ-ONLY and unauthenticated: it never creates data, so it is
safe against the real staging backend that uses the shared Firebase project.

    python scripts/staging_smoke_test.py --api https://agentshield-api-staging.onrender.com \
        --origin https://agentshield-staging.vercel.app

Optional authenticated checks read Firebase ID tokens from environment
variables (never from the command line, never printed):

    AGENTSHIELD_VIEWER_TOKEN=... AGENTSHIELD_REVIEWER_TOKEN=... \
        python scripts/staging_smoke_test.py --api ... --origin ...

``--allow-writes`` additionally runs the four demo scenarios and one approval
decision. These APPEND audit events and approval records (append-only data;
nothing is modified or deleted). Use it only with synthetic test accounts and
only when the team has agreed that staging may write to the target project.

Exit code 0 when every executed check passed.
"""

from __future__ import annotations

import argparse
import os
import sys
import uuid

import httpx

RESULTS: list[tuple[str, str, str]] = []


def record(name: str, ok: bool | None, detail: str = "") -> None:
    status = "SKIP" if ok is None else "PASS" if ok else "FAIL"
    RESULTS.append((status, name, detail))
    print(f"[{status}] {name}{' - ' + detail if detail else ''}")


def check(name: str, condition: bool, detail: str = "") -> bool:
    record(name, bool(condition), detail)
    return bool(condition)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--api", required=True, help="Backend base URL")
    parser.add_argument("--origin", required=True, help="An allowed dashboard origin (CORS_ORIGINS)")
    parser.add_argument("--timeout", type=float, default=60.0, help="Seconds; Render free instances can take ~50 s to wake")
    parser.add_argument("--allow-writes", action="store_true", help="Run demo scenarios and an approval decision (appends data)")
    parser.add_argument("--rehearsal", action="store_true", help="Local emulator rehearsal (ENVIRONMENT=development): skip the staging-only CORS header check")
    args = parser.parse_args()
    api = args.api.rstrip("/")
    http = httpx.Client(timeout=args.timeout, follow_redirects=False)

    # 1. Health (public) and wake-up.
    health = http.get(f"{api}/health")
    check("GET /health returns 200", health.status_code == 200, str(health.status_code))
    check("health body reports healthy", health.json().get("status") == "healthy" if health.status_code == 200 else False)
    ready = http.get(f"{api}/health/ready")
    check("GET /health/ready returns 200 ready", ready.status_code == 200 and ready.json().get("status") == "ready", ready.text[:120])

    # 2. Security headers and correlation IDs.
    corr = f"smoke-{uuid.uuid4().hex[:12]}"
    response = http.get(f"{api}/health", headers={"X-Correlation-ID": corr})
    check("correlation ID echoed", response.headers.get("x-correlation-id") == corr)
    bad = http.get(f"{api}/health", headers={"X-Correlation-ID": "bad value <script>"})
    check("invalid correlation ID replaced", bad.headers.get("x-correlation-id", "") not in ("", "bad value <script>"))
    for header, expected in {
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "cache-control": "no-store",
    }.items():
        check(f"header {header}: {expected}", response.headers.get(header) == expected, response.headers.get(header, "(missing)"))
    # The app sends no Server header; a platform edge (Render uses Cloudflare)
    # may add its own, which reveals nothing about the application server.
    server = response.headers.get("server", "")
    check("application server not disclosed", "uvicorn" not in server.lower() and "python" not in server.lower(), server or "(none)")

    # 3. Debug / documentation endpoints.
    for path in ("/docs", "/redoc", "/openapi.json"):
        code = http.get(f"{api}{path}").status_code
        check(f"{path} not exposed", code == 404, str(code))

    # 4. Every protected route refuses anonymous callers.
    protected = [
        ("GET", "/api/v1/me"),
        ("GET", "/api/v1/events"),
        ("GET", "/api/v1/events/some-id"),
        ("GET", "/api/v1/approvals"),
        ("POST", "/api/v1/approvals/some-id/decision"),
        ("GET", "/api/v1/policies/current"),
        ("POST", "/api/v1/evaluate"),
        ("POST", "/api/v1/demo/run/safe"),
        ("POST", "/api/v1/admin/users/some-uid/role"),
    ]
    for method, path in protected:
        code = http.request(method, f"{api}{path}", json={}).status_code
        check(f"anonymous {method} {path} -> 401", code == 401, str(code))
    code = http.get(f"{api}/api/v1/events", headers={"Authorization": "Bearer not-a-real-token"}).status_code
    check("forged bearer token -> 401", code == 401, str(code))
    code = http.get(f"{api}/api/v1/events", headers={"X-AgentShield-Dev-User": "local-admin"}).status_code
    check("development identity header refused", code == 401, str(code))

    # 5. CORS.
    pre = http.options(
        f"{api}/api/v1/events",
        headers={"Origin": args.origin, "Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "authorization"},
    )
    check("CORS preflight allowed for dashboard origin", pre.status_code == 200 and pre.headers.get("access-control-allow-origin") == args.origin)
    check("CORS does not allow credentials", "access-control-allow-credentials" not in pre.headers)
    evil = http.options(
        f"{api}/api/v1/events",
        headers={"Origin": "https://evil.example.net", "Access-Control-Request-Method": "GET"},
    )
    check("CORS preflight refused for unknown origin", "access-control-allow-origin" not in evil.headers, str(evil.status_code))
    dev_hdr = http.options(
        f"{api}/api/v1/events",
        headers={"Origin": args.origin, "Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "x-agentshield-dev-user"},
    )
    if not args.rehearsal:
        check("CORS refuses the development identity header", dev_hdr.status_code == 400, str(dev_hdr.status_code))

    # 6. Request size limit.
    big = http.post(f"{api}/api/v1/evaluate", content=b"x" * 300_000, headers={"Content-Type": "application/json"})
    check("oversized body -> 413", big.status_code == 413, str(big.status_code))

    # 7. Optional authenticated, read-only checks.
    viewer = os.environ.get("AGENTSHIELD_VIEWER_TOKEN")
    reviewer = os.environ.get("AGENTSHIELD_REVIEWER_TOKEN")
    if viewer:
        h = {"Authorization": f"Bearer {viewer}"}
        me = http.get(f"{api}/api/v1/me", headers=h)
        check("viewer /me", me.status_code == 200 and me.json().get("role") == "VIEWER", f"{me.status_code}")
        for path in ("/api/v1/events?limit=5", "/api/v1/approvals?limit=5", "/api/v1/policies/current"):
            code = http.get(f"{api}{path}", headers=h).status_code
            check(f"viewer GET {path.split('?')[0]}", code == 200, str(code))
        code = http.post(f"{api}/api/v1/approvals/does-not-exist/decision", headers=h, json={"decision": "APPROVED"}).status_code
        check("viewer cannot decide approvals (403)", code == 403, str(code))
        code = http.post(f"{api}/api/v1/admin/users/x/role", headers=h, json={"role": "ADMIN"}).status_code
        check("viewer cannot assign roles (403)", code == 403, str(code))
    else:
        record("authenticated viewer checks", None, "AGENTSHIELD_VIEWER_TOKEN not set")

    # 8. Optional writes (append-only).
    if args.allow_writes and viewer and reviewer:
        h = {"Authorization": f"Bearer {viewer}"}
        expected = {
            "safe": ["ALLOW"],
            "malicious": ["BLOCK"],
            "redaction": ["REDACT"],
            "approval": ["REQUIRE_APPROVAL", "REQUIRE_APPROVAL"],
        }
        for scenario, decisions in expected.items():
            res = http.post(f"{api}/api/v1/demo/run/{scenario}", headers=h)
            got = [r["decision"] for r in res.json().get("results", [])] if res.status_code == 200 else []
            check(f"demo {scenario} -> {decisions}", got == decisions, f"{res.status_code} {got}")
        pending = http.get(f"{api}/api/v1/approvals?status=PENDING&limit=1", headers=h).json().get("items", [])
        if pending:
            rh = {"Authorization": f"Bearer {reviewer}"}
            approval_id = pending[0]["approval_id"]
            first = http.post(f"{api}/api/v1/approvals/{approval_id}/decision", headers=rh, json={"decision": "REJECTED"})
            check("reviewer decides a pending approval", first.status_code == 200, str(first.status_code))
            second = http.post(f"{api}/api/v1/approvals/{approval_id}/decision", headers=rh, json={"decision": "APPROVED"})
            check("a decided approval cannot be decided again (409)", second.status_code == 409, str(second.status_code))
        else:
            record("approval decision", False, "no pending approval found after the approval demo")
    elif args.allow_writes:
        record("write checks", None, "needs AGENTSHIELD_VIEWER_TOKEN and AGENTSHIELD_REVIEWER_TOKEN")
    else:
        record("write checks (demos, approvals)", None, "read-only mode; pass --allow-writes to run")

    failed = [r for r in RESULTS if r[0] == "FAIL"]
    passed = [r for r in RESULTS if r[0] == "PASS"]
    skipped = [r for r in RESULTS if r[0] == "SKIP"]
    print(f"\nSummary: {len(passed)} PASS, {len(failed)} FAIL, {len(skipped)} SKIPPED")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
