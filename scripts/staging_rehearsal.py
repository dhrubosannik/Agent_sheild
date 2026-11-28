"""Staging rehearsal against the Firebase Emulator Suite (never a real project).

Runs the backend with the exact Render start command and the staging
settings from render.yaml, except two things that cannot be identical
locally:

* FIREBASE_TARGET=emulator (with project demo-agentshield) instead of cloud,
  so no shared data is touched;
* ENVIRONMENT=development, because ENVIRONMENT=staging refuses to start
  without FIREBASE_TARGET=cloud. Every other staging control is set
  explicitly (Firebase auth required, Firestore, Firestore rate limiting,
  TRUSTED_PROXY_COUNT=1, docs disabled, https CORS origin, no development
  identities).

Run through scripts/run_staging_rehearsal.sh (starts fresh emulators).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shlex
import signal
import subprocess
import sys
import tempfile
import time

import httpx
import yaml

ROOT = Path(__file__).resolve().parents[1]
PROJECT = os.environ.get("GCLOUD_PROJECT", "demo-agentshield")
AUTH_HOST = os.environ.get("FIREBASE_AUTH_EMULATOR_HOST", "127.0.0.1:9099")
FS_HOST = os.environ.get("FIRESTORE_EMULATOR_HOST", "127.0.0.1:8080")
if not PROJECT.startswith("demo-"):
    sys.exit("Refusing: the rehearsal runs only against a demo-* emulator project.")

PORT = 8002
API = f"http://127.0.0.1:{PORT}"
ORIGIN = "https://agentshield-staging.vercel.app"
IDT = f"http://{AUTH_HOST}/identitytoolkit.googleapis.com/v1"
KEY = "fake-api-key"
PASSWORD = "Rehearsal-Password-123"
WORK = Path(tempfile.mkdtemp(prefix="agentshield-rehearsal-"))
LOG = WORK / "api.log"

RESULTS: list[tuple[str, str]] = []


def check(name: str, ok: bool, detail: str = "") -> bool:
    RESULTS.append(("PASS" if ok else "FAIL", name))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}{' - ' + detail if detail else ''}", flush=True)
    return ok


def server_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in {"GOOGLE_APPLICATION_CREDENTIALS", "FIREBASE_CLOUD_PROJECT_CONFIRM"}}
    env.update(
        {
            "AGENTSHIELD_ENV_FILE": "/nonexistent",
            "AGENTSHIELD_TEST_MODE": "1",
            "PORT": str(PORT),
            "ENVIRONMENT": "development",
            "FIREBASE_TARGET": "emulator",
            "FIREBASE_PROJECT_ID": PROJECT,
            "GCLOUD_PROJECT": PROJECT,
            "FIREBASE_AUTH_EMULATOR_HOST": AUTH_HOST,
            "FIRESTORE_EMULATOR_HOST": FS_HOST,
            "DATABASE_MODE": "firestore",
            "FIREBASE_AUTH_REQUIRED": "true",
            "RATE_LIMIT_BACKEND": "firestore",
            "RATE_LIMIT_FAIL_OPEN": "false",
            "RATE_LIMIT_REQUESTS": "120",
            "RATE_LIMIT_WINDOW_SECONDS": "60",
            "TRUSTED_PROXY_COUNT": "1",
            "DEV_AUTH_IDENTITIES": "",
            "ENABLE_API_DOCS": "false",
            "CORS_ORIGINS": ORIGIN,
        }
    )
    return env


def start_server() -> subprocess.Popen:
    blueprint = yaml.safe_load((ROOT / "render.yaml").read_text())
    command = blueprint["services"][0]["startCommand"].replace("$PORT", str(PORT))
    argv = shlex.split(command)
    argv[0] = str(ROOT / ".venv" / "bin" / argv[0])
    proc = subprocess.Popen(argv, cwd=ROOT, env=server_env(), stdout=LOG.open("a"), stderr=subprocess.STDOUT)
    for _ in range(120):
        try:
            if httpx.get(f"{API}/health", timeout=1).status_code == 200:
                return proc
        except httpx.HTTPError:
            pass
        time.sleep(0.25)
    raise RuntimeError(f"backend did not start; see {LOG}")


def stop_server(proc: subprocess.Popen) -> int | None:
    proc.send_signal(signal.SIGTERM)
    try:
        return proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        return None


def sign_up(email: str, verify: bool, role: str | None) -> dict:
    http = httpx.Client(timeout=30)
    data = http.post(f"{IDT}/accounts:signUp?key={KEY}", json={"email": email, "password": PASSWORD, "returnSecureToken": True}).json()
    if verify:
        http.post(f"{IDT}/accounts:sendOobCode?key={KEY}", json={"requestType": "VERIFY_EMAIL", "idToken": data["idToken"]}).raise_for_status()
        codes = http.get(f"http://{AUTH_HOST}/emulator/v1/projects/{PROJECT}/oobCodes").json()["oobCodes"]
        code = [c for c in codes if c["email"].lower() == email.lower() and c["requestType"] == "VERIFY_EMAIL"][-1]["oobCode"]
        http.post(f"{IDT}/accounts:update?key={KEY}", json={"oobCode": code}).raise_for_status()
    if role:
        set_role(data["localId"], role)
    return {"uid": data["localId"], "email": email}


def set_role(uid: str, role: str) -> None:
    # Emulator-only privileged call (the emulator accepts the "owner" bearer).
    httpx.post(
        f"http://{AUTH_HOST}/identitytoolkit.googleapis.com/v1/projects/{PROJECT}/accounts:update",
        headers={"Authorization": "Bearer owner"},
        json={"localId": uid, "customAttributes": json.dumps({"role": role})},
        timeout=30,
    ).raise_for_status()


def token(email: str) -> str:
    return httpx.post(
        f"{IDT}/accounts:signInWithPassword?key={KEY}",
        json={"email": email, "password": PASSWORD, "returnSecureToken": True},
        timeout=30,
    ).json()["idToken"]


def checkpoint(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(ROOT / ".venv" / "bin" / "python"), "scripts/audit_checkpoint.py", *args],
        cwd=ROOT, env=server_env(), capture_output=True, text=True,
    )


def main() -> int:
    print(f"Working directory (outside the repo): {WORK}")
    proc = start_server()
    check("backend starts with the render.yaml start command and staging controls", True, "uvicorn on 0.0.0.0:$PORT")
    try:
        ts = int(time.time())
        admin = sign_up(f"rehearsal-admin-{ts}@agentshield.test", True, "ADMIN")
        reviewer = sign_up(f"rehearsal-reviewer-{ts}@agentshield.test", True, "REVIEWER")
        viewer = sign_up(f"rehearsal-viewer-{ts}@agentshield.test", True, "VIEWER")
        newcomer = sign_up(f"rehearsal-new-{ts}@agentshield.test", True, None)
        unverified = sign_up(f"rehearsal-unverified-{ts}@agentshield.test", False, None)
        tokens = {name: token(user["email"]) for name, user in
                  {"admin": admin, "reviewer": reviewer, "viewer": viewer, "newcomer": newcomer, "unverified": unverified}.items()}
        H = {name: {"Authorization": f"Bearer {t}"} for name, t in tokens.items()}
        http = httpx.Client(timeout=30)

        # 1. Read-only + write smoke test (the same script used against real staging).
        smoke = subprocess.run(
            [str(ROOT / ".venv" / "bin" / "python"), "scripts/staging_smoke_test.py", "--api", API, "--origin", ORIGIN, "--allow-writes", "--rehearsal"],
            cwd=ROOT, env={**os.environ, "AGENTSHIELD_VIEWER_TOKEN": tokens["viewer"], "AGENTSHIELD_REVIEWER_TOKEN": tokens["reviewer"]},
            capture_output=True, text=True,
        )
        print("\n".join("    " + line for line in smoke.stdout.strip().splitlines()))
        check("staging_smoke_test.py (read-only + writes) passes", smoke.returncode == 0, smoke.stdout.strip().splitlines()[-1])

        # 2. Email verification and roles.
        r = http.get(f"{API}/api/v1/me", headers=H["unverified"])
        check("unverified email -> 403", r.status_code == 403 and "Email verification" in r.text, str(r.status_code))
        r = http.get(f"{API}/api/v1/me", headers=H["newcomer"])
        check("new verified user without a role claim is VIEWER (no automatic ADMIN)", r.status_code == 200 and r.json()["role"] == "VIEWER", r.text[:80])
        r = http.post(f"{API}/api/v1/admin/users/{newcomer['uid']}/role", headers=H["reviewer"], json={"role": "ADMIN"})
        check("REVIEWER cannot assign roles (403)", r.status_code == 403, str(r.status_code))
        r = http.post(f"{API}/api/v1/admin/users/{admin['uid']}/role", headers=H["admin"], json={"role": "VIEWER"})
        check("ADMIN cannot demote themselves (403)", r.status_code == 403, str(r.status_code))
        r = http.post(f"{API}/api/v1/admin/users/{newcomer['uid']}/role", headers=H["admin"], json={"role": "REVIEWER"})
        check("ADMIN assigns REVIEWER", r.status_code == 200, str(r.status_code))
        r = http.get(f"{API}/api/v1/me", headers={"Authorization": f"Bearer {token(newcomer['email'])}"})
        check("role takes effect after token refresh", r.json().get("role") == "REVIEWER", r.text[:80])
        r = http.get(f"{API}/api/v1/me", headers=H["admin"])
        check("ADMIN permissions include roles:assign", "roles:assign" in r.json().get("permissions", []))

        # 3. Destination protection through the API.
        for label, args, expected in [
            ("cloud metadata URL", {"url": "http://169.254.169.254/latest/meta-data/"}, "BLOCK"),
            ("loopback URL", {"url": "http://127.0.0.1:8080/admin"}, "BLOCK"),
            ("decimal-encoded loopback", {"url": "http://2130706433/"}, "BLOCK"),
            ("internal hostname", {"url": "http://metadata.google.internal/computeMetadata/v1/"}, "BLOCK"),
        ]:
            r = http.post(f"{API}/api/v1/evaluate", headers=H["viewer"], json={"tool_name": "http_get", "arguments": args})
            decision = r.json().get("decision") if r.status_code == 200 else r.status_code
            check(f"destination: {label} -> {expected}", decision == expected, str(decision))

        # 4. Error handling.
        r = http.post(f"{API}/api/v1/evaluate", headers={**H["viewer"], "Content-Type": "application/json"}, content=b"{not json")
        check("malformed JSON -> 422 without internals", r.status_code == 422 and "Traceback" not in r.text, str(r.status_code))
        r = http.post(f"{API}/api/v1/evaluate", headers=H["viewer"], json={"tool_name": "x", "arguments": {}, "unexpected": 1})
        check("unknown fields rejected -> 422", r.status_code == 422, str(r.status_code))
        check("unknown route -> 404", http.get(f"{API}/api/v1/nope", headers=H["viewer"]).status_code == 404)
        check("wrong method -> 405", http.delete(f"{API}/api/v1/events", headers=H["viewer"]).status_code == 405)
        r = http.get(f"{API}/api/v1/events/does-not-exist", headers=H["viewer"])
        check("missing event -> 404", r.status_code == 404, str(r.status_code))

        # 5. Rate limiting (Firestore-backed, X-Forwarded-For with one trusted hop).
        statuses = []
        for i in range(125):
            r = http.get(f"{API}/api/v1/policies/current", headers={**H["viewer"], "X-Forwarded-For": f"10.9.{i % 250}.1, 203.0.113.77"})
            statuses.append(r.status_code)
        first_429 = statuses.index(429) + 1 if 429 in statuses else None
        check("client limited after 120 requests/min (429)", first_429 == 121, f"first 429 at request {first_429}")
        check("spoofed left-most X-Forwarded-For entries do not evade the limit", statuses[-1] == 429)
        r = http.get(f"{API}/api/v1/policies/current", headers={**H["viewer"], "X-Forwarded-For": "203.0.113.78"})
        check("another client is unaffected", r.status_code == 200, str(r.status_code))
        r = http.get(f"{API}/health", headers={"X-Forwarded-For": "203.0.113.77"})
        check("health probe not rate limited", r.status_code == 200, str(r.status_code))
        r = http.get(f"{API}/api/v1/policies/current", headers={"X-Forwarded-For": "203.0.113.77"})
        check("429 carries Retry-After", r.status_code == 429 and r.headers.get("retry-after") == "60")

        # 6. Audit chain, checkpoint, restart.
        key = WORK / "checkpoint-signing-key.pem"
        trusted = WORK / "trusted_keys.json"
        store = f"local:{WORK / 'checkpoints'}"
        k = checkpoint("keygen", "--private-key-out", str(key), "--trusted-keys", str(trusted))
        check("checkpoint signing key generated outside the repo", k.returncode == 0, k.stderr.strip()[-120:])
        c = checkpoint("create", "--source", "firestore", "--store", store, "--private-key", str(key))
        check("signed checkpoint created from Firestore audit chain", c.returncode == 0, (c.stdout + c.stderr).strip()[-160:])
        http.post(f"{API}/api/v1/demo/run/approval", headers=H["viewer"]).raise_for_status()
        before = http.get(f"{API}/api/v1/events?limit=100", headers=H["viewer"]).json()
        pending = http.get(f"{API}/api/v1/approvals?status=PENDING&limit=100", headers=H["viewer"]).json()["items"]
        check("pending approvals exist before restart", len(pending) >= 1, str(len(pending)))

        code = stop_server(proc)
        # Uvicorn re-raises SIGTERM after a completed graceful shutdown, so
        # the exit status is -15; the log shows whether shutdown completed.
        graceful = code in (0, -signal.SIGTERM) and "Application shutdown complete." in LOG.read_text()
        check("graceful shutdown on SIGTERM (as Render sends on deploy/restart)", graceful, f"exit code {code}")
        proc = start_server()
        after = http.get(f"{API}/api/v1/events?limit=100", headers=H["viewer"]).json()
        check("events persist across restart", after.get("total") == before.get("total") and after["items"][0]["event_id"] == before["items"][0]["event_id"], f"{before.get('total')} -> {after.get('total')}")
        r = http.post(f"{API}/api/v1/approvals/{pending[0]['approval_id']}/decision", headers=H["reviewer"], json={"decision": "APPROVED"})
        check("approval created before restart can be decided after it", r.status_code == 200, str(r.status_code))
        http.post(f"{API}/api/v1/demo/run/safe", headers=H["viewer"]).raise_for_status()
        newest = http.get(f"{API}/api/v1/events?limit=1", headers=H["viewer"]).json()["items"][0]
        check("audit sequence continues after restart", newest.get("sequence", 0) > before["items"][0].get("sequence", 0), f"{before['items'][0].get('sequence')} -> {newest.get('sequence')}")
        c = checkpoint("create", "--source", "firestore", "--store", store, "--private-key", str(key))
        check("second checkpoint after restart", c.returncode == 0, (c.stdout + c.stderr).strip()[-120:])
        v = checkpoint("verify", "--source", "firestore", "--store", store, "--trusted-keys", str(trusted))
        check("audit chain + checkpoints verify after restart", v.returncode == 0, " ".join((v.stdout + v.stderr).split())[:200])

        # 7. Access log: correlation IDs present, no tokens.
        stop_server(proc)
        proc = None
        log_text = LOG.read_text()
        lines = [json.loads(line) for line in log_text.splitlines() if line.startswith('{"event":"http_request"')]
        check("one JSON access-log line per request with correlation ID", len(lines) > 150 and all(l.get("correlation_id") for l in lines), f"{len(lines)} lines")
        check("access log contains no ID tokens", not any(t[:40] in log_text for t in tokens.values()))
        check("access log records the proxy-derived client address", any(l.get("client") == "203.0.113.77" for l in lines))
    finally:
        if proc is not None:
            stop_server(proc)

    failed = [n for s, n in RESULTS if s == "FAIL"]
    print(f"\nRehearsal summary: {len(RESULTS) - len(failed)} PASS, {len(failed)} FAIL")
    print(f"Server log: {LOG}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
