# Render Staging Guide (Backend)

**Status: prepared, NOT deployed.** Everything below was rehearsed locally (see STAGING_SECURITY_TEST_REPORT.md). Nothing has been created on Render.

Staging uses the **existing shared Firebase project** (`agentsheild-febd5`), as agreed for Phase 14. It does not use a new project and does not migrate data.

## What the blueprint sets up
`render.yaml` defines **one** web service, `agentshield-api-staging`:

| Setting | Value | Why |
|---|---|---|
| Runtime | Python, `PYTHON_VERSION=3.13.5` | Same as the tested local environment |
| Plan / instances | free, 1 | Staging only; see "Free plan limits" below |
| Build | `pip install -r backend/requirements.txt -c backend/constraints.txt` | Runtime dependencies only (pytest moved to `requirements-dev.txt`), pinned to the exact versions tested |
| Start | `uvicorn backend.app.main:app --host 0.0.0.0 --port $PORT --no-proxy-headers --no-access-log --no-server-header --timeout-graceful-shutdown 20` | Binds Render's port; the app writes its own JSON access log; no `Server` header |
| Health check | `/health` | Liveness, no dependencies, not rate limited |
| Auto-deploy | off | Every staging deploy is started deliberately |

## Environment variables
Set by the blueprint (not secrets):

```
ENVIRONMENT=staging           FIREBASE_TARGET=cloud        DATABASE_MODE=firestore
FIREBASE_AUTH_REQUIRED=true   RATE_LIMIT_BACKEND=firestore RATE_LIMIT_FAIL_OPEN=false
RATE_LIMIT_REQUESTS=120       RATE_LIMIT_WINDOW_SECONDS=60 TRUSTED_PROXY_COUNT=1
DEV_AUTH_IDENTITIES=(empty)   ENABLE_API_DOCS=false
GOOGLE_APPLICATION_CREDENTIALS=/etc/secrets/firebase-admin.json
```

Entered in the dashboard when the blueprint is created (`sync: false`):

| Variable | Value |
|---|---|
| `FIREBASE_PROJECT_ID` | `agentsheild-febd5` |
| `FIREBASE_CLOUD_PROJECT_CONFIRM` | `agentsheild-febd5`. It must equal the project ID: this is the explicit acknowledgement that a non-production deployment is using the shared project. |
| `CORS_ORIGINS` | The Vercel staging origin, for example `https://agentshield-staging.vercel.app`. Use https only, no path, comma separated if there is more than one. May start empty (`""` or unset) before Vercel is deployed; an empty allowlist refuses all cross-origin browser requests. |

## Firebase Admin credentials (Secret File)
1. The **project owner** creates a service account for staging (for example `agentshield-staging-api@agentsheild-febd5.iam.gserviceaccount.com`) with only these roles:
   - `roles/datastore.user` (Firestore read and write);
   - `roles/firebaseauth.admin`, needed by `/api/v1/admin/users/{uid}/role` to set custom claims. If role assignment through the API is not wanted in staging, use `roles/firebaseauth.viewer` instead; token verification needs no IAM role.
2. The owner creates a JSON key and uploads it in Render → service → **Environment → Secret Files** as `firebase-admin.json`. Render mounts it at `/etc/secrets/firebase-admin.json`.
3. The key file is never committed, never pasted into an environment variable, and never put in a `VITE_*` variable. Delete the local copy after uploading.

If the secret file is missing, startup fails with "GOOGLE_APPLICATION_CREDENTIALS points to a file that does not exist". This was tested.

## Startup validation (the service refuses to start)
`backend/app/core/deployment.py` runs at import. For `ENVIRONMENT=staging` or `production` it refuses:
- SQLite (`DATABASE_MODE` other than `firestore`);
- `FIREBASE_TARGET` other than `cloud`, and any emulator host;
- `FIREBASE_AUTH_REQUIRED=false`;
- any `DEV_AUTH_IDENTITIES`, or `DEV_AUTH_ALLOW_REMOTE=true`;
- `RATE_LIMIT_FAIL_OPEN=true`, or `TRUSTED_PROXY_COUNT=0`;
- wildcards, `http://`, localhost or loopback origins, and origins with paths (and an empty `CORS_ORIGINS` in `production`);
- unknown `ENVIRONMENT` values (for example `prod`).

The Firebase checks add: a cloud target requires a valid project ID, a matching `FIREBASE_CLOUD_PROJECT_CONFIRM` (outside production), and an existing credentials file outside the repository. The development identity bypass is disabled in staging even if `FIREBASE_AUTH_REQUIRED` were false.

A failed start leaves the previous Render deploy serving.

## Request logging and correlation IDs
- Each request produces one JSON line on stdout: `correlation_id, method, path` (no query string), `status, duration_ms, client`.
- Authorization headers, tokens, query strings and bodies are never logged. A test asserts this.
- A caller's `X-Correlation-ID` is kept if it matches `[A-Za-z0-9._:-]{1,128}`; otherwise a UUID is generated. It is returned on every response and exposed to the dashboard through CORS, which shows it on server errors.

## Trusted proxy handling (verify after the first deploy)
`TRUSTED_PROXY_COUNT=1` means the client address is the last `X-Forwarded-For` entry, the one appended by Render's proxy. Entries a client adds further left are ignored; the rehearsal proved spoofing them does not evade the limit.

**The hop count on Render is NOT verified.** After the first deploy:
1. Run `curl -s https://<service>.onrender.com/health -H "X-Correlation-ID: hopcheck-1"`.
2. In Render → Logs, find `hopcheck-1`. Its `client` field must be **your public IP** (compare with `curl -s https://api.ipify.org`).
3. If `client` is a Render-internal address, Render added more than one hop: raise `TRUSTED_PROXY_COUNT` until it shows your IP. If it shows a value you control (send `X-Forwarded-For: 1.2.3.4` and check), the count is too high.

## Rate limiting
- Firestore-backed and shared across instances: one transaction per request, one counter document per client per minute in `rate_limits`.
- `/health` and `/health/ready` are exempt, so Render's health probes do not spend Firestore writes.
- The limit fails **closed** (503) if Firestore is unreachable.
- `rate_limits` documents have `expires_at`, but **no TTL policy can be enabled while billing is disabled**, so they accumulate (about 100 bytes each). Clean-up options are in FIREBASE_PRODUCTION_CHECKLIST.md.

## Endpoints exposed
| Route | Access |
|---|---|
| `GET /health`, `GET /health/ready` | Public by design: no data, no Firestore calls |
| `/docs`, `/redoc`, `/openapi.json` | **Not served** (`ENABLE_API_DOCS=false`) |
| All `/api/v1/*` | Firebase ID token with a verified email; role per route. The admin route needs ADMIN. |

There are no debug endpoints. `test_public_route_inventory` fails if a new route is added without a role check.

## Free plan limits (staging only)
- The instance sleeps after about 15 minutes idle; the first request then takes about 30–60 s. The dashboard's 15 s timeout shows "API did not respond in time… try again in a minute". The smoke test uses a 60 s timeout.
- Memory is 512 MB, and the filesystem is ephemeral. Nothing is stored locally in Firestore mode: SQLite is not even initialised.

## Deploy steps (when approved)
1. Render → New → **Blueprint** → select the repository and branch (`main` or `abjoraj`, as agreed).
2. Enter `FIREBASE_PROJECT_ID`, `FIREBASE_CLOUD_PROJECT_CONFIRM` and `CORS_ORIGINS` (use the Vercel staging URL; it can be updated after Vercel is set up).
3. Add the Secret File `firebase-admin.json`.
4. Click **Manual Deploy**. Watch the logs for `Application startup complete.`
5. Run the read-only smoke test from a laptop:
   `python scripts/staging_smoke_test.py --api https://<service>.onrender.com --origin https://<vercel-staging-origin>`
6. Verify the proxy hop count (above).
7. Only with synthetic test accounts and team agreement: run the smoke test with tokens and `--allow-writes`. This appends demo audit events and approvals to the shared project; it never modifies or deletes data.

## Rollback
Render → Deploys → pick the previous deploy → **Rollback**. No database migration is involved, so rollback is safe. Audit data written by the newer deploy remains, as append-only data, and stays valid for the older code.
