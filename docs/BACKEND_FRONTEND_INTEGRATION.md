# Backend ↔ Frontend Integration

## 1. Endpoints
| | URL |
|---|---|
| Render backend (staging) | `https://agentshield-api-staging-hquq.onrender.com` |
| Liveness | `GET /health` → `{"status":"healthy",…}` |
| Readiness | `GET /health/ready` → `{"status":"ready","checks":{"policy":"ok","firebase":"ok"}}` |
| API docs | **not served** in staging (`/docs` returns 404, by design) |

Checked on 2026-11-28 from the developer's machine: both health endpoints returned 200, and `/api/v1/me` without a token returned 401.

## 2. Frontend API configuration
- **Single API client:** `frontend/src/api/client.js`. There is no other HTTP client. Every request goes through `createRequest()`, which builds `${VITE_API_BASE_URL}${path}`.
- **`VITE_API_BASE_URL`:**
  - **Deployed (Vercel):** `https://agentshield-api-staging-hquq.onrender.com`, set as a Vercel environment variable.
  - **Local development:** `http://127.0.0.1:8000` (in `frontend/.env*`), or empty to use the Vite dev proxy (`/api` → `127.0.0.1:8000`). Local setup is unchanged.
  - Release builds (any build on Vercel, or `VITE_DEPLOYMENT=staging|production`) **refuse** a missing, non-https, localhost or private URL. They also refuse a URL that `vercel.json`'s CSP `connect-src` does not allow, and they scan the bundle for leftover local addresses.
- **Calls used by the dashboard.** All of these exist on the backend; the paths were checked against the backend's route table:

| Client function | Route | Who |
|---|---|---|
| `getHealth` | `GET /health` | public |
| `getMe` | `GET /api/v1/me` | any role |
| `getEvents`, `getEvent` | `GET /api/v1/events`, `/api/v1/events/{id}` | any role |
| `getApprovals` | `GET /api/v1/approvals` | any role |
| `decideApproval` | `POST /api/v1/approvals/{id}/decision` | REVIEWER, ADMIN |
| `getPolicy` | `GET /api/v1/policies/current` | any role |
| `runDemo` | `POST /api/v1/demo/run/{scenario}` | any role |
| `registerUser`, `loginUser`, `syncUser`, `getCurrentUser` | `POST /api/v1/users/register`, `/login`, `/sync`; `GET /api/v1/users/me` | signed-in user (email verification not required for these four) |

## 3. Authentication flow and token handling
```
Register ─► Firebase createUser ─► send verification email ─► POST /users/register (VIEWER profile)
Sign in  ─► Firebase signIn ─► POST /users/login ─► (unverified? "check your email" screen)
Verify   ─► user clicks link ─► "I've verified" ─► token force-refreshed ─► POST /users/sync ─► dashboard
Requests ─► Authorization: Bearer <Firebase ID token> ─► backend verifies signature, expiry,
            audience = agentsheild-febd5, email_verified = true ─► role from custom claim (default VIEWER)
```
- **Token source:** `getCurrentIdToken()` (`frontend/src/firebase/auth.ts`) asks the Firebase SDK, which caches the token and refreshes it before its one-hour expiry. The app stores no tokens itself; Firebase keeps the session in IndexedDB.
- **Retry rules (exactly one retry):**
  - On 403 "Email verification is required", the token is force-refreshed (the email was verified in another tab).
  - On 401 "Invalid or expired Firebase bearer token", the token is force-refreshed (for example after a laptop sleep).
  - If the retry also fails: on 401 the user is asked to sign in again; on 403 the error is shown.
- **Roles:**
  - The backend is authoritative. `/api/v1/me` gives the dashboard the role and permissions for display only (for example, the Approvals page is hidden for VIEWER).
  - New accounts are always VIEWER. Only an ADMIN can change roles (`POST /api/v1/admin/users/{uid}/role`), and the change applies after the user's token refreshes.
- **Sign-out:** `signOut()` clears the Firebase session; the next request has no token and gets 401.
- **Development identities** (`X-AgentShield-Dev-User`) are local-only. The staging backend refuses them, and the release build refuses `VITE_DEV_IDENTITY`.

## 4. CORS requirements (action needed after the Vercel deployment)
The backend reads `CORS_ORIGINS` on Render:
- a **comma-separated** list of **bare origins**;
- each one `https://` + host, **no trailing slash**, no path, no wildcard;
- example: `CORS_ORIGINS=https://agentshield-dashboard.vercel.app`;
- two origins: `CORS_ORIGINS=https://agentshield-dashboard.vercel.app,https://dashboard.example.org`.

| Rule | What happens if it is broken |
|---|---|
| https only, no localhost, no `*` | the backend **refuses to start** in staging (the previous deploy keeps running) |
| **No trailing slash** | the backend starts, but the browser's `Origin` (`https://x.vercel.app`) does not equal `https://x.vercel.app/`, so **every preflight is rejected (400)**. This was tested. |
| Origin not listed (today's state: empty) | the dashboard loads, but every API call fails in the browser with a CORS error |

**How to set it** (whoever has access to the existing Render service; do not recreate it):
1. Render dashboard → `agentshield-api-staging` → **Environment**.
2. Edit `CORS_ORIGINS` to the exact Vercel origin. **Save Changes.**
3. Render restarts the service with the new value; wait for "Live" (about a minute). This is a restart of the existing service, so do it only when authorised.
4. Verify:
   ```
   curl -s -o /dev/null -w "%{http_code}\n" -X OPTIONS \
     https://agentshield-api-staging-hquq.onrender.com/api/v1/me \
     -H "Origin: https://<your-vercel-domain>" \
     -H "Access-Control-Request-Method: GET" \
     -H "Access-Control-Request-Headers: authorization"
   ```
   It must print `200`, and a response header `access-control-allow-origin: https://<your-vercel-domain>` must be present.

Also add the domain (without `https://`) to **Firebase Console → Authentication → Settings → Authorized domains**.

## 5. Connectivity testing
- **Anyone, read-only and anonymous (safe):**
  ```
  python scripts/staging_smoke_test.py \
    --api https://agentshield-api-staging-hquq.onrender.com \
    --origin https://<your-vercel-domain>
  ```
  It checks health, readiness, security headers, that docs are hidden, that every API route returns 401 without a token, that forged tokens and development identities are refused, CORS, and the body-size limit.

  Result on 2026-11-28, before any Vercel domain existed: **27 PASS, 1 FAIL, 2 SKIPPED**. The one failure is "CORS preflight allowed for dashboard origin", which is expected because `CORS_ORIGINS` is still empty.
- **With accounts (after deployment):** sign in through the dashboard. Or export a VIEWER token as `AGENTSHIELD_VIEWER_TOKEN` (and a REVIEWER token as `AGENTSHIELD_REVIEWER_TOKEN`) and rerun the script. `--allow-writes` additionally runs the four demos and one approval decision, which **append** data to the shared Firebase project; use it only with synthetic accounts and team agreement.

## 6. Troubleshooting
| Symptom | Cause | Fix |
|---|---|---|
| Vercel build: `Refusing to build a release bundle` | a missing or wrong `VITE_*` variable (named in the log) | fix it in Vercel, then redeploy |
| Vercel build: `connect-src does not allow VITE_API_BASE_URL` | the API URL differs from the one allowed in `vercel.json` | use the exact Render URL, or update `vercel.json` |
| Browser console: `blocked by CORS policy` / "Cannot reach the AgentShield API" | the dashboard origin is not in `CORS_ORIGINS`, or has a trailing slash | §4 |
| Console: `Refused to connect … Content Security Policy` | the API URL is not in the CSP | same as the `connect-src` row |
| "did not respond in time… try again in a minute" | the free Render instance is waking (30–60 s) | wait and retry |
| "Your session has expired… Sign in again" | the token is invalid even after refresh | sign out and in |
| "Email verification is required" | the email is not verified | click the email link, then "I've verified" |
| `auth/unauthorized-domain` on sign-in | the Vercel domain is not in Firebase Authorized domains | §4, last step |
| "Too many requests. Try again in N seconds" | 120 requests per minute per client | wait |
| "temporarily unavailable" (503) | the backend's Firestore is unreachable, or the daily free-tier quota is used up (the limiter fails closed) | check Render logs and the Firebase usage page |
| Error shows "Reference: …" | a server error; the reference is the correlation ID | search Render logs for that ID |
