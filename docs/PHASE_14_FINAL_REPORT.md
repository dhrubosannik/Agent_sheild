# Phase 14: Staging Deployment & Production Infrastructure Preparation

Date: 2026-11-28 · Branch: `abjoraj` (uncommitted at time of writing) · **Nothing deployed** to Render or Vercel · No shared Firebase data modified · **Production readiness NOT declared**.

## Verdicts
| # | Area | Verdict |
|---|---|---|
| 1 | Review of deployment configuration | **Done**: 13 findings, 11 fixed in code or config, 2 documented (index drift, Spark quotas). See PHASE_14_DEPLOYMENT_PLAN.md. |
| 2 | Render backend preparation | **Ready for staging deploy, not deployed.** The start command, validation, logging, CORS, health and rate-limit behaviour were rehearsed locally. Render-specific behaviour (proxy hops, secret mount, Linux build) is **NOT TESTED**. |
| 3 | Firebase preparation | **Verified** for auth, email verification, token validation, RBAC, transactional approvals, audit persistence and rate limiting (emulator plus read-only shared checks). Owner actions are open: authorized domains, templates, billing, self-registration decision. |
| 4 | Vercel frontend preparation | **Ready for staging deploy, not deployed.** The release guard, CSP and routing were verified with a local Vercel stand-in and headless Chrome. |
| 5 | Signed audit checkpoint infrastructure | **Documented. NOT production-ready**: no bucket (billing disabled); retention and IAM not verified; no production signing key (by instruction). |
| 6 | Isolated execution gateway | **Required before public production use** as a security control. Designed, not built. The SDK does not provide isolation. |
| 7 | Staging deployment configuration | **Prepared** (`render.yaml`, `vercel.json`, guides). The public route inventory is checked: only `/health` and `/health/ready` are public; docs are off; there are no debug or admin routes without ADMIN. |
| 8 | Final testing | **PASS locally** (see below); deployed-environment tests **NOT TESTED** |
| 9 | Documentation | 8 documents created |

## Changes
**Backend**
- `core/deployment.py` (new): staging and production startup validation; CORS origin rules; docs exposure.
- `core/auth.py`: development identities impossible in staging and production.
- `core/rate_limit.py`: deployed-environment rule for the in-memory limiter.
- `core/config.py`: `ENABLE_API_DOCS`, `ACCESS_LOG_ENABLED`.
- `core/security_middleware.py`: validated correlation IDs, JSON access log, health probes exempt from rate limiting.
- `main.py`: validation order; docs gating; strict CORS (outermost, no credentials, explicit headers, exposed correlation ID); SQLite only in SQLite mode.
- `api/health.py`: `/health/ready` readiness (no network, no Firestore).
- `requirements.txt` is now runtime only; new `requirements-dev.txt` and `constraints.txt` (pinned).

**Frontend**
- `src/release.js` (new) and `vite.config.js`: release-build guard and bundle scan; Vercel `process.env` variables included; no source maps.
- `src/api/client.js`: `ApiError`, mapped messages with correlation ID, 401/403 refresh-once, timeout and network and invalid-response handling (15 s timeout).
- `src/components/ErrorBoundary.jsx` (new) and `main.jsx`.
- `src/firebase/config.js`: message no longer embeds a local address.

**Deployment configuration:** `render.yaml` (staging service) and `vercel.json` (install, headers, CSP, caching, routing).

**Scripts**
- `staging_smoke_test.py`: read-only by default; safe against real staging.
- `staging_rehearsal.py` and `run_staging_rehearsal.sh`: emulator only.

**Tests**
- `backend/tests/test_deployment_config.py`: 65.
- `frontend/src/release.test.js`: 15.
- `client.test.js`: +6.

**Docs**
- New: PHASE_14_DEPLOYMENT_PLAN, RENDER_STAGING_GUIDE, VERCEL_STAGING_GUIDE, FIREBASE_PRODUCTION_CHECKLIST, GCS_AUDIT_CHECKPOINT_SETUP, EXECUTION_GATEWAY_DESIGN, STAGING_SECURITY_TEST_REPORT, PHASE_14_FINAL_REPORT.
- Updated: the install commands in README and the running guides; pointers in the older deployment guides.

## Test results (actual)
| Suite | Result |
|---|---|
| Backend + SDK | **411 passed** |
| Frontend | **50 passed**, 1 skipped (run in the emulator tier) |
| Frontend local build / staging release build | built / built (refused when misconfigured, as intended) |
| Emulator tier | **30 passed**; E2E passed; older scripts 44/44 |
| Staging rehearsal (Render start command, emulator) | **35 PASS / 0 FAIL** |
| Real `ENVIRONMENT=staging` boot, read-only smoke test | **28 PASS / 0 FAIL / 2 SKIPPED**; 8 unsafe configurations refused |
| Release bundle under the production CSP (headless Chrome) | Loads and reaches Firebase Auth; **0 CSP violations** |
| Shared project (read-only) | 6 PASS / 2 SKIPPED / 0 FAIL; repository indexes all live |

## Remaining production blockers
1. **Execution gateway** (EXECUTION_GATEWAY_DESIGN.md). Without it AgentShield is a guardrail, not an isolation boundary.
2. **Billing (Blaze)** on the Firebase project. Without it there are daily Firestore quotas (when they run out, the API fails closed with 503), no TTL for `rate_limits`, no PITR or backups, and no Cloud Storage.
3. **Checkpoint storage:** a separately administered bucket with a locked retention policy and verified IAM; a production signing key generated outside the repository; the scheduler job deployed and verified independently.
4. **A real staging deployment and its tests:** the Render proxy hop count, Secret File, Linux build, cold starts; the Vercel build environment; signing in with verified accounts end to end; CSP in a real browser on the real domains.
5. **A dedicated production Firebase project** (or an explicit decision to keep one shared project) and a least-privilege production service account.
6. **Self-registration policy.** Today any verified email becomes VIEWER and can read events and policies (via the API and directly through Firestore).
7. **Separation of duties** for approvals; executing approved requests is still manual. The gateway design covers single-use execution.
8. **Operational items:** authorized domains, email templates, monitoring and alerting on 5xx/503 and checkpoint verification, and an index-drift reconciliation (never use `--force`).
9. ~~Narrow the CSP `connect-src` to the exact backend origin.~~ Done in the frontend integration (IMPLEMENTATION_REPORT.md).

**Production readiness is not declared.** Staging preparation is complete; this phase stops here for approval.
