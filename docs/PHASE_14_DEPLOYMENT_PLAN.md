# Phase 14 Deployment Plan: Controlled Staging

**Scope:** a staging deployment of the backend on Render and the dashboard on Vercel, using the existing shared Firebase project (`agentsheild-febd5`). **This is not production.** Nothing has been deployed: every step below waits for approval.

## Architecture (unchanged)
```
Browser ── HTTPS ──► Vercel (React/Vite static, CSP)        Firebase Auth (agentsheild-febd5)
   │                                                        ▲ ID tokens (email verified, role claim)
   └──── HTTPS, Bearer ID token ──► Render: FastAPI (agentshield-api-staging)
                                        │ Admin SDK (service account, Secret File)
                                        ▼
                                  Cloud Firestore: audit chain, approvals, rate_limits
```
There is no Supabase or PostgreSQL. Firebase remains the auth provider and the database.

## Review of the existing configuration: findings and fixes
| # | Finding (before Phase 14) | Severity | Fix |
|---|---|---|---|
| 1 | Staging had no safety checks: only `ENVIRONMENT=production` was validated; any other value allowed SQLite, development identities and `http://` CORS | High | `core/deployment.py`: staging and production share strict startup validation; unknown environments are refused |
| 2 | A staging service with `FIREBASE_AUTH_REQUIRED=false` would accept the development identity bypass | High | Dev mode is impossible whenever `ENVIRONMENT` is staging or production |
| 3 | `/docs`, `/redoc` and `/openapi.json` were public in production | Medium | Disabled when deployed (`ENABLE_API_DOCS` to override) |
| 4 | SQLite was initialised at startup even in Firestore mode (a file on Render's ephemeral disk) | Low | SQLite only in SQLite mode |
| 5 | Render health checks went through the Firestore rate limiter: **one Firestore write per probe** against Spark quotas | Medium | `/health`, `/health/ready` exempt |
| 6 | CORS allowed any header with credentials | Low | Explicit headers (the dev header only locally); no credentials; correlation ID exposed; CORS outermost so 429/413/503 keep CORS headers |
| 7 | Correlation ID accepted any caller value; there was no request log | Low | Validated IDs; one JSON access-log line per request, without tokens or query strings |
| 8 | `render.yaml`: no Python version, pytest installed in production, unpinned transitive dependencies, credentials path unspecified, `CORS_ORIGINS` unvalidated | Medium | `PYTHON_VERSION=3.13.5`, `requirements.txt` runtime only, `constraints.txt` pinned, Secret File path, uvicorn flags |
| 9 | `vercel.json`: **no install step for `frontend/`** (the build would fail), no security headers, a rewrite that also caught missing assets | High (deploy) / Medium | `installCommand`, full header set with CSP, asset-safe rewrite, caching |
| 10 | The frontend could be built for deployment with an empty or localhost API URL, the emulator, or a dev identity | Medium | Release-build guard and bundle scan (`frontend/src/release.js`) |
| 11 | Frontend: 401 on expiry was not retried, 5xx messages could show server details, no error boundary | Low | Refresh-once on 401/403, mapped messages with correlation ID, error boundary |
| 12 | `firestore.indexes.json` holds 4 of the 10 live indexes | Medium (operational) | Documented: never deploy indexes with `--force` |
| 13 | Spark plan: Firestore daily quotas, no TTL for `rate_limits`, no PITR, no GCS | High for production | Documented; production requires Blaze |

`firebase.json`, `firestore.rules`, authentication middleware semantics, RBAC and the audit design were reviewed and left unchanged. No authorization was weakened.

## Steps (each needs approval)
| Step | Who | What | Reference |
|---|---|---|---|
| 0 | Team | Review and commit the Phase 14 changes. Choose the deploy branch. Agree that staging writes demo data to the shared project, or decide to use a separate staging project. | this plan |
| 1 | Project owner | Create the staging service account (least privilege) and its JSON key | RENDER_STAGING_GUIDE.md |
| 2 | Deployer | Render: create from the Blueprint; enter the project ID, confirm and CORS; add the Secret File; manual deploy | RENDER_STAGING_GUIDE.md |
| 3 | Deployer | Read-only smoke test against Render; verify the proxy hop count | `scripts/staging_smoke_test.py` |
| 4 | Deployer | Vercel: import; set the `VITE_*` variables for Preview; deploy a preview | VERCEL_STAGING_GUIDE.md |
| 5 | Deployer | Update Render `CORS_ORIGINS` to the Vercel origin; redeploy | |
| 6 | Project owner | Firebase authorized domains; email templates | FIREBASE_PRODUCTION_CHECKLIST.md |
| 7 | Tester | Sign in with **synthetic** verified accounts (VIEWER, REVIEWER; one ADMIN provisioned with `provision_admin.py`). Click through the dashboard and check the browser console for CSP violations. | |
| 8 | Tester (if agreed) | `staging_smoke_test.py --allow-writes` with tokens (demos and one approval; append-only) | STAGING_SECURITY_TEST_REPORT.md |
| 9 | Team | Record the results in a staging-deployment test report | |

## Rollback
- **Render:** roll back to the previous deploy.
- **Vercel:** promote the previous deployment.
- No schema migration exists, so rollback has no data step. Audit data is append-only and never rolled back.

## Out of scope (by instruction)
- No production deployment.
- No production readiness declared.
- No data migration.
- No new Firebase project.
- No GCS bucket (billing).
- No execution gateway build.
