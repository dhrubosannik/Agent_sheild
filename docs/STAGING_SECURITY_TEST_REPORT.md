# Staging Security Test Report (Phase 14)

Date: 2026-11-28. **No Render or Vercel deployment exists**, so no test ran against a deployed service. Every result below is from local runs, which are labelled precisely. Nothing was written to the shared Firebase project.

## Test environments used
| Label | What it is | Shared data touched? |
|---|---|---|
| **Unit** | pytest (backend + SDK) and vitest (frontend) | No |
| **Emulator tier** | `scripts/run_emulator_tests.sh`: fresh Auth and Firestore emulators (`demo-agentshield`) | No |
| **Rehearsal** | `scripts/run_staging_rehearsal.sh`: the backend started with **the exact `render.yaml` start command** and the staging settings, against fresh emulators. Two differences, both unavoidable locally: `FIREBASE_TARGET=emulator`, and `ENVIRONMENT=development` (staging refuses a non-cloud target). | No |
| **Real staging mode** | The backend started locally with `ENVIRONMENT=staging`, `FIREBASE_TARGET=cloud` and the shared project ID, using ADC. The in-memory limiter was used so nothing is written; only anonymous and forged-token requests were sent. | **Read-only**; no Firestore access by these requests |
| **Release bundle** | `vite build` with Vercel's `VERCEL=1` and staging variables, served locally with the exact `vercel.json` rewrites and headers, loaded in headless Chrome | One failed sign-in attempt with a synthetic, non-existent address (no account created) |
| **Shared project (read-only)** | `verify_firebase_connection.py` (no test user) and the live index listing | Read-only |

## Results
| Area | Test | Environment | Result |
|---|---|---|---|
| Backend health | `/health` 200; `/health/ready` reports policy ok and Firebase ok | Rehearsal, real staging mode | **PASS** |
| Startup validation | 8 unsafe configurations refused at import: SQLite, dev identities, auth not required, localhost CORS, emulator target, proxy count 0, missing confirm, missing secret file. The correct staging configuration is accepted, with docs disabled. | Real staging mode | **PASS** |
| | 51 parametrised refusals (17 unsafe settings × staging, production and "Staging ") plus the `render.yaml` values validated by the same code | Unit | **PASS** |
| Authentication | Anonymous request to each of the 9 API operations gives 401 | Rehearsal, real staging mode, unit | **PASS** |
| | Forged bearer token gives 401 (verified against Google's real signing certificates) | Real staging mode | **PASS** |
| | Development identity header gives 401; CORS refuses the header | Real staging mode | **PASS** |
| Email verification | Unverified user gets 403 "Email verification is required" | Rehearsal | **PASS** |
| | Real Firebase JS SDK registration → verification → backend access | Emulator tier (E2E) | **PASS** |
| Role authorization | VIEWER: reads 200; decide approval 403; assign role 403 | Rehearsal | **PASS** |
| | New verified user with no claim is VIEWER (**no automatic ADMIN**) | Rehearsal | **PASS** |
| | REVIEWER cannot assign roles; ADMIN cannot demote themselves; ADMIN assigns REVIEWER, effective after token refresh | Rehearsal | **PASS** |
| Dashboard access | Release bundle renders the sign-in screen under the production CSP and reaches Firebase Auth; 0 CSP violations | Release bundle | **PASS** |
| | Authenticated dashboard pages (navigation, roles, mobile, themes) | Phase 13.3 browser checks (development identities) | PASS earlier; **NOT TESTED** in Firebase mode against staging |
| Security event listing | Viewer lists events; events persist across restart (11 → 11, same newest event) | Rehearsal | **PASS** |
| Policy access | Viewer reads the current policy | Rehearsal | **PASS** |
| Approval workflow | Reviewer decides a pending approval (200); a second decision gets 409; an approval created before a restart is decided after it | Rehearsal | **PASS** |
| | Concurrent decisions: exactly one succeeds | Emulator tier | **PASS** |
| Audit logging | v2 chain continues across restart (sequence 12 → 14); 2 signed checkpoints (before and after restart) verify valid | Rehearsal | **PASS** |
| | One JSON access-log line per request (185 lines) with correlation IDs; **no ID tokens** in the log | Rehearsal | **PASS** |
| Rate limiting | Firestore-backed: request 121 in a minute gets 429 with `Retry-After: 60`; spoofed left-most `X-Forwarded-For` entries do not evade it; another client is unaffected; health probes are never limited | Rehearsal | **PASS** |
| | Proxy hop count on Render | — | **NOT TESTED** (needs a deploy) |
| Destination protection | Through `/api/v1/evaluate`, these are all BLOCKed: metadata IP, loopback, decimal-encoded loopback (`2130706433`), `metadata.google.internal` | Rehearsal | **PASS** |
| | Connection-time guards (rebinding, redirects, httpx/requests/socket) | Unit (Phase 13.3, 13 tests) | **PASS** |
| Four demo scenarios | safe → ALLOW, malicious → BLOCK, redaction → REDACT, approval → REQUIRE_APPROVAL ×2 | Rehearsal (via `staging_smoke_test.py --allow-writes`) | **PASS** |
| Error handling (API) | Malformed JSON 422 without internals; unknown fields 422; unknown route 404; wrong method 405; missing event 404; oversized body 413 | Rehearsal | **PASS** |
| Error handling (dashboard) | Messages for 401, 429 (with Retry-After), 503 and 5xx (with correlation ID, no server details), network failure, timeout and non-JSON responses; expired-token refresh-once; error boundary | Unit (6 new tests) | **PASS** |
| Restart behaviour | SIGTERM → "Application shutdown complete" (graceful); restart; data, approvals and the chain intact | Rehearsal | **PASS** |
| CORS | Allowed origin OK without credentials; unknown origin refused; unknown headers refused; error responses (401/429) keep CORS headers | Unit, rehearsal, real staging mode | **PASS** |
| Debug and docs endpoints | `/docs`, `/redoc`, `/openapi.json` return 404 | Rehearsal, real staging mode | **PASS** |
| Security headers | API: nosniff, DENY, no-store, CSP `default-src 'none'`, no `Server` header. Frontend: CSP, HSTS, X-Frame-Options, Referrer-Policy, Permissions-Policy, immutable assets, no-cache index | Real staging mode, release bundle | **PASS** |
| Release build guard | No configuration → refused; localhost API → refused; correct staging config → built; bundle contains the Render URL and no dev addresses; no source maps | Release bundle, unit (15 tests) | **PASS** |
| Dependency install | Clean Python 3.13 venv from `requirements.txt` (+ pytest) → 346 tests pass. This was macOS; Render runs Linux. | Local | **PASS** (Linux NOT TESTED) |
| Shared project | Config, Admin init, Auth reachable, Firestore read, events and approvals repositories (read-only): 6 PASS, 2 SKIPPED (need a test user), 0 FAIL. All 4 repository indexes live; 6 extra live indexes noted. | Shared project (read-only) | **PASS** |

## Regression totals (actual)
| Suite | Result |
|---|---|
| Backend + SDK (pytest) | **411 passed** (Phase 13.3: 346; +65 deployment tests) |
| Frontend (vitest) | **50 passed**, 1 skipped (emulator E2E, run in the tier) (Phase 13.3: 29) |
| Frontend local build | built |
| Emulator tier | **30 passed**; E2E 1 passed; older scripts 44/44 |
| Staging rehearsal | **35 PASS, 0 FAIL** (including the embedded smoke test: 39 PASS) |
| Smoke test, real staging mode (read-only) | **28 PASS, 0 FAIL, 2 SKIPPED** |

## Not tested (requires approval to deploy, or owner access)
- Anything on Render or Vercel infrastructure: TLS, proxy hops, cold starts, the Secret File mount, Linux wheels, Vercel's build environment.
- Real Firebase sign-in of a verified account against a deployed backend; email delivery from the production domain.
- GCS checkpoint store against a real bucket.
- Firestore quota exhaustion behaviour on the Spark plan (expected: the rate limiter fails closed, returning 503).
- Load or soak testing.
