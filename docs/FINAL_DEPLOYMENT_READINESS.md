# Final Deployment Readiness (after Phase 13.3)

> **Phase 14 update:** staging preparation is complete but nothing is deployed. Current blockers and results: [PHASE_14_FINAL_REPORT.md](PHASE_14_FINAL_REPORT.md) and [STAGING_SECURITY_TEST_REPORT.md](STAGING_SECURITY_TEST_REPORT.md). Production readiness is still **not** declared.

**Overall assessment: ready for deployment *review*, NOT production-ready.** Nothing has been deployed publicly. The items below must be resolved or explicitly accepted by the team before a production launch.

## Area verdicts
| Area | Verdict | Basis |
|---|---|---|
| Deterministic policy engine and demo scenarios | **PASS** | 4 original scenarios: ALLOW / BLOCK / REDACT / REQUIRE_APPROVAL×2, with identical results |
| Destination classification (evaluation time) | **PASS** | 99 tests; the original review bypasses are blocked |
| Destination enforcement (connection time) | **PARTIAL** | PASS for httpx sync/async, requests and the socket connection guard (13 tests). Arbitrary or native or subprocess network activity is not covered. |
| Email verification and token refresh | **PASS** | Unit tests, emulator end to end, real Firebase SDK end to end |
| Authentication and authorization (RBAC) | **PASS** | Backend role checks; `/api/v1/me`; VIEWER decision → 403; emulator tests |
| Approvals (transactional, single decision) | **PASS** | SQLite and Firestore concurrency tests: exactly one 200 |
| Audit log (append-only, v2 hash chain) | **PASS** (SQLite) · **PARTIAL** (Firestore) | Firestore privileged writes are detected, not prevented |
| Signed audit checkpoints | **PARTIAL** | Implementation and detection PASS. GCS store NOT TESTED live (billing disabled). Scheduler not deployed. |
| Firestore rules and indexes | **PASS** | Deployed to `agentsheild-febd5`; matches the repository; 4 indexes READY |
| Shared Firebase connection | **PASS** | 9/9 with a synthetic user (Phase 13.2 follow-up); 6/6 read-only today, no writes |
| Rate limiting | **PASS** locally · **NOT TESTED** on Render | Firestore store tested on the emulator; Render proxy hop count unverified |
| Dashboard navigation (desktop, mobile, themes, roles) | **PASS** | Unit tests plus real-browser checks (CDP 390 px, light/dark) |
| SDK security boundary | **Documented** (the limitation remains) | SDK_SECURITY_BOUNDARY.md; limitation tests |
| Render backend deployment | **NOT TESTED** | Not deployed by request |
| Vercel frontend deployment | **NOT TESTED** | Not deployed by request |

## Regression results (actual, 2026-11-28)
| Suite | Result |
|---|---|
| Backend + SDK (`pytest`) | **346 passed** (Phase 13.2: 310) |
| Frontend unit (`vitest`) | **29 passed**, 1 skipped (the emulator E2E, which runs in the emulator tier) |
| Frontend production build | built |
| Firebase emulator pytest (fresh `emulators:exec`) | **30 passed** |
| Email-verification E2E (real Firebase JS SDK + real backend) | passed |
| Older emulator and E2E scripts | 26/26 and 18/18 PASS |
| Four original demo scenarios (CLI, temp database) | ALLOW / BLOCK / REDACT / REQUIRE_APPROVAL ×2 as before |
| Audit integrity, real local database (read-only) | 306 verified records valid; 370 legacy consistent (not proven) |
| Checkpoint CLI on a copy of the real database | create, verify (valid), export, import: all OK |
| Concurrent audit writes / approval concurrency | pass (SQLite + Firestore emulator, including multi-process) |
| Shared project (read-only) | 6 PASS, 2 SKIPPED (those need a test user), 0 FAIL |

## Blockers before production
1. **Isolated execution gateway (high).** Enforcement against a compromised agent needs tools to run outside the agent process (see SDK_SECURITY_BOUNDARY.md). Without it, AgentShield is a guardrail, not a sandbox.
2. **Checkpoint store (high).** Enable billing, or use a separate GCP project with billing, and create a bucket with a **locked** retention policy, uniform access and an `objectCreator`-only writer. Then run `check-store` and deploy the scheduler (Render Cron / Cloud Scheduler). Generate the production signing key and commit only its public key.
3. **Render deployment verification (medium).**
   - `TRUSTED_PROXY_COUNT`, `CORS_ORIGINS`, the Firestore rate-limit cost and latency, the secret files for the service account and signing key, `ENVIRONMENT=production` startup checks.
   - The production Firestore rate limiter writes one document per request window per client, and without TTL (billing) these documents are never cleaned up.
4. **Network egress controls (medium).** In production, restrict the agent or tool runtime's egress at the network layer; the in-process guards are defence in depth.
5. **Operational items (medium).**
   - Open self-registration: any verified email becomes VIEWER.
   - No separation of duties for approvals.
   - Approved requests are not executed automatically.
   - Firebase Auth email templates and authorized domains for the production domain.
   - Legacy records remain unverified by design.
6. **Visual check in Firebase mode (low).** The navigation was clicked through with development identities only.

## Not done in this phase (by instruction)
- No public deployment.
- No changes to shared Firebase data.
- No SQLite-to-Firestore migration.
