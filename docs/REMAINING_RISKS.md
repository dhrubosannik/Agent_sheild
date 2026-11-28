# Remaining Risks (updated after Phase 13.3)

These are known gaps that Phase 13.2 did **not** close, or closed only partly. Nothing here should be described as solved in presentations or judge Q&A.

## High

1. **The SDK is a guardrail, not a security boundary.** The SDK evaluates policy *inside the agent's own Python process*. Code running in that runtime can:
   - call the original function (`tool.__wrapped__`);
   - mutate `shield.policy`;
   - monkeypatch `shield.evaluate_tool_call`;
   - continue after audit persistence fails.

   `sdk/tests/test_sdk_boundary.py` asserts that each of these bypasses works, so they stay documented. Enforcement against a malicious or compromised agent requires running tools in a separate process or service that the agent cannot modify, which calls `POST /api/v1/evaluate` and holds the credentials the tools need. That architecture is not implemented.

2. **Connection-time destination checks cover supported integrations only.** httpx (sync/async), requests and the opt-in process-wide socket connection guard are covered (Phase 13.3). Native extensions, subprocesses and code that removes the guard are not covered. See DESTINATION_ENFORCEMENT_REPORT.md.

3. **Privileged Firestore access can rewrite history.** The Admin SDK, service-account holders and console users bypass Security Rules. Tampering, deletion and truncation are *detected* by the chain, sequence ledger and head document. However, an attacker who rewrites records **and** the head consistently is not detected. Signed checkpoints are now implemented (Phase 13.3), but the separately controlled store (a retention-locked GCS bucket) does not exist yet, because the project has billing disabled, and the scheduler is not deployed. See AUDIT_CHECKPOINT_IMPLEMENTATION_REPORT.md.

## Medium

4. **Audit throughput is bounded.** The single global chain serializes all appends on one Firestore head document. A per-process lock removes in-instance contention, but cross-instance throughput is bounded by Firestore's per-document write rate. Very high event rates would need sharded chains.

5. **Rate limiting.**
   - The Firestore limiter adds one transaction per request (latency and cost), and is shared per IP key. A flood from one IP across instances can exhaust transaction retries. That fails **closed** (503) by default (`RATE_LIMIT_FAIL_OPEN=false`).
   - `TRUSTED_PROXY_COUNT=1` for Render is an assumption that was **not tested on Render**. If the hop count is wrong, either every client shares one key or `X-Forwarded-For` becomes spoofable.
   - No Firestore TTL policy for `rate_limits` (TTL requires the Blaze/billing plan, which the shared project does not have). Expired counter documents (one per client IP per minute window, a few bytes each) are not deleted automatically; add the TTL override on `rate_limits.expires_at` if billing is enabled, or clean up periodically.

6. **Firestore indexes: drift between the repository and the live project.** The 4 indexes in `firestore.indexes.json` are deployed and live (verified read-only in Phase 14). The shared project has 6 more live indexes that are not in the file. Deploying indexes with `--force` would delete them, so never use `--force`, or reconcile the file first.

7. **Detection of destinations and secrets is pattern-based.**
   - Destinations encoded, split or computed by the tool, or embedded in free text, are not found.
   - Protected values are matched exactly: case changes or base64 evade detection. These are blocked today only when the destination is also unapproved.
   - Prompt-injection detection is a weak heuristic.

8. **No separation of duties for approvals.** A REVIEWER can approve an action they triggered. Approvals also do not re-execute the tool.

9. **Open self-registration.** Any verified email address becomes a VIEWER, who can read all events and run demo scenarios (which write events).

   - **Spark quotas (Phase 14):** each API request costs 1 Firestore read plus 1 write (rate limiter), and each audit event costs about 1 read plus 3 writes. The free plan's daily quotas suffice for small staging use. When they are exhausted, the limiter fails closed and the API returns 503 until the daily reset. Production needs billing. Health probes are now exempt from the limiter.

## Phase 14 (staging preparation)
- Nothing is deployed. Render-specific behaviour (proxy hops, Secret File mount, Linux build, cold starts) and the Vercel build are **NOT TESTED**. See STAGING_SECURITY_TEST_REPORT.md.
- Staging shares the development Firebase project, so staging demo data is mixed with development data. See FIREBASE_PRODUCTION_CHECKLIST.md.
- The CSP `connect-src` allows `https://*.onrender.com`; narrow it to the exact backend origin before production.
- An execution gateway is required before public use as a security control (EXECUTION_GATEWAY_DESIGN.md).

## Low

10. `/docs` uses a CSP with `'unsafe-inline'` scripts, scoped to the documentation pages only. API responses keep `default-src 'none'`. Since Phase 14, `/docs`, `/redoc` and `/openapi.json` are **disabled in staging and production** (unless `ENABLE_API_DOCS=true`).
11. A four-part version string (for example `"1.2.3.4"`) in an argument is classified as a public IP destination (false positive, fails safe).
12. Development identities are accepted from loopback only, but anyone with local shell access to a dev machine can use them. Staging and production refuse to start if `DEV_AUTH_IDENTITIES` is set, and never accept development identities.
13. The local `data/agentshield.db` contains 168 v2 test records written by the test suite before it was isolated. See `AUDIT_INTEGRITY_REPORT.md`.
14. `scripts/emulator_test_results.json` and `scripts/e2e_test_results.json` are tracked files that the verification scripts overwrite on each run.
