# Firebase Production Checklist

Each item is marked with what was **verified** in Phase 14, what is **owner action** (needs console or IAM access on `agentsheild-febd5`), or what is a **blocker** before production. Nothing in this phase modified shared Firebase data, rules or indexes.

## Authentication
| Item | Status |
|---|---|
| Email/Password provider enabled | Verified earlier (shared connection setup). The read-only Auth lookup passes today. |
| Email verification required by the backend (`email_verified == true`, else 403) | **Verified**: unit tests plus the emulator rehearsal (an unverified user gets 403) |
| ID token validation: signature, expiry, `aud == FIREBASE_PROJECT_ID` | **Verified**: a forged token gets 401 in true `ENVIRONMENT=staging` mode against Google's real certificates; a project-mismatch unit test |
| Expired token handling | **Verified**: the dashboard refreshes once on 401 or 403 and then asks the user to sign in again (unit tests) |
| Roles from the `role` custom claim; a missing or unknown role becomes **VIEWER** | **Verified**: a new verified user is VIEWER; no automatic ADMIN |
| Role changes only by an ADMIN (`/api/v1/admin/users/{uid}/role`) or by `scripts/provision_admin.py` (run by the owner with their own credentials) | **Verified**: REVIEWER gets 403; an ADMIN cannot demote themselves; the change applies after token refresh |
| Authorized domains include the Vercel staging and production domains | **Owner action** |
| Email templates (verification and reset): sender name, action URL | **Owner action** |
| Self-registration is open: any verified email becomes VIEWER (it can read events and policies and run demos) | **Blocker or decision.** Before production either disable sign-up (Identity Platform "allow sign-ups" off, invite only), or restrict by email domain in a blocking function (requires Blaze), or accept and document it. |
| Abuse protection on sign-up and sign-in (App Check, reCAPTCHA Enterprise) | Not configured; recommended for production |

## Authorization
| Item | Status |
|---|---|
| Every `/api/v1/*` route requires a role | **Verified**: the route-inventory test, and anonymous calls get 401 on all 9 operations (rehearsal and real staging mode) |
| VIEWER cannot decide approvals or assign roles | **Verified** (403) |
| Development identities impossible in staging and production | **Verified**: startup refuses `DEV_AUTH_IDENTITIES`; the header is refused (401); CORS does not allow the header |
| Separation of duties (requester ≠ approver) | Not enforced: an open production risk (see the readiness report) |

## Firestore
| Item | Status |
|---|---|
| Rules: browsers can never write audit events, transitions, checkpoints, approvals, security events or system metadata; only ADMIN-claimed users may write `users` and `policies`; everything else (including `rate_limits` and the sequence ledger) is denied; all reads need a verified email | Deployed earlier; `firestore.rules` is unchanged since. Rules emulator tests pass. |
| Any verified user can **read** audit events and approvals directly with the Firestore client SDK. This matches VIEWER API access, but it means self-registration also grants direct read access. | Decide together with self-registration (below) |
| The 4 composite indexes in `firestore.indexes.json` | **Verified live today** (read-only listing): all 4 present |
| 6 more live indexes not in the repository (`approvals`, `policies`, `security_events`), from earlier or other work | **Do not deploy indexes with `--force`**: that deletes indexes missing from the file. Deploy with `firebase deploy --only firestore:indexes` and answer **No** to deletions, or first add the existing ones to the file. |
| Approval decisions are transactional (exactly one decision; a second gets 409) | **Verified**: emulator concurrency tests; the rehearsal got 409 on a re-decision |
| Audit persistence: append-only v2 chain, unique sequences, head state; survives a restart | **Verified**: rehearsal restart, with the chain and 2 signed checkpoints valid afterwards |
| Privileged (Admin SDK) edits to audit documents | **Detected, not prevented** (chain plus signed checkpoints). Production needs external checkpoint storage (GCS_AUDIT_CHECKPOINT_SETUP.md). |
| Historical records | Not modified; no migration run. Legacy (v1) records remain marked unverified. |
| Point-in-time recovery, delete protection, backups | **Owner action**: enable delete protection (free). PITR and scheduled backups require Blaze. |

## Rate limiting
| Item | Status |
|---|---|
| Firestore-backed, shared across instances, fails closed | **Verified**: the 121st request in a minute gets 429 with `Retry-After: 60`, another client is unaffected, and spoofed `X-Forwarded-For` prefixes do not evade it |
| Health probes exempt (no Firestore write per probe) | **Verified** |
| `rate_limits` clean-up | **Blocker for long-running use.** TTL policies need billing. Until then, documents accumulate (one per client per minute). Enable a TTL on `rate_limits.expires_at` once billing is on (`firestore.indexes.json` fieldOverrides, or the console). |
| Render proxy hop count (`TRUSTED_PROXY_COUNT=1`) | **Not verified on Render**; procedure in RENDER_STAGING_GUIDE.md |

## Quotas and billing (the shared project is on the free Spark plan; billing is disabled)
Spark daily Firestore quotas at the time of writing are about **50,000 reads, 20,000 writes and 20,000 deletes per day**. Confirm them in the console. The backend's costs:

| Operation | Firestore cost |
|---|---|
| Any API request (rate limiter) | 1 read + 1 write |
| Audit event (evaluate, demo step) | 1 read + 3 writes (event, sequence ledger, chain head), +1 for status transitions |
| Dashboard refresh (5 API calls, up to 100 events listed) | about 110 reads + 5 writes |
| `/health`, `/health/ready` | 0 |

That is enough for a small staging team (a few hundred dashboard refreshes a day), but **not for production**. When the quota is exhausted, Firestore errors make the rate limiter fail **closed**, so every request returns 503 until the daily reset. Production requires **Blaze (billing)**, which also unlocks TTL, PITR, backups and the Cloud Storage bucket for checkpoints.

## Shared-data protection during staging
- Automated tests use only the emulator (`demo-agentshield`); `AGENTSHIELD_TEST_MODE=1` refuses a cloud target.
- Against the shared project, `scripts/staging_smoke_test.py` is **read-only by default**. `--allow-writes` only appends demo audit events and approvals; it never modifies or deletes. Use it only with synthetic accounts and team agreement.
- **Decision for the team:** staging and development share one project, so staging demo events appear alongside development data. A separate staging project (with billing) is the clean long-term option; it was not created, by instruction.

## Before production (summary)
1. Billing (Blaze), then a TTL on `rate_limits`, PITR or backups, and delete protection.
2. Decide on self-registration (invite only, or a domain restriction).
3. Authorized domains and email templates for the production domain.
4. A dedicated least-privilege service account for production, ideally in a **separate production project**.
5. The checkpoint bucket in a separately administered project (GCS_AUDIT_CHECKPOINT_SETUP.md).
6. Confirm the Render proxy hop count.
