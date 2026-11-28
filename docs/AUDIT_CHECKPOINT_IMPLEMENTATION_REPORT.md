# Audit Checkpoint Implementation Report (Phase 13.3 §2)

**Verdict: PARTIAL.** Checkpoint creation, signing, verification, export and recovery, and all tamper detection are implemented and tested (**PASS**). The Google Cloud Storage store is implemented with enforced controls but is **NOT TESTED against a real bucket**: the shared project has billing disabled, and Cloud Storage buckets require billing. Periodic generation is implemented as a scheduler command but is **not deployed** as a running service.

## What a checkpoint is
An Ed25519-signed JSON document:

```text
{format, checkpoint_id, created_at, chain_version: 2, sequence, head_hash,
 verified_record_count, previous_checkpoint_id, previous_checkpoint_digest,
 key_id, legacy: {record_count, unsequenced_count, internally_consistent,
 proves_historical_integrity: false}, source}
```

- It vouches **only for verified (v2) records**. Legacy records are summarised and explicitly marked as not proven.
- A checkpoint is **refused if the chain does not verify**, so a checkpoint never vouches for a broken chain.
- Each checkpoint links to the previous one by ID and SHA-256 digest.

**Why it matters.** The hash chain alone cannot detect an attacker with database access who rewrites records *and* recomputes every hash and the head. A checkpoint signed earlier by a key the attacker does not hold, and stored where they cannot modify it, can.

## Components
| File | Purpose |
|---|---|
| `backend/app/services/audit_checkpoint.py` | Key generation and loading, trusted-key registry, checkpoint creation and signing, verification, Local and GCS stores, export and import |
| `scripts/audit_checkpoint.py` | Independent CLI: `keygen`, `create`, `schedule`, `verify`, `export`, `import`, `check-store`. It reads audit records **read-only**: SQLite `mode=ro`, or Firestore through the configured target. |
| `backend/tests/test_audit_checkpoint.py` (18 tests), `backend/tests/emulator/test_emulator_audit_checkpoint.py` (1 test) | Detection, stores, CLI end to end, Firestore |

## Keys (kept outside Firestore and outside the repository)
- **Private key:** an Ed25519 PKCS#8 file written with mode 0600 by `keygen`. `keygen`, `create` and `load_signing_key` **refuse any path inside the repository**. In production it is supplied as `AUDIT_SIGNING_PRIVATE_KEY_PEM` (a Render secret) or as a secret file (`AUDIT_SIGNING_KEY_FILE`). It is never written to Firestore.
- **Public keys:** a trusted-keys JSON file (`key_id`, PEM, `not_before`, `not_after`, `status` active/retired/revoked). It is safe to commit (suggested location: `config/audit_trusted_keys.json`). Verifiers need only this file.
- **`key_id`:** `ed25519:` plus the first 16 hex characters of SHA-256 of the raw public key. It is re-derived on load, so a mislabelled key is rejected.

## Detection (all tested)
| Attack or failure | Detected as |
|---|---|
| Signature bytes altered | `INVALID_SIGNATURE` |
| Checkpoint payload altered (e.g. count or head) | `INVALID_SIGNATURE` |
| Checkpoint signed by an unknown key | `UNKNOWN_SIGNING_KEY` |
| Key revoked, or checkpoint outside the key's validity window | `REVOKED_SIGNING_KEY`, `KEY_NOT_VALID_AT_CHECKPOINT_TIME` |
| Middle checkpoint deleted or reordered | `MISSING_OR_REORDERED_CHECKPOINT` (broken ID link) |
| Previous checkpoint replaced | `MODIFIED_PREVIOUS_CHECKPOINT` (broken digest link) |
| Newest checkpoint(s) deleted, or scheduler stopped | `STALE_OR_MISSING_CHECKPOINT` (newest older than `--max-age-seconds`) |
| No checkpoints at all | `NO_CHECKPOINTS` |
| Records rewritten **with all hashes recomputed** (the chain itself still verifies) | `HISTORY_REWRITTEN` |
| Records deleted after a checkpoint, with the head recomputed | `TRUNCATION` |
| Record vouched for by a checkpoint missing | `MISSING_RECORD` |
| Chain broken outright | `AUDIT_CHAIN_INVALID` |
| Privileged Firestore edit (emulator) | verification fails |
| Tampered export bundle on import | rejected (`INVALID_SIGNATURE`); a conflicting checkpoint ID aborts the import |

Records appended after the newest checkpoint are reported (`records_after_latest_checkpoint`) and are protected only by the hash chain until the next checkpoint.

## Periodic generation
`audit_checkpoint.py schedule --interval-seconds N --heartbeat-seconds H` writes a checkpoint whenever the chain head moved, and at least every *H* seconds even without new events. That heartbeat is what lets `verify --max-age-seconds` treat a missing recent checkpoint as an error. Deployment options:
- a Render Cron Job or background worker running `create` every few minutes;
- Cloud Scheduler plus Cloud Run Jobs.

**None is deployed** (no public deployment in this phase).

## Separately controlled storage: Google Cloud Storage
`GCSCheckpointStore` (`--store gs://<bucket>/<prefix>`):
- writes with `if_generation_match=0`, so an existing object is never overwritten by this code;
- **checks the bucket's controls before every write**, and refuses unless a retention policy of at least `min_retention_seconds` (default 365 days) is set;
- can require the policy to be **locked** (`require_locked=True`);
- flags missing uniform bucket-level access;
- uses `test_iam_permissions` to flag a writer that can change bucket settings or IAM.

`check-store` prints these findings.

**A checkpoint in Cloud Storage is not immutable by itself.** The claim holds only when all of the following are true:
1. **Retention policy set and locked:** `gcloud storage buckets update gs://BUCKET --retention-period=400d`, then `--lock-retention-period`. Locking is irreversible: objects cannot be deleted or replaced before expiry by anyone, including owners. An unlocked policy can be removed by a bucket admin and is reported as such.
2. **Uniform bucket-level access** enabled (no per-object ACLs).
3. **Writer identity** (the service account running `create`/`schedule`) holds only `roles/storage.objectCreator` on that bucket: no delete, no bucket admin, no IAM admin. **Verifier identity:** `roles/storage.objectViewer`.
4. The bucket lives in a project, or at least under principals, **separate from the Firestore audit database's administrators**. Ideally it is a separate GCP project, so compromising the app's service account or the Firebase project does not grant bucket administration.
5. Object versioning on, and Cloud Audit Logs (Data Access) enabled for the bucket.

**Status:** implemented and tested with a stand-in client (retention refused / accepted, create-only, listing, unlocked-retention and admin-writer findings). **NOT TESTED live:** `agentsheild-febd5` has billing disabled (the earlier TTL deploy failure confirmed this), so no bucket can be created. Until a bucket exists, use `local:<dir>` plus regular `export` copies to separate media; the local store has no tamper resistance.

## Export and recovery
- `export --store SPEC --out bundle.json`: every checkpoint, ordered, in one signed-content bundle.
- `import --bundle bundle.json --store SPEC --trusted-keys FILE`: verifies every signature first, skips identical checkpoints, and aborts on conflicting IDs. This is used to rebuild a lost local store, or to move between stores.

## Key rotation
1. `keygen --private-key-out <new path outside repo> --trusted-keys config/audit_trusted_keys.json` adds the new public key as `active`.
2. Deploy the new private key (secret) to the checkpoint job; new checkpoints carry the new `key_id`.
3. In the trusted-keys file, set the old key's `status` to `retired` and `not_after` to the switch-over time. Old checkpoints remain verifiable; anything signed by the old key **after** `not_after` is rejected.
4. **If a key is compromised:** set `status: revoked`. Every checkpoint signed by it now fails verification. Then create a new checkpoint with the new key immediately, and investigate the window.
5. Destroy the old private key once it is retired.

## Legacy records
Legacy (v1) records are preserved unchanged. Each checkpoint carries their count and consistency, with `proves_historical_integrity: false`, and `verify` lists them as unverified. **Real local data** (a copy of `data/agentshield.db`): 306 verified records checkpointed and verified; 370 sequenced plus 1,153 unsequenced legacy records reported as unverified.

## Tests executed
- `test_audit_checkpoint.py`: 18 tests pass. They cover all detection cases above, export/recovery, the GCS controls, keys refused inside the repo, and a CLI run of keygen (0600 file mode), create, schedule (no duplicate checkpoint without new records), verify, tamper → exit 1, and export.
- Emulator: Firestore-backed chain checkpoint created and verified, then a privileged document edit detected. Passes.
- Manual CLI on a copy of the real local database: keygen, create, verify (valid), export, import into a fresh store (1 restored), check-store, and a key inside the repo refused.
