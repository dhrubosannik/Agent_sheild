# GCS Audit Checkpoint Setup

**Status: the storage is NOT production-ready.** No bucket exists: `agentsheild-febd5` has billing disabled, and Cloud Storage needs billing. The code (`GCSCheckpointStore`) is implemented and tested against a stand-in client only. Do not describe checkpoints as tamper-resistant until steps 1–6 below have been done **and independently verified** by someone other than the person who set them up.

Background: AUDIT_CHECKPOINT_IMPLEMENTATION_REPORT.md (what a checkpoint is and what it detects).

## Why a separate bucket
Signed checkpoints let a verifier detect that Firestore audit records were rewritten, even when every hash was recomputed. That only works if the attacker who can rewrite Firestore **cannot also delete or replace the checkpoints, or obtain the signing key**. So the bucket and the key need administrators and credentials separate from the Firebase project.

## 1. Project and bucket
- **Recommended:** a separate GCP project, for example `agentshield-audit`, with billing, owned by a different person or group than `agentsheild-febd5`.
- Create the bucket:
  ```
  gcloud storage buckets create gs://agentshield-audit-checkpoints \
      --project=agentshield-audit --location=<region> \
      --uniform-bucket-level-access --public-access-prevention
  ```
- Enable object versioning: `gcloud storage buckets update gs://… --versioning`.
- Enable Cloud Audit Logs: Data Access (`DATA_WRITE`, `DATA_READ`) for Cloud Storage in that project.

## 2. Retention policy, then lock it
```
gcloud storage buckets update gs://agentshield-audit-checkpoints --retention-period=400d
# Review, then lock. Locking is IRREVERSIBLE.
gcloud storage buckets update gs://agentshield-audit-checkpoints --lock-retention-period
```
- Until it expires, no one (including project owners) can delete or overwrite an object. The bucket cannot be deleted while it holds retained objects.
- An **unlocked** retention policy can be removed by a bucket admin. `check-store` reports it as a finding, and `GCSCheckpointStore(require_locked=True)` refuses to write.
- Cost note: each checkpoint is a small JSON file (about 1 KB). Every 5 minutes for 400 days is about 115,000 objects, roughly 115 MB, a negligible storage cost.

## 3. IAM separation
| Identity | Where | Roles | Must NOT have |
|---|---|---|---|
| Checkpoint writer SA (`agentshield-checkpoint-writer@agentshield-audit…`) | bucket | `roles/storage.objectCreator` | delete, `storage.admin`, `setIamPolicy`, any role in the Firebase project beyond reading audit data |
| The same writer SA | `agentsheild-febd5` | `roles/datastore.viewer` (read audit records) | `datastore.user` / owner |
| Verifier (auditor or CI) | bucket | `roles/storage.objectViewer` | write |
| Bucket admins | `agentshield-audit` | owner | **must not** be the Firebase project owners or the backend's service account |
| Backend API SA (Render) | — | **no access to the bucket and no signing key** | — |

`check-store` calls `test_iam_permissions` as the writer and flags it if it can change bucket settings or IAM.

## 4. Signing key
- Generate it **outside the repository**, on the machine or secret manager that will run the job:
  ```
  python scripts/audit_checkpoint.py keygen \
      --private-key-out ~/.config/agentshield/checkpoint-signing-key.pem \
      --trusted-keys config/audit_trusted_keys.json
  ```
  `keygen` refuses paths inside the repository and writes the key with mode 0600.
- Commit **only** `config/audit_trusted_keys.json` (public keys). Store the private key as a secret of the checkpoint job only (`AUDIT_SIGNING_KEY_FILE`, or `AUDIT_SIGNING_PRIVATE_KEY_PEM`). Never put it in the Render API service, Firestore, Vercel or the repository.
- No production key has been generated in this phase (by instruction).

## 5. The checkpoint job (writer)
This is a separate process from the API, with its own identity:
```
python scripts/audit_checkpoint.py schedule --source firestore \
    --store gs://agentshield-audit-checkpoints/agentshield \
    --private-key /etc/secrets/checkpoint-signing-key.pem \
    --interval-seconds 300 --heartbeat-seconds 3600
```
- It writes a checkpoint whenever the chain head moved, and at least hourly (the heartbeat), so a verifier can detect a stopped job.
- Options: a Render **Background Worker** or Cron Job using the writer SA's credentials and the signing key as secret files; or Cloud Run Jobs plus Cloud Scheduler in `agentshield-audit`, which keeps it in the separately administered project (preferred).
- Before the first write: `python scripts/audit_checkpoint.py check-store --store gs://…` must report a locked retention policy, uniform access, and no admin-capable writer.

## 6. Independent verification
Run by a different identity (auditor laptop or CI), with read-only access:
```
python scripts/audit_checkpoint.py verify --source firestore \
    --store gs://agentshield-audit-checkpoints/agentshield \
    --trusted-keys config/audit_trusted_keys.json --max-age-seconds 7200
```
- Exit code 0 means valid. Non-zero means an error was found: `HISTORY_REWRITTEN`, `TRUNCATION`, `MISSING_RECORD`, `MISSING_OR_REORDERED_CHECKPOINT`, `MODIFIED_PREVIOUS_CHECKPOINT`, `STALE_OR_MISSING_CHECKPOINT`, `INVALID_SIGNATURE`, `UNKNOWN_SIGNING_KEY`, `REVOKED_SIGNING_KEY` or `AUDIT_CHAIN_INVALID`.
- Schedule it daily and alert on failure.
- Also verify the bucket configuration independently:
  ```
  gcloud storage buckets describe gs://… --format="yaml(retentionPolicy,iamConfiguration,versioning)"
  ```
  and confirm `retentionPolicy.isLocked: true`.

## Key rotation
1. `keygen` a new key and add its public key to the trusted-keys file (`active`).
2. Deploy the new private key to the job; new checkpoints carry the new `key_id`.
3. Set the old key to `retired` with `not_after` set to the switch-over time. Old checkpoints still verify; anything signed by the old key after `not_after` is rejected.
4. **Compromise:** mark the key `revoked`. Every checkpoint signed by it fails, so create a new checkpoint immediately with the new key and investigate the window between the last trusted checkpoint and now.
5. Destroy retired private keys.

## Recovery
- **Lost local copy:** the bucket is the source of truth.
  - Use `export --store gs://… --out bundle.json` to take an offline copy (for example monthly, to separate media).
  - Use `import --bundle bundle.json --store <spec> --trusted-keys …` to rebuild a store. It verifies every signature first and aborts on conflicting checkpoint IDs.
- **Job stopped:** `verify --max-age-seconds` fails with `STALE_OR_MISSING_CHECKPOINT`. Restart the job. Records written during the gap are covered by the next checkpoint, but were protected only by the hash chain in the meantime.
- **Firestore rewritten:** verification names the first divergent sequence. The checkpoint shows what the head was; recovery is from Firestore backups or PITR (these need Blaze; see FIREBASE_PRODUCTION_CHECKLIST.md). Checkpoints prove tampering; they do not contain the records.

## Verified so far (Phase 13.3 and Phase 14)
- Local store: create, verify, export, import, and tamper detection (18 unit tests, 1 emulator test).
- Phase 14 rehearsal: 2 checkpoints from the Firestore emulator chain, before and after a backend restart, both verified valid.
- GCS store: tested with a stand-in client only (retention refused or accepted, create-only, unlocked-retention and admin-writer findings). **Not tested against a real bucket.**

**Until steps 1–6 are done and independently checked, checkpoint storage is NOT production-ready.**
