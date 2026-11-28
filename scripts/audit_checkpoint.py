"""AgentShield signed audit checkpoints: CLI.

    keygen    --private-key-out PATH --trusted-keys FILE
    create    --source sqlite|firestore [--database PATH] --store SPEC
    schedule  --interval-seconds N  (same options as create; runs until stopped)
    verify    --source ... --store SPEC --trusted-keys FILE [--max-age-seconds N]
    export    --store SPEC --out BUNDLE.json
    import    --bundle BUNDLE.json --store SPEC --trusted-keys FILE
    check-store --store gs://bucket/prefix

Store SPEC: local:<dir> or gs://<bucket>/<prefix>.
Signing key: --private-key FILE, or AUDIT_SIGNING_KEY_FILE, or
AUDIT_SIGNING_PRIVATE_KEY_PEM (e.g. a Render secret). Never inside the repo,
never in Firestore. Verification needs only the public trusted-keys file.

Records are read read-only: SQLite is opened with mode=ro; Firestore through
the configured FIREBASE_TARGET (AGENTSHIELD_ENV_FILE selects the env file).
"""

from __future__ import annotations

import argparse
from datetime import UTC, datetime, timedelta
import json
import os
from pathlib import Path
import sqlite3
import sys
import time

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from backend.app.services.audit_checkpoint import (  # noqa: E402
    CheckpointError,
    add_trusted_key,
    create_checkpoint,
    export_bundle,
    generate_keypair,
    import_bundle,
    load_signing_key,
    load_trusted_keys,
    open_store,
    verify_against_checkpoints,
)
from backend.app.services.audit_integrity import CHAIN_VERSION  # noqa: E402


def load_records(source: str, database: str | None) -> tuple[list[dict], dict | None, dict]:
    if source == "sqlite":
        path = Path(database or PROJECT_ROOT / "data" / "agentshield.db")
        if not path.is_file():
            raise CheckpointError(f"SQLite database not found: {path}")
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        records = [dict(r) for r in conn.execute("SELECT * FROM audit_events")]
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        head = None
        if "audit_chain_state" in tables:
            row = conn.execute(
                "SELECT sequence, current_event_hash FROM audit_chain_state WHERE chain_version = ?", (CHAIN_VERSION,)
            ).fetchone()
            head = dict(row) if row else None
        conn.close()
        return records, head, {"backend": "sqlite", "database": path.name}
    if source == "firestore":
        from backend.app.core.config import get_settings
        from backend.app.storage.firestore_audit_repository import FirestoreAuditRepository

        repo = FirestoreAuditRepository()
        settings = get_settings()
        return repo.export_chain_records(), repo.chain_head(), {
            "backend": "firestore",
            "project": settings.firebase_project_id,
            "database": settings.firestore_database_id,
        }
    raise CheckpointError("--source must be sqlite or firestore")


def latest(store) -> object | None:
    items = sorted(store.list(), key=lambda c: (c.sequence, c.payload.get("created_at", "")))
    return items[-1] if items else None


def signing_key(args):
    return load_signing_key(
        args.private_key or os.environ.get("AUDIT_SIGNING_KEY_FILE"),
        os.environ.get("AUDIT_SIGNING_PRIVATE_KEY_PEM"),
    )


def cmd_keygen(args) -> int:
    key_id, public_pem = generate_keypair(Path(args.private_key_out))
    add_trusted_key(args.trusted_keys, key_id, public_pem)
    print(f"New signing key {key_id}")
    print(f"  private key: written outside the repository (mode 0600); keep it secret")
    print(f"  public key added to {args.trusted_keys} (safe to commit)")
    return 0


def _create_once(args, store, key) -> object | None:
    records, head, source = load_records(args.source, args.database)
    previous = latest(store)
    v2_count = sum(1 for r in records if int(r.get("chain_version") or 1) == CHAIN_VERSION and r.get("sequence") is not None)
    checkpoint = create_checkpoint(records, head, key, previous, source)
    location = store.put(checkpoint)
    print(f"checkpoint {checkpoint.checkpoint_id}: sequence {checkpoint.sequence}, {v2_count} verified records -> {location}")
    return checkpoint


def cmd_create(args) -> int:
    _create_once(args, open_store(args.store), signing_key(args))
    return 0


def cmd_schedule(args) -> int:
    """Creates a checkpoint whenever the chain head moved, and at least every
    --heartbeat-seconds even without new records, so that verifiers can treat
    a stale newest checkpoint as a missing checkpoint."""
    store, key = open_store(args.store), signing_key(args)
    heartbeat = timedelta(seconds=args.heartbeat_seconds)
    print(f"Checkpoint scheduler: every {args.interval_seconds}s, heartbeat {args.heartbeat_seconds}s, store {store.describe()}")
    iterations = 0
    while True:
        try:
            records, head, _ = load_records(args.source, args.database)
            prev = latest(store)
            v2 = [r for r in records if int(r.get("chain_version") or 1) == CHAIN_VERSION and r.get("sequence") is not None]
            head_seq = max((int(r["sequence"]) for r in v2), default=0)
            due = prev is None or head_seq != prev.sequence or datetime.now(UTC) - prev.created_at >= heartbeat
            if due:
                _create_once(args, store, key)
        except CheckpointError as exc:
            print(f"checkpoint refused: {exc}", file=sys.stderr)
        iterations += 1
        if args.max_iterations and iterations >= args.max_iterations:
            return 0
        time.sleep(args.interval_seconds)


def cmd_verify(args) -> int:
    records, head, _ = load_records(args.source, args.database)
    store = open_store(args.store)
    result = verify_against_checkpoints(
        records,
        head,
        store.list(),
        load_trusted_keys(args.trusted_keys),
        max_age=timedelta(seconds=args.max_age_seconds) if args.max_age_seconds else None,
    )
    summary = {
        "valid": result.valid,
        "checkpoints_checked": result.checkpoints_checked,
        "latest_checkpoint_sequence": result.latest_sequence,
        "latest_checkpoint_created_at": result.latest_created_at,
        "records_after_latest_checkpoint": result.records_after_latest,
        "verified_records": result.chain.get("verified", {}).get("count"),
        "legacy_records_unverified": result.chain.get("legacy", {}).get("count"),
        "errors": result.errors,
        "warnings": result.warnings,
    }
    print(json.dumps(summary, indent=2))
    return 0 if result.valid else 1


def cmd_export(args) -> int:
    count = export_bundle(open_store(args.store), args.out)
    print(f"exported {count} checkpoint(s) to {args.out}")
    return 0


def cmd_import(args) -> int:
    outcome = import_bundle(args.bundle, open_store(args.store), load_trusted_keys(args.trusted_keys))
    print(json.dumps(outcome))
    return 0


def cmd_check_store(args) -> int:
    store = open_store(args.store)
    if not hasattr(store, "check_controls"):
        print(f"{store.describe()}: local directory store; no retention controls (development/export use only)")
        return 0
    controls = store.check_controls()
    print(json.dumps({"store": store.describe(), "ok": controls.ok, "findings": controls.findings, **controls.details}, indent=2))
    return 0 if controls.ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    keygen = sub.add_parser("keygen")
    keygen.add_argument("--private-key-out", required=True)
    keygen.add_argument("--trusted-keys", required=True)
    keygen.set_defaults(func=cmd_keygen)

    def source_args(p):
        p.add_argument("--source", choices=["sqlite", "firestore"], default="sqlite")
        p.add_argument("--database", help="SQLite path (default data/agentshield.db)")
        p.add_argument("--store", required=True)

    create = sub.add_parser("create"); source_args(create)
    create.add_argument("--private-key")
    create.set_defaults(func=cmd_create)

    schedule = sub.add_parser("schedule"); source_args(schedule)
    schedule.add_argument("--private-key")
    schedule.add_argument("--interval-seconds", type=int, default=300)
    schedule.add_argument("--heartbeat-seconds", type=int, default=3600)
    schedule.add_argument("--max-iterations", type=int, default=0, help="for testing; 0 = run forever")
    schedule.set_defaults(func=cmd_schedule)

    verify = sub.add_parser("verify"); source_args(verify)
    verify.add_argument("--trusted-keys", required=True)
    verify.add_argument("--max-age-seconds", type=int, default=0)
    verify.set_defaults(func=cmd_verify)

    export = sub.add_parser("export")
    export.add_argument("--store", required=True)
    export.add_argument("--out", required=True)
    export.set_defaults(func=cmd_export)

    imp = sub.add_parser("import")
    imp.add_argument("--bundle", required=True)
    imp.add_argument("--store", required=True)
    imp.add_argument("--trusted-keys", required=True)
    imp.set_defaults(func=cmd_import)

    check = sub.add_parser("check-store")
    check.add_argument("--store", required=True)
    check.set_defaults(func=cmd_check_store)

    args = parser.parse_args()
    try:
        return args.func(args)
    except CheckpointError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
