"""Signed audit checkpoints.

A checkpoint is an Ed25519-signed statement "at time T the verified (v2)
audit chain contained N records and ended at hash H", linked to the previous
checkpoint by digest. Checkpoints are written to a store that is controlled
separately from the audit database (a local directory, or a Google Cloud
Storage bucket with an enforced retention policy), and verified with public
keys only.

What checkpoints add to the hash chain: an attacker who can rewrite the audit
database (records *and* head state) can recompute a self-consistent chain;
they cannot produce a valid signature over a different head, and they cannot
alter checkpoints already in a retention-locked store. Verification therefore
detects rewritten history up to the newest checkpoint, truncation, and
modified, missing or forged checkpoints.

What they do not add: events appended after the newest checkpoint are only
protected by the hash chain until the next checkpoint (see max-age checks),
and legacy (v1) records are summarised but never vouched for.

Private keys are never stored in Firestore or in this repository.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
import hashlib
import json
import os
from pathlib import Path
from typing import Any, Iterable, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from .audit_integrity import CHAIN_VERSION, canonical_json, verify_audit_log

FORMAT = "agentshield-audit-checkpoint/v1"
BUNDLE_FORMAT = "agentshield-audit-checkpoint-bundle/v1"
PROJECT_ROOT = Path(__file__).resolve().parents[3]


class CheckpointError(RuntimeError):
    pass


# --------------------------------------------------------------------------- #
# Keys
# --------------------------------------------------------------------------- #

def key_id_for(public_key: ed25519.Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return "ed25519:" + hashlib.sha256(raw).hexdigest()[:16]


def public_key_pem(public_key: ed25519.Ed25519PublicKey) -> str:
    return public_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def _inside_repo(path: Path) -> bool:
    try:
        path.resolve().relative_to(PROJECT_ROOT)
        return True
    except ValueError:
        return False


def generate_keypair(private_key_out: Path) -> tuple[str, str]:
    """Writes a new Ed25519 private key (0600) outside the repository and
    returns (key_id, public_key_pem)."""
    private_key_out = private_key_out.expanduser()
    if _inside_repo(private_key_out):
        raise CheckpointError("Refusing to write a signing key inside the repository.")
    if private_key_out.exists():
        raise CheckpointError(f"{private_key_out} already exists; refusing to overwrite a signing key.")
    private_key_out.parent.mkdir(parents=True, exist_ok=True)
    key = ed25519.Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    fd = os.open(private_key_out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(pem)
    return key_id_for(key.public_key()), public_key_pem(key.public_key())


def load_signing_key(key_file: str | None = None, key_pem: str | None = None) -> ed25519.Ed25519PrivateKey:
    """Loads the private key from a file outside the repository, or from a PEM
    value supplied through the environment (e.g. a Render secret)."""
    if key_file:
        path = Path(key_file).expanduser()
        if _inside_repo(path):
            raise CheckpointError("Signing key file is inside the repository; move it outside the project.")
        if not path.is_file():
            raise CheckpointError("Signing key file not found.")
        data = path.read_bytes()
    elif key_pem:
        data = key_pem.encode()
    else:
        raise CheckpointError("No signing key configured (AUDIT_SIGNING_KEY_FILE or AUDIT_SIGNING_PRIVATE_KEY_PEM).")
    key = serialization.load_pem_private_key(data, password=None)
    if not isinstance(key, ed25519.Ed25519PrivateKey):
        raise CheckpointError("Checkpoint signing requires an Ed25519 private key.")
    return key


@dataclass
class TrustedKey:
    key_id: str
    public_key: ed25519.Ed25519PublicKey
    not_before: datetime | None
    not_after: datetime | None
    status: str  # active | retired | revoked


def _parse_time(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def load_trusted_keys(path: str | Path) -> dict[str, TrustedKey]:
    data = json.loads(Path(path).read_text())
    keys: dict[str, TrustedKey] = {}
    for entry in data.get("keys", []):
        public = serialization.load_pem_public_key(entry["public_key_pem"].encode())
        if not isinstance(public, ed25519.Ed25519PublicKey):
            raise CheckpointError(f"Trusted key {entry.get('key_id')} is not Ed25519.")
        derived = key_id_for(public)
        if derived != entry["key_id"]:
            raise CheckpointError(f"Trusted key id mismatch: file says {entry['key_id']}, key is {derived}.")
        keys[derived] = TrustedKey(
            key_id=derived,
            public_key=public,
            not_before=_parse_time(entry.get("not_before")),
            not_after=_parse_time(entry.get("not_after")),
            status=entry.get("status", "active"),
        )
    return keys


def add_trusted_key(path: str | Path, key_id: str, public_pem: str, not_before: datetime | None = None) -> None:
    path = Path(path)
    data = json.loads(path.read_text()) if path.is_file() else {"format": "agentshield-trusted-keys/v1", "keys": []}
    if any(entry["key_id"] == key_id for entry in data["keys"]):
        raise CheckpointError(f"Key {key_id} is already trusted.")
    data["keys"].append({
        "key_id": key_id,
        "public_key_pem": public_pem,
        "not_before": (not_before or datetime.now(UTC)).isoformat(),
        "not_after": None,
        "status": "active",
    })
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n")


# --------------------------------------------------------------------------- #
# Checkpoints
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class SignedCheckpoint:
    payload: dict
    signature: str

    @property
    def checkpoint_id(self) -> str:
        return self.payload["checkpoint_id"]

    @property
    def sequence(self) -> int:
        return int(self.payload["sequence"])

    @property
    def created_at(self) -> datetime:
        return datetime.fromisoformat(self.payload["created_at"])

    def to_dict(self) -> dict:
        return {"payload": self.payload, "signature": self.signature}

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, indent=2) + "\n"

    def digest(self) -> str:
        return hashlib.sha256(canonical_json(self.to_dict())).hexdigest()

    @classmethod
    def from_dict(cls, data: dict) -> "SignedCheckpoint":
        if not isinstance(data, dict) or "payload" not in data or "signature" not in data:
            raise CheckpointError("Malformed checkpoint document.")
        return cls(payload=data["payload"], signature=data["signature"])


def _v2_records(records: Iterable[dict]) -> list[dict]:
    return sorted(
        (r for r in records if r.get("sequence") is not None and int(r.get("chain_version") or 1) == CHAIN_VERSION),
        key=lambda r: int(r["sequence"]),
    )


def create_checkpoint(
    records: Iterable[dict],
    head: dict | None,
    signing_key: ed25519.Ed25519PrivateKey,
    previous: SignedCheckpoint | None,
    source: dict[str, Any],
    now: datetime | None = None,
) -> SignedCheckpoint:
    """Creates a checkpoint over the current v2 chain head. Refuses when the
    chain does not verify (a checkpoint must never vouch for a broken chain)."""
    records = list(records)
    report = verify_audit_log(records, v2_head=head)
    if not report["verified"]["valid"]:
        raise CheckpointError(f"Audit chain does not verify; checkpoint refused: {report['verified']['error']}")
    v2 = _v2_records(records)
    sequence = int(v2[-1]["sequence"]) if v2 else 0
    head_hash = v2[-1]["current_event_hash"] if v2 else None
    if previous is not None and sequence < previous.sequence:
        raise CheckpointError("Chain head is behind the previous checkpoint (possible truncation); refused.")
    now = now or datetime.now(UTC)
    payload = {
        "format": FORMAT,
        "checkpoint_id": f"ckpt-{sequence:012d}-{now.strftime('%Y%m%dT%H%M%S%fZ')}",
        "created_at": now.isoformat(),
        "chain_version": CHAIN_VERSION,
        "sequence": sequence,
        "head_hash": head_hash,
        "verified_record_count": len(v2),
        "previous_checkpoint_id": previous.checkpoint_id if previous else None,
        "previous_checkpoint_digest": previous.digest() if previous else None,
        "key_id": key_id_for(signing_key.public_key()),
        "legacy": {
            "record_count": report["legacy"]["count"],
            "unsequenced_count": report["legacy"]["unsequenced_count"],
            "internally_consistent": report["legacy"]["internally_consistent"],
            "proves_historical_integrity": False,
        },
        "source": source,
    }
    signature = base64.b64encode(signing_key.sign(canonical_json(payload))).decode("ascii")
    return SignedCheckpoint(payload=payload, signature=signature)


def check_signature(checkpoint: SignedCheckpoint, trusted: dict[str, TrustedKey]) -> str | None:
    """Returns None when valid, else a reason code."""
    key = trusted.get(checkpoint.payload.get("key_id", ""))
    if key is None:
        return "UNKNOWN_SIGNING_KEY"
    if key.status == "revoked":
        return "REVOKED_SIGNING_KEY"
    try:
        created = checkpoint.created_at
    except (KeyError, ValueError):
        return "MALFORMED_CHECKPOINT"
    if (key.not_before and created < key.not_before) or (key.not_after and created > key.not_after):
        return "KEY_NOT_VALID_AT_CHECKPOINT_TIME"
    try:
        key.public_key.verify(base64.b64decode(checkpoint.signature), canonical_json(checkpoint.payload))
    except (InvalidSignature, ValueError):
        return "INVALID_SIGNATURE"
    if checkpoint.payload.get("format") != FORMAT:
        return "UNSUPPORTED_FORMAT"
    return None


@dataclass
class CheckpointVerification:
    valid: bool = True
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    checkpoints_checked: int = 0
    latest_sequence: int | None = None
    latest_created_at: str | None = None
    records_after_latest: int = 0
    chain: dict = field(default_factory=dict)

    def fail(self, message: str) -> None:
        self.valid = False
        self.errors.append(message)

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def verify_against_checkpoints(
    records: Iterable[dict],
    head: dict | None,
    checkpoints: list[SignedCheckpoint],
    trusted: dict[str, TrustedKey],
    max_age: timedelta | None = None,
    now: datetime | None = None,
) -> CheckpointVerification:
    records = list(records)
    now = now or datetime.now(UTC)
    result = CheckpointVerification()
    result.chain = verify_audit_log(records, v2_head=head)
    if not result.chain["verified"]["valid"]:
        result.fail(f"AUDIT_CHAIN_INVALID: {result.chain['verified']['error']}")
    by_sequence = {int(r["sequence"]): r for r in _v2_records(records)}
    max_sequence = max(by_sequence, default=0)

    if not checkpoints:
        result.fail("NO_CHECKPOINTS: no signed checkpoints found in the store")
        return result

    ordered = sorted(checkpoints, key=lambda c: (c.sequence, c.payload.get("created_at", "")))
    ids = [c.checkpoint_id for c in ordered]
    if len(ids) != len(set(ids)):
        result.fail("DUPLICATE_CHECKPOINT_ID")

    previous: SignedCheckpoint | None = None
    for checkpoint in ordered:
        result.checkpoints_checked += 1
        cid = checkpoint.checkpoint_id
        reason = check_signature(checkpoint, trusted)
        if reason:
            result.fail(f"{reason}: {cid}")
            previous = checkpoint
            continue
        expected_prev_id = previous.checkpoint_id if previous else None
        expected_prev_digest = previous.digest() if previous else None
        if checkpoint.payload.get("previous_checkpoint_id") != expected_prev_id:
            result.fail(
                f"MISSING_OR_REORDERED_CHECKPOINT: {cid} links to {checkpoint.payload.get('previous_checkpoint_id')}, "
                f"expected {expected_prev_id}"
            )
        elif checkpoint.payload.get("previous_checkpoint_digest") != expected_prev_digest:
            result.fail(f"MODIFIED_PREVIOUS_CHECKPOINT: digest link broken at {cid}")
        sequence = checkpoint.sequence
        if sequence > max_sequence:
            result.fail(f"TRUNCATION: {cid} covers sequence {sequence} but records end at {max_sequence}")
        elif sequence > 0:
            record = by_sequence.get(sequence)
            if record is None:
                result.fail(f"MISSING_RECORD: sequence {sequence} vouched for by {cid} is absent")
            elif record.get("current_event_hash") != checkpoint.payload.get("head_hash"):
                result.fail(f"HISTORY_REWRITTEN: record {sequence} no longer matches signed head in {cid}")
        previous = checkpoint

    latest = ordered[-1]
    result.latest_sequence = latest.sequence
    result.latest_created_at = latest.payload.get("created_at")
    result.records_after_latest = max(0, max_sequence - latest.sequence)
    if result.records_after_latest:
        result.warnings.append(
            f"{result.records_after_latest} record(s) after the newest checkpoint are protected by the hash chain only"
        )
    if max_age is not None:
        try:
            age = now - latest.created_at
        except (KeyError, ValueError):
            age = None
        if age is not None and age > max_age:
            result.fail(
                f"STALE_OR_MISSING_CHECKPOINT: newest checkpoint is {int(age.total_seconds())}s old "
                f"(limit {int(max_age.total_seconds())}s); periodic checkpointing stopped or recent checkpoints were removed"
            )
    if result.chain.get("legacy", {}).get("count"):
        result.warnings.append(
            f"{result.chain['legacy']['count']} legacy (v1) record(s) are not covered by checkpoints and are not verified"
        )
    return result


# --------------------------------------------------------------------------- #
# Stores
# --------------------------------------------------------------------------- #

class CheckpointStore(Protocol):
    def put(self, checkpoint: SignedCheckpoint) -> str: ...
    def list(self) -> list[SignedCheckpoint]: ...
    def describe(self) -> str: ...


class LocalCheckpointStore:
    """Directory store. Files are created exclusively (never overwritten).
    Suitable for development and as an export/recovery target; it is not a
    tamper-resistant store by itself."""

    def __init__(self, directory: str | Path) -> None:
        self.directory = Path(directory).expanduser()

    def describe(self) -> str:
        return f"local:{self.directory}"

    def put(self, checkpoint: SignedCheckpoint) -> str:
        self.directory.mkdir(parents=True, exist_ok=True)
        path = self.directory / f"{checkpoint.checkpoint_id}.json"
        with open(path, "x", encoding="utf-8") as handle:
            handle.write(checkpoint.to_json())
        return str(path)

    def list(self) -> list[SignedCheckpoint]:
        if not self.directory.is_dir():
            return []
        items = []
        for path in sorted(self.directory.glob("ckpt-*.json")):
            items.append(SignedCheckpoint.from_dict(json.loads(path.read_text())))
        return items


@dataclass
class StoreControls:
    ok: bool
    findings: list[str]
    details: dict


class GCSCheckpointStore:
    """Google Cloud Storage store.

    Writes use ``if_generation_match=0`` so an existing checkpoint object can
    never be overwritten by this code. Before every write the bucket's
    controls are checked and the write is refused unless a retention policy of
    at least ``min_retention_seconds`` is in place (objects cannot be deleted
    or replaced before it expires). A *locked* retention policy is required
    for the immutability claim; an unlocked one can be removed by a bucket
    owner and is reported as such.
    """

    def __init__(
        self,
        bucket_name: str,
        prefix: str = "audit-checkpoints/",
        client: Any | None = None,
        min_retention_seconds: int = 365 * 24 * 3600,
        require_locked: bool = False,
    ) -> None:
        self.bucket_name = bucket_name
        self.prefix = prefix if prefix.endswith("/") else prefix + "/"
        self._client = client
        self.min_retention_seconds = min_retention_seconds
        self.require_locked = require_locked

    def describe(self) -> str:
        return f"gs://{self.bucket_name}/{self.prefix}"

    @property
    def client(self) -> Any:
        if self._client is None:
            from google.cloud import storage

            self._client = storage.Client()
        return self._client

    def check_controls(self) -> StoreControls:
        bucket = self.client.get_bucket(self.bucket_name)
        retention = bucket.retention_period or 0
        locked = bool(getattr(bucket, "retention_policy_locked", False))
        findings = []
        if retention < self.min_retention_seconds:
            findings.append(
                f"retention policy {retention}s is below the required {self.min_retention_seconds}s"
            )
        if self.require_locked and not locked:
            findings.append("retention policy is not locked (a bucket owner can still remove it)")
        if not getattr(bucket, "iam_configuration", None) or not bucket.iam_configuration.uniform_bucket_level_access_enabled:
            findings.append("uniform bucket-level access is not enabled (object ACLs may grant extra access)")
        try:
            risky = bucket.test_iam_permissions(["storage.objects.delete", "storage.buckets.update", "storage.buckets.setIamPolicy"])
        except Exception:  # pragma: no cover - permission to test may be missing
            risky = []
        details = {
            "retention_seconds": retention,
            "retention_locked": locked,
            "versioning": bool(getattr(bucket, "versioning_enabled", False)),
            "writer_has_permissions": risky,
        }
        if "storage.buckets.update" in risky or "storage.buckets.setIamPolicy" in risky:
            findings.append(
                "the writing identity can change bucket settings or IAM; use a writer with only roles/storage.objectCreator"
            )
        blocking = [f for f in findings if "retention" in f]
        return StoreControls(ok=not blocking, findings=findings, details=details)

    def put(self, checkpoint: SignedCheckpoint, allow_unprotected: bool = False) -> str:
        controls = self.check_controls()
        if not controls.ok and not allow_unprotected:
            raise CheckpointError("Checkpoint store controls not met: " + "; ".join(controls.findings))
        blob = self.client.bucket(self.bucket_name).blob(f"{self.prefix}{checkpoint.checkpoint_id}.json")
        blob.upload_from_string(checkpoint.to_json(), content_type="application/json", if_generation_match=0)
        return self.describe() + checkpoint.checkpoint_id + ".json"

    def list(self) -> list[SignedCheckpoint]:
        items = []
        for blob in self.client.list_blobs(self.bucket_name, prefix=self.prefix):
            if blob.name.endswith(".json"):
                items.append(SignedCheckpoint.from_dict(json.loads(blob.download_as_text())))
        return items


def open_store(spec: str, **kwargs: Any) -> CheckpointStore:
    """``local:<dir>`` or ``gs://<bucket>/<prefix>``."""
    if spec.startswith("gs://"):
        bucket, _, prefix = spec[5:].partition("/")
        if not bucket:
            raise CheckpointError("gs:// store needs a bucket name.")
        return GCSCheckpointStore(bucket, prefix or "audit-checkpoints/", **kwargs)
    if spec.startswith("local:"):
        return LocalCheckpointStore(spec[6:])
    raise CheckpointError("Checkpoint store must be local:<dir> or gs://<bucket>/<prefix>.")


# --------------------------------------------------------------------------- #
# Export / recovery
# --------------------------------------------------------------------------- #

def export_bundle(store: CheckpointStore, out_path: str | Path) -> int:
    checkpoints = sorted(store.list(), key=lambda c: (c.sequence, c.payload.get("created_at", "")))
    bundle = {
        "format": BUNDLE_FORMAT,
        "exported_at": datetime.now(UTC).isoformat(),
        "source_store": store.describe(),
        "checkpoints": [c.to_dict() for c in checkpoints],
    }
    Path(out_path).write_text(json.dumps(bundle, indent=2, sort_keys=True) + "\n")
    return len(checkpoints)


def import_bundle(bundle_path: str | Path, store: CheckpointStore, trusted: dict[str, TrustedKey]) -> dict[str, int]:
    """Restores checkpoints into ``store`` after verifying every signature.
    Existing identical checkpoints are skipped; conflicting ones abort."""
    bundle = json.loads(Path(bundle_path).read_text())
    if bundle.get("format") != BUNDLE_FORMAT:
        raise CheckpointError("Not an AgentShield checkpoint bundle.")
    incoming = [SignedCheckpoint.from_dict(item) for item in bundle["checkpoints"]]
    for checkpoint in incoming:
        reason = check_signature(checkpoint, trusted)
        if reason:
            raise CheckpointError(f"Bundle rejected: {reason} for {checkpoint.checkpoint_id}")
    existing = {c.checkpoint_id: c for c in store.list()}
    restored = skipped = 0
    for checkpoint in incoming:
        current = existing.get(checkpoint.checkpoint_id)
        if current is not None:
            if current.digest() != checkpoint.digest():
                raise CheckpointError(f"Conflicting checkpoint {checkpoint.checkpoint_id} already in the store.")
            skipped += 1
            continue
        store.put(checkpoint)
        restored += 1
    return {"restored": restored, "skipped": skipped}
