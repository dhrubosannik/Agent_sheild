"""Signed audit checkpoint tests (Phase 13.3)."""

import base64
import copy
from datetime import UTC, datetime, timedelta
import json
from pathlib import Path
import subprocess
import sys

import pytest

from backend.app.models.audit_event import AuditEvent
from backend.app.models.enums import DestinationClass, ExecutionStatus, SecurityDecision
from backend.app.services import audit_checkpoint as ac
from backend.app.services.audit_integrity import GENESIS_V2, compute_event_hash, v2_payload
from backend.app.storage.audit_repository import AuditRepository
from backend.app.storage.database import Database

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _event(i: int) -> AuditEvent:
    return AuditEvent(
        event_id=f"evt-{i:04d}", timestamp=datetime.now(UTC), tool_name="send_email",
        decision=SecurityDecision.ALLOW, policy_id="p", destination_class=DestinationClass.APPROVED,
        execution_status=ExecutionStatus.EXECUTED,
    )


@pytest.fixture
def env(tmp_path: Path):
    db = Database(tmp_path / "audit.db")
    repo = AuditRepository(db)
    for i in range(5):
        repo.create(_event(i))
    key_path = tmp_path / "keys" / "signing.pem"
    trusted_path = tmp_path / "trusted.json"
    key_id, pem = ac.generate_keypair(key_path)
    ac.add_trusted_key(trusted_path, key_id, pem, not_before=datetime.now(UTC) - timedelta(days=1))
    store = ac.LocalCheckpointStore(tmp_path / "checkpoints")
    return {
        "repo": repo, "key": ac.load_signing_key(str(key_path)), "trusted": ac.load_trusted_keys(trusted_path),
        "trusted_path": trusted_path, "key_path": key_path, "store": store, "tmp": tmp_path, "db": tmp_path / "audit.db",
    }


def _checkpoint(env, previous=None, records=None, head=None, now=None):
    records = records if records is not None else env["repo"].export_chain_records()
    head = head if head is not None else env["repo"].chain_head()
    cp = ac.create_checkpoint(records, head, env["key"], previous, {"backend": "test"}, now=now)
    env["store"].put(cp)
    return cp


def _verify(env, records=None, head=None, max_age=None, now=None):
    return ac.verify_against_checkpoints(
        records if records is not None else env["repo"].export_chain_records(),
        head if head is not None else env["repo"].chain_head(),
        env["store"].list(), env["trusted"], max_age=max_age, now=now,
    )


def test_valid_checkpoint_chain_verifies(env) -> None:
    first = _checkpoint(env)
    for i in range(5, 8):
        env["repo"].create(_event(i))
    second = _checkpoint(env, previous=first)
    assert (first.sequence, second.sequence) == (5, 8)
    assert second.payload["previous_checkpoint_digest"] == first.digest()
    assert second.payload["legacy"]["proves_historical_integrity"] is False
    result = _verify(env)
    assert result.valid, result.errors
    assert result.checkpoints_checked == 2 and result.records_after_latest == 0


def test_records_after_latest_checkpoint_are_reported(env) -> None:
    _checkpoint(env)
    env["repo"].create(_event(99))
    result = _verify(env)
    assert result.valid and result.records_after_latest == 1
    assert any("hash chain only" in w for w in result.warnings)


def _rewrite(path: Path, mutate) -> None:
    data = json.loads(path.read_text())
    mutate(data)
    path.write_text(json.dumps(data))


def test_invalid_signature_detected(env) -> None:
    cp = _checkpoint(env)
    path = env["store"].directory / f"{cp.checkpoint_id}.json"
    sig = bytearray(base64.b64decode(cp.signature)); sig[0] ^= 1
    _rewrite(path, lambda d: d.update(signature=base64.b64encode(bytes(sig)).decode()))
    result = _verify(env)
    assert not result.valid and any(e.startswith("INVALID_SIGNATURE") for e in result.errors)


def test_modified_checkpoint_detected(env) -> None:
    cp = _checkpoint(env)
    path = env["store"].directory / f"{cp.checkpoint_id}.json"
    _rewrite(path, lambda d: d["payload"].update(verified_record_count=999))
    assert any(e.startswith("INVALID_SIGNATURE") for e in _verify(env).errors)


def test_missing_middle_checkpoint_detected(env) -> None:
    a = _checkpoint(env)
    env["repo"].create(_event(10)); b = _checkpoint(env, previous=a)
    env["repo"].create(_event(11)); _checkpoint(env, previous=b)
    (env["store"].directory / f"{b.checkpoint_id}.json").unlink()
    result = _verify(env)
    assert any(e.startswith("MISSING_OR_REORDERED_CHECKPOINT") for e in result.errors)


def test_missing_recent_checkpoint_detected_by_max_age(env) -> None:
    _checkpoint(env, now=datetime.now(UTC) - timedelta(hours=3))
    result = _verify(env, max_age=timedelta(hours=1))
    assert any(e.startswith("STALE_OR_MISSING_CHECKPOINT") for e in result.errors)
    assert _verify(env, max_age=timedelta(hours=4)).valid


def test_no_checkpoints_is_an_error(env) -> None:
    assert any(e.startswith("NO_CHECKPOINTS") for e in _verify(env).errors)


def _recomputed_chain(records: list[dict], mutate_seq: int | None = None, drop_from: int | None = None):
    """Simulates an attacker with full database access who rewrites records
    and recomputes every hash and the head so the chain itself verifies."""
    v2 = sorted((copy.deepcopy(r) for r in records if r.get("chain_version") == 2), key=lambda r: r["sequence"])
    if drop_from is not None:
        v2 = [r for r in v2 if r["sequence"] < drop_from]
    previous = GENESIS_V2
    for r in v2:
        if r["sequence"] == mutate_seq:
            r["decision"] = "BLOCK"
        r["previous_event_hash"] = previous
        r["current_event_hash"] = compute_event_hash(v2_payload(r), previous)
        previous = r["current_event_hash"]
    head = {"sequence": v2[-1]["sequence"], "current_event_hash": previous} if v2 else None
    return v2, head


def test_consistently_rewritten_history_detected(env) -> None:
    _checkpoint(env)
    records, head = _recomputed_chain(env["repo"].export_chain_records(), mutate_seq=2)
    result = _verify(env, records=records, head=head)
    assert result.chain["verified"]["valid"] is True  # the chain alone cannot tell
    assert any(e.startswith("HISTORY_REWRITTEN") for e in result.errors)


def test_truncation_detected(env) -> None:
    _checkpoint(env)
    records, head = _recomputed_chain(env["repo"].export_chain_records(), drop_from=4)
    result = _verify(env, records=records, head=head)
    assert result.chain["verified"]["valid"] is True
    assert any(e.startswith("TRUNCATION") for e in result.errors)


def test_unknown_revoked_and_out_of_window_keys(env) -> None:
    cp = _checkpoint(env)
    other_path = env["tmp"] / "other.pem"
    other_id, other_pem = ac.generate_keypair(other_path)
    other_trusted = env["tmp"] / "other-trusted.json"
    ac.add_trusted_key(other_trusted, other_id, other_pem)
    assert ac.check_signature(cp, ac.load_trusted_keys(other_trusted)) == "UNKNOWN_SIGNING_KEY"

    data = json.loads(env["trusted_path"].read_text())
    data["keys"][0]["status"] = "revoked"
    env["trusted_path"].write_text(json.dumps(data))
    assert ac.check_signature(cp, ac.load_trusted_keys(env["trusted_path"])) == "REVOKED_SIGNING_KEY"

    data["keys"][0].update(status="retired", not_after=(datetime.now(UTC) - timedelta(hours=1)).isoformat())
    env["trusted_path"].write_text(json.dumps(data))
    assert ac.check_signature(cp, ac.load_trusted_keys(env["trusted_path"])) == "KEY_NOT_VALID_AT_CHECKPOINT_TIME"


def test_checkpoint_refused_for_broken_chain(env) -> None:
    records = env["repo"].export_chain_records()
    records[1]["decision"] = "BLOCK"  # tampered, hashes not recomputed
    with pytest.raises(ac.CheckpointError, match="does not verify"):
        ac.create_checkpoint(records, env["repo"].chain_head(), env["key"], None, {})


def test_local_store_never_overwrites(env) -> None:
    cp = _checkpoint(env)
    with pytest.raises(FileExistsError):
        env["store"].put(cp)


def test_export_and_recovery(env) -> None:
    a = _checkpoint(env)
    env["repo"].create(_event(20)); _checkpoint(env, previous=a)
    bundle = env["tmp"] / "bundle.json"
    assert ac.export_bundle(env["store"], bundle) == 2
    recovered = ac.LocalCheckpointStore(env["tmp"] / "recovered")
    assert ac.import_bundle(bundle, recovered, env["trusted"]) == {"restored": 2, "skipped": 0}
    assert ac.import_bundle(bundle, recovered, env["trusted"]) == {"restored": 0, "skipped": 2}
    result = ac.verify_against_checkpoints(env["repo"].export_chain_records(), env["repo"].chain_head(), recovered.list(), env["trusted"])
    assert result.valid

    data = json.loads(bundle.read_text())
    data["checkpoints"][0]["payload"]["sequence"] = 1
    tampered = env["tmp"] / "tampered.json"
    tampered.write_text(json.dumps(data))
    with pytest.raises(ac.CheckpointError, match="INVALID_SIGNATURE"):
        ac.import_bundle(tampered, ac.LocalCheckpointStore(env["tmp"] / "x"), env["trusted"])


def test_keys_are_refused_inside_the_repository(tmp_path: Path) -> None:
    with pytest.raises(ac.CheckpointError, match="inside the repository"):
        ac.generate_keypair(PROJECT_ROOT / "data" / "should-not-exist.pem")
    assert not (PROJECT_ROOT / "data" / "should-not-exist.pem").exists()
    with pytest.raises(ac.CheckpointError, match="inside the repository"):
        ac.load_signing_key(str(PROJECT_ROOT / "README.md"))


# --------------------------------------------------------------------------- #
# Cloud Storage store (fake client; live bucket not available)
# --------------------------------------------------------------------------- #

class _Blob:
    def __init__(self, store, name):
        self.store, self.name = store, name

    def upload_from_string(self, data, content_type=None, if_generation_match=None):
        assert if_generation_match == 0, "must use create-only precondition"
        if self.name in self.store:
            raise RuntimeError("412 precondition failed")
        self.store[self.name] = data

    def download_as_text(self):
        return self.store[self.name]


class _IAM:
    uniform_bucket_level_access_enabled = True


class _Bucket:
    def __init__(self, objects, retention, locked, perms):
        self.objects, self.retention_period, self.retention_policy_locked = objects, retention, locked
        self.iam_configuration, self.versioning_enabled, self.perms = _IAM(), True, perms

    def blob(self, name):
        return _Blob(self.objects, name)

    def test_iam_permissions(self, permissions):
        return [p for p in permissions if p in self.perms]


class _Client:
    def __init__(self, retention=0, locked=False, perms=()):
        self.objects = {}
        self._bucket = _Bucket(self.objects, retention, locked, perms)

    def get_bucket(self, name):
        return self._bucket

    def bucket(self, name):
        return self._bucket

    def list_blobs(self, name, prefix=""):
        return [_Blob(self.objects, n) for n in sorted(self.objects) if n.startswith(prefix)]


def test_gcs_store_refuses_bucket_without_retention(env) -> None:
    store = ac.GCSCheckpointStore("bucket", client=_Client(retention=0), min_retention_seconds=86400)
    cp = ac.create_checkpoint(env["repo"].export_chain_records(), env["repo"].chain_head(), env["key"], None, {})
    with pytest.raises(ac.CheckpointError, match="retention policy"):
        store.put(cp)


def test_gcs_store_with_retention_writes_create_only_and_lists(env) -> None:
    client = _Client(retention=400 * 86400, locked=True)
    store = ac.GCSCheckpointStore("bucket", client=client, min_retention_seconds=365 * 86400, require_locked=True)
    assert store.check_controls().ok
    cp = ac.create_checkpoint(env["repo"].export_chain_records(), env["repo"].chain_head(), env["key"], None, {})
    store.put(cp)
    with pytest.raises(RuntimeError, match="412"):
        store.put(cp)
    assert [c.checkpoint_id for c in store.list()] == [cp.checkpoint_id]


def test_gcs_controls_flag_unlocked_retention_and_admin_writer() -> None:
    controls = ac.GCSCheckpointStore(
        "bucket", client=_Client(retention=400 * 86400, locked=False, perms=("storage.buckets.update",)),
        require_locked=True,
    ).check_controls()
    assert not controls.ok
    assert any("not locked" in f for f in controls.findings)
    assert any("objectCreator" in f for f in controls.findings)


# --------------------------------------------------------------------------- #
# CLI end to end
# --------------------------------------------------------------------------- #

def _cli(*args, env_vars=None):
    import os

    return subprocess.run(
        [sys.executable, str(PROJECT_ROOT / "scripts" / "audit_checkpoint.py"), *args],
        capture_output=True, text=True, cwd=PROJECT_ROOT, env={**os.environ, **(env_vars or {})}, timeout=120,
    )


def test_cli_keygen_create_schedule_verify_and_detect_tampering(tmp_path: Path) -> None:
    db = Database(tmp_path / "cli.db")
    repo = AuditRepository(db)
    for i in range(3):
        repo.create(_event(i))
    key, trusted, store = tmp_path / "k" / "sign.pem", tmp_path / "trusted.json", f"local:{tmp_path / 'store'}"

    assert _cli("keygen", "--private-key-out", str(key), "--trusted-keys", str(trusted)).returncode == 0
    assert (key.stat().st_mode & 0o777) == 0o600
    created = _cli("create", "--database", str(tmp_path / "cli.db"), "--store", store, "--private-key", str(key))
    assert created.returncode == 0, created.stderr
    repo.create(_event(3))
    scheduled = _cli("schedule", "--database", str(tmp_path / "cli.db"), "--store", store, "--private-key", str(key),
                     "--interval-seconds", "0", "--max-iterations", "2")
    assert scheduled.returncode == 0 and scheduled.stdout.count("checkpoint ckpt-") == 1  # second pass: nothing new

    verify = _cli("verify", "--database", str(tmp_path / "cli.db"), "--store", store, "--trusted-keys", str(trusted), "--max-age-seconds", "3600")
    assert verify.returncode == 0, verify.stdout
    report = json.loads(verify.stdout)
    assert report["valid"] and report["checkpoints_checked"] == 2 and report["verified_records"] == 4

    newest = sorted((tmp_path / "store").glob("ckpt-*.json"))[-1]
    data = json.loads(newest.read_text()); data["payload"]["head_hash"] = "0" * 64
    newest.write_text(json.dumps(data))
    tampered = _cli("verify", "--database", str(tmp_path / "cli.db"), "--store", store, "--trusted-keys", str(trusted))
    assert tampered.returncode == 1 and "INVALID_SIGNATURE" in tampered.stdout

    bundle = tmp_path / "bundle.json"
    assert _cli("export", "--store", store, "--out", str(bundle)).returncode == 0
    assert "checkpoints" in json.loads(bundle.read_text())
