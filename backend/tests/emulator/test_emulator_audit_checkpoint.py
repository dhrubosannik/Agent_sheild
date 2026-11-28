"""Signed checkpoints over a Firestore-backed audit chain (emulator)."""

from datetime import UTC, datetime, timedelta

from backend.app.models.audit_event import AuditEvent
from backend.app.models.enums import DestinationClass, ExecutionStatus, SecurityDecision
from backend.app.services import audit_checkpoint as ac
from backend.app.storage.firestore_audit_repository import FirestoreAuditRepository


def _event(i):
    return AuditEvent(event_id=f"ck-evt-{i}", timestamp=datetime.now(UTC), tool_name="t", decision=SecurityDecision.ALLOW,
                      policy_id="p", destination_class=DestinationClass.APPROVED, execution_status=ExecutionStatus.EXECUTED)


def test_firestore_checkpoint_create_verify_and_detect_privileged_edit(firestore_client, tmp_path) -> None:
    repo = FirestoreAuditRepository(firestore_client)
    for i in range(4):
        repo.create(_event(i))
    key_id, pem = ac.generate_keypair(tmp_path / "k.pem")
    ac.add_trusted_key(tmp_path / "trusted.json", key_id, pem, not_before=datetime.now(UTC) - timedelta(days=1))
    trusted, key = ac.load_trusted_keys(tmp_path / "trusted.json"), ac.load_signing_key(str(tmp_path / "k.pem"))
    store = ac.LocalCheckpointStore(tmp_path / "store")
    store.put(ac.create_checkpoint(repo.export_chain_records(), repo.chain_head(), key, None, {"backend": "firestore"}))

    ok = ac.verify_against_checkpoints(repo.export_chain_records(), repo.chain_head(), store.list(), trusted)
    assert ok.valid, ok.errors

    firestore_client.collection("audit_events").document("ck-evt-1").update({"decision": "BLOCK"})
    bad = ac.verify_against_checkpoints(repo.export_chain_records(), repo.chain_head(), store.list(), trusted)
    assert not bad.valid
