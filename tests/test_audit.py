import sqlite3
import pytest
from usdpr_hipaa_audit import AuditLog


@pytest.fixture
def conn():
    c = sqlite3.connect(":memory:")
    c.row_factory = sqlite3.Row
    AuditLog.migrate(c)
    yield c
    c.close()


def test_records_and_verifies(conn):
    log = AuditLog(conn)
    log.record(actor="u_1", action="read", entity_type="patient", entity_id="p_1")
    log.record(actor="u_2", action="export", entity_type="patient_list", entity_id="list_1", metadata={"rows": 42})
    log.record(actor="u_1", action="send_sms", entity_type="patient", entity_id="p_2")
    ok, _ = log.verify_chain()
    assert ok is True


def test_tampering_breaks_chain(conn):
    log = AuditLog(conn)
    log.record(actor="u_1", action="read", entity_type="patient", entity_id="p_1")
    log.record(actor="u_2", action="read", entity_type="patient", entity_id="p_2")
    log.record(actor="u_1", action="read", entity_type="patient", entity_id="p_3")

    # Tamper: mutate the middle row's metadata directly via UPDATE
    conn.execute("UPDATE hipaa_audit_log SET metadata = ? WHERE action='read' AND entity_id='p_2'", ('{"forged":true}',))
    conn.commit()

    ok, last_ok = log.verify_chain()
    assert ok is False


def test_genesis_row_uses_zero_prev_hash(conn):
    log = AuditLog(conn)
    log.record(actor="u_1", action="read", entity_type="patient", entity_id="p_1")
    row = conn.execute("SELECT prev_hash FROM hipaa_audit_log").fetchone()
    assert row[0] == "0" * 64
