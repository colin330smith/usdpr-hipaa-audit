# usdpr-hipaa-audit

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

**Append-only HIPAA-grade audit trail** with immutable row hashing. SQLite + Postgres. Every PHI access/export/send gets a tamper-evident log entry; retention is a configurable policy (default 7 years per HIPAA §164.316).

Extracted from production at [usdpr.](https://usdpr.netlify.app/).

## Why

HIPAA's Security Rule §164.308 requires covered entities to document each access/disclosure of PHI. Most app teams use a general-purpose logger (stdout, Datadog) and hope. That doesn't satisfy auditors and doesn't prevent tampering by insiders with DB write access.

This library gives you:
- A dedicated `hipaa_audit_log` table that only accepts INSERTs.
- Each row carries a SHA-256 hash of its contents + the previous row's hash (**hash-chain**) — auditors can re-verify integrity forever.
- 7-year retention enforced by policy (configurable).
- Append-only means: INSERT allowed, UPDATE/DELETE rejected at the app layer (and can be enforced at the DB layer via triggers; see docs).

## Install

```bash
pip install usdpr-hipaa-audit
```

## Use

```python
from usdpr_hipaa_audit import AuditLog
import sqlite3

conn = sqlite3.connect("app.db")
AuditLog.migrate(conn)

log = AuditLog(conn)
log.record(
    actor="user_123",
    action="export",
    entity_type="patient_list",
    entity_id="list_456",
    metadata={"rows": 500, "format": "csv"},
)

# Verify the chain (auditor-ready)
ok, last_ok_row = log.verify_chain()
assert ok, f"chain broken at row {last_ok_row}"
```

## Guarantees

- **Append-only** at the library level: `UPDATE`/`DELETE` methods don't exist.
- **Hash chain**: each row's `prev_hash` = the previous row's `row_hash`. Tampering breaks the chain.
- **Tamper-evident**: `verify_chain()` returns (ok, last_good_index).
- **Retention**: `prune(before=datetime)` no-ops if retention policy says the row must stay.

## License

Apache-2.0.
