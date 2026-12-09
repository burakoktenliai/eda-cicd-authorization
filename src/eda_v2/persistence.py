"""Transactional SQLite WAL state store for crash-safe persistence in EDA v2 (R6.1).

Persists active evidence metadata, revocation/expiry tombstones, causal source timestamps,
one-time bootstrap seal state (`bootstrap_sealed`), capability held state, continuous dwell
eligibility timestamps (`eligible_since_ns`), consumed event IDs, consumed restoration
approval nonces, and the SHA-256 hash-chained audit ledger.
"""
from __future__ import annotations

import json
from pathlib import Path
import sqlite3
from typing import Dict, Iterable, List, Optional, Set, Tuple

from .model import ArtifactScope, EvidenceRecord, TransitionReceipt


SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS engine_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_records (
    evidence_id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    pipeline_id TEXT NOT NULL,
    environment TEXT NOT NULL,
    commit_sha TEXT NOT NULL,
    artifact_digest TEXT NOT NULL,
    issued_at_ns INTEGER NOT NULL,
    expires_at_ns INTEGER,
    source_ts_ns INTEGER NOT NULL,
    payload_digest TEXT NOT NULL,
    is_present INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS capability_runtime (
    capability_id INTEGER PRIMARY KEY,
    is_held INTEGER NOT NULL,
    eligible_since_ns INTEGER
);

CREATE TABLE IF NOT EXISTS processed_events (
    event_id TEXT PRIMARY KEY,
    seq INTEGER NOT NULL,
    processed_at_ns INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS consumed_approvals (
    approval_id TEXT PRIMARY KEY,
    approver_id TEXT NOT NULL,
    consumed_at_ns INTEGER NOT NULL,
    capabilities_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_ledger (
    seq INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL,
    transition_type TEXT NOT NULL,
    timestamp_ns INTEGER NOT NULL,
    receipt_json TEXT NOT NULL,
    ledger_hash TEXT NOT NULL
);
"""


class SQLiteStateStore:
    """ACID persistence backend backed by SQLite in Write-Ahead Logging (WAL) mode."""

    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(
            str(self.db_path),
            isolation_level=None,
            check_same_thread=False,
            timeout=15.0,
        )
        self._conn.executescript(SCHEMA_SQL)

    def close(self) -> None:
        self._conn.close()

    def has_persisted_state(self) -> bool:
        cur = self._conn.execute("SELECT value FROM engine_meta WHERE key = 'initialized'")
        row = cur.fetchone()
        return row is not None and row[0] == "1"

    def save_full_checkpoint(
        self,
        *,
        target_scope: ArtifactScope,
        seq: int,
        last_ledger_hash: str,
        records: Dict[int, EvidenceRecord],
        latest_source_ts: Dict[int, int],
        held: Set[int],
        eligible_since_ns: List[Optional[int]],
        processed_events: Dict[str, Tuple[int, int]],
        consumed_approvals: Dict[str, Tuple[str, int, Tuple[int, ...]]],
        bootstrap_sealed: bool = False,
        last_observed_now_ns: int = 0,
    ) -> None:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.executemany(
                "INSERT OR REPLACE INTO engine_meta(key, value) VALUES (?, ?)",
                [
                    ("initialized", "1"),
                    ("target_scope", json.dumps(target_scope.to_dict(), sort_keys=True)),
                    ("seq", str(seq)),
                    ("last_ledger_hash", last_ledger_hash),
                    ("bootstrap_sealed", "1" if bootstrap_sealed else "0"),
                    ("last_observed_now_ns", str(int(last_observed_now_ns))),
                ],
            )
            self._conn.execute("DELETE FROM evidence_records")
            all_eids = set(records.keys()) | set(latest_source_ts.keys())
            ev_rows = []
            for eid in sorted(all_eids):
                if eid in records:
                    r = records[eid]
                    ev_rows.append(
                        (
                            eid,
                            r.kind,
                            r.scope.pipeline_id,
                            r.scope.environment,
                            r.scope.commit_sha,
                            r.scope.artifact_digest,
                            r.issued_at_ns,
                            r.expires_at_ns,
                            max(r.source_ts_ns, latest_source_ts.get(eid, 0)),
                            r.payload_digest,
                            1,
                        )
                    )
                else:
                    ev_rows.append(
                        (eid, "tombstone", "*", "*", "*", "*", 0, None, latest_source_ts[eid], "", 0)
                    )
            if ev_rows:
                self._conn.executemany(
                    """INSERT INTO evidence_records(
                        evidence_id, kind, pipeline_id, environment, commit_sha,
                        artifact_digest, issued_at_ns, expires_at_ns, source_ts_ns,
                        payload_digest, is_present
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    ev_rows,
                )

            self._conn.execute("DELETE FROM capability_runtime")
            cap_rows = [
                (cid, 1 if cid in held else 0, eligible_since_ns[cid])
                for cid in range(len(eligible_since_ns))
            ]
            self._conn.executemany(
                "INSERT INTO capability_runtime(capability_id, is_held, eligible_since_ns) VALUES (?, ?, ?)",
                cap_rows,
            )

            self._conn.execute("DELETE FROM audit_ledger WHERE seq > ?", (seq,))
            self._conn.execute("DELETE FROM processed_events")
            for ev_id, (ev_seq, ts_ns) in processed_events.items():
                self._conn.execute(
                    "INSERT INTO processed_events(event_id, seq, processed_at_ns) VALUES (?, ?, ?)",
                    (ev_id, ev_seq, ts_ns),
                )
            self._conn.execute("DELETE FROM consumed_approvals")
            for app_id, (approver, ts_ns, caps) in consumed_approvals.items():
                self._conn.execute(
                    """INSERT INTO consumed_approvals(
                        approval_id, approver_id, consumed_at_ns, capabilities_json
                    ) VALUES (?, ?, ?, ?)""",
                    (app_id, approver, ts_ns, json.dumps(list(caps))),
                )
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def persist_tombstones_only(self, removed_evidence_ts: Dict[int, int]) -> None:
        if not removed_evidence_ts:
            return
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            for eid, ts_ns in removed_evidence_ts.items():
                self._conn.execute(
                    """INSERT OR REPLACE INTO evidence_records(
                        evidence_id, kind, pipeline_id, environment, commit_sha,
                        artifact_digest, issued_at_ns, expires_at_ns, source_ts_ns,
                        payload_digest, is_present
                    ) VALUES (?, 'tombstone', '*', '*', '*', '*', 0, NULL, ?, '', 0)""",
                    (eid, ts_ns),
                )
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def commit_transition_delta(
        self,
        *,
        target_scope: ArtifactScope,
        seq: int,
        last_ledger_hash: str,
        upserted_records: Iterable[EvidenceRecord],
        removed_evidence_ts: Dict[int, int],
        changed_capabilities: Iterable[int],
        held: Set[int],
        eligible_since_ns: List[Optional[int]],
        receipt: TransitionReceipt,
        consumed_approval: Optional[Tuple[str, str, int, Tuple[int, ...]]] = None,
        bootstrap_sealed: bool = False,
        last_observed_now_ns: int = 0,
    ) -> None:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.executemany(
                "INSERT OR REPLACE INTO engine_meta(key, value) VALUES (?, ?)",
                [
                    ("initialized", "1"),
                    ("target_scope", json.dumps(target_scope.to_dict(), sort_keys=True)),
                    ("seq", str(seq)),
                    ("last_ledger_hash", last_ledger_hash),
                    ("bootstrap_sealed", "1" if bootstrap_sealed else "0"),
                    ("last_observed_now_ns", str(int(last_observed_now_ns))),
                ],
            )
            for r in upserted_records:
                self._conn.execute(
                    """INSERT OR REPLACE INTO evidence_records(
                        evidence_id, kind, pipeline_id, environment, commit_sha,
                        artifact_digest, issued_at_ns, expires_at_ns, source_ts_ns,
                        payload_digest, is_present
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)""",
                    (
                        r.evidence_id,
                        r.kind,
                        r.scope.pipeline_id,
                        r.scope.environment,
                        r.scope.commit_sha,
                        r.scope.artifact_digest,
                        r.issued_at_ns,
                        r.expires_at_ns,
                        r.source_ts_ns,
                        r.payload_digest,
                    ),
                )
            for eid, ts_ns in removed_evidence_ts.items():
                self._conn.execute(
                    """INSERT OR REPLACE INTO evidence_records(
                        evidence_id, kind, pipeline_id, environment, commit_sha,
                        artifact_digest, issued_at_ns, expires_at_ns, source_ts_ns,
                        payload_digest, is_present
                    ) VALUES (?, 'tombstone', '*', '*', '*', '*', 0, NULL, ?, '', 0)""",
                    (eid, ts_ns),
                )
            for cid in changed_capabilities:
                self._conn.execute(
                    """INSERT OR REPLACE INTO capability_runtime(
                        capability_id, is_held, eligible_since_ns
                    ) VALUES (?, ?, ?)""",
                    (cid, 1 if cid in held else 0, eligible_since_ns[cid]),
                )
            if not receipt.duplicate_ignored:
                if receipt.event_id:
                    self._conn.execute(
                        "INSERT OR REPLACE INTO processed_events(event_id, seq, processed_at_ns) VALUES (?, ?, ?)",
                        (receipt.event_id, receipt.seq, receipt.timestamp_ns),
                    )
                self._conn.execute(
                    """INSERT INTO audit_ledger(
                        seq, event_id, transition_type, timestamp_ns, receipt_json, ledger_hash
                    ) VALUES (?, ?, ?, ?, ?, ?)""",
                    (
                        receipt.seq,
                        receipt.event_id,
                        receipt.transition_type,
                        receipt.timestamp_ns,
                        json.dumps(receipt.to_dict(), sort_keys=True),
                        receipt.ledger_hash,
                    ),
                )
            if consumed_approval is not None:
                app_id, approver, ts_ns, caps = consumed_approval
                self._conn.execute(
                    """INSERT INTO consumed_approvals(
                        approval_id, approver_id, consumed_at_ns, capabilities_json
                    ) VALUES (?, ?, ?, ?)""",
                    (app_id, approver, ts_ns, json.dumps(list(caps))),
                )
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def load_state(self) -> dict:
        meta = dict(self._conn.execute("SELECT key, value FROM engine_meta").fetchall())
        target_scope = ArtifactScope.from_dict(json.loads(meta["target_scope"]))
        seq = int(meta["seq"])
        last_ledger_hash = meta["last_ledger_hash"]
        bootstrap_sealed = meta.get("bootstrap_sealed", "0") == "1"
        last_observed_now_ns = int(meta.get("last_observed_now_ns", "0"))

        records: Dict[int, EvidenceRecord] = {}
        latest_source_ts: Dict[int, int] = {}
        for row in self._conn.execute(
            """SELECT evidence_id, kind, pipeline_id, environment, commit_sha,
                      artifact_digest, issued_at_ns, expires_at_ns, source_ts_ns,
                      payload_digest, is_present
               FROM evidence_records"""
        ):
            eid = int(row[0])
            latest_source_ts[eid] = int(row[8])
            if int(row[10]) == 1:
                records[eid] = EvidenceRecord(
                    evidence_id=eid,
                    kind=row[1],
                    scope=ArtifactScope(row[2], row[3], row[4], row[5]),
                    issued_at_ns=int(row[6]),
                    expires_at_ns=int(row[7]) if row[7] is not None else None,
                    source_ts_ns=int(row[8]),
                    payload_digest=row[9],
                )

        held: Set[int] = set()
        cap_rows = self._conn.execute(
            "SELECT capability_id, is_held, eligible_since_ns FROM capability_runtime ORDER BY capability_id"
        ).fetchall()
        eligible_since_ns: List[Optional[int]] = [None] * len(cap_rows)
        for cid, is_held, elig_ts in cap_rows:
            if int(is_held) == 1:
                held.add(int(cid))
            eligible_since_ns[int(cid)] = int(elig_ts) if elig_ts is not None else None

        processed_events = {
            row[0]: (int(row[1]), int(row[2]))
            for row in self._conn.execute("SELECT event_id, seq, processed_at_ns FROM processed_events")
        }
        consumed_approvals = {
            row[0]: (row[1], int(row[2]), tuple(json.loads(row[3])))
            for row in self._conn.execute(
                "SELECT approval_id, approver_id, consumed_at_ns, capabilities_json FROM consumed_approvals"
            )
        }
        return {
            "target_scope": target_scope,
            "seq": seq,
            "last_ledger_hash": last_ledger_hash,
            "bootstrap_sealed": bootstrap_sealed,
            "last_observed_now_ns": last_observed_now_ns,
            "records": records,
            "latest_source_ts": latest_source_ts,
            "held": held,
            "eligible_since_ns": eligible_since_ns,
            "processed_events": processed_events,
            "consumed_approvals": consumed_approvals,
        }

    def fetch_audit_ledger(self) -> List[dict]:
        rows = self._conn.execute(
            "SELECT receipt_json FROM audit_ledger ORDER BY seq ASC"
        ).fetchall()
        return [json.loads(r[0]) for r in rows]
