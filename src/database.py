"""SQLite persistence for NetShieldX events and simulated responses."""

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DB_PATH = PROJECT_ROOT / "data" / "netshieldx.db"


def timestamp_now():
    return datetime.now(timezone.utc).isoformat()


def _iso_timestamp(value):
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, timezone.utc).isoformat()
    return str(value)


@contextmanager
def connect(db_path=DEFAULT_DB_PATH):
    """Open a foreign-key-enabled connection, creating its parent directory."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def initialize_database(db_path=DEFAULT_DB_PATH):
    with connect(db_path) as connection:
        connection.executescript("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY,
                event_id TEXT UNIQUE,
                device_id TEXT,
                scenario_id TEXT,
                timestamp TEXT,
                actual_label TEXT,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS decisions (
                id INTEGER PRIMARY KEY,
                event_id TEXT REFERENCES events(event_id) ON DELETE CASCADE,
                device_id TEXT,
                scenario_id TEXT,
                predicted_label TEXT,
                malicious_probability REAL,
                risk_level TEXT,
                action TEXT NOT NULL,
                reason TEXT,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY,
                incident_id TEXT UNIQUE NOT NULL,
                device_id TEXT,
                scenario_id TEXT,
                status TEXT NOT NULL,
                severity TEXT,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                event_count INTEGER NOT NULL DEFAULT 1,
                high_risk_event_count INTEGER NOT NULL DEFAULT 0,
                evidence TEXT NOT NULL DEFAULT '[]',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS approval_requests (
                id INTEGER PRIMARY KEY,
                request_id TEXT UNIQUE NOT NULL,
                incident_id TEXT NOT NULL UNIQUE REFERENCES incidents(incident_id) ON DELETE CASCADE,
                device_id TEXT,
                reason TEXT,
                status TEXT NOT NULL CHECK(status IN ('pending', 'approved', 'rejected')),
                requested_at TEXT NOT NULL,
                reviewed_at TEXT,
                review_note TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_events_created ON events(created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_decisions_created ON decisions(created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
            CREATE INDEX IF NOT EXISTS idx_approvals_status ON approval_requests(status);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_approval_incident_unique ON approval_requests(incident_id);
        """)
        incident_columns = {row["name"] for row in connection.execute("PRAGMA table_info(incidents)")}
        if "high_risk_event_count" not in incident_columns:
            connection.execute("ALTER TABLE incidents ADD COLUMN high_risk_event_count INTEGER NOT NULL DEFAULT 0")


def save_event(event, db_path=DEFAULT_DB_PATH, actual_label=None):
    event_id = event.get("event_id")
    if not isinstance(event_id, str) or not event_id.strip():
        event_id = None
    with connect(db_path) as connection:
        connection.execute("""INSERT INTO events
            (event_id, device_id, scenario_id, timestamp, actual_label, created_at)
            VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(event_id) DO NOTHING""",
            (event_id, event.get("device_id"), event.get("scenario_id"),
             _iso_timestamp(event.get("timestamp")),
             None if actual_label is None else str(actual_label), timestamp_now()))
    return event_id


def save_decision(prediction, result, db_path=DEFAULT_DB_PATH):
    response = result.get("response") or {}
    reason = response.get("reason") or (result.get("incident") or {}).get("reason")
    with connect(db_path) as connection:
        connection.execute("""INSERT INTO decisions
            (event_id, device_id, scenario_id, predicted_label, malicious_probability,
             risk_level, action, reason, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (prediction.get("event_id"), prediction.get("device_id"), prediction.get("scenario_id"),
             prediction.get("predicted_label"), _number_or_none(prediction.get("malicious_probability")),
             result.get("risk_level"), result.get("decision", "unknown"), reason, timestamp_now()))


def _number_or_none(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def save_incident(incident, db_path=DEFAULT_DB_PATH):
    now = incident.get("updated_at") or timestamp_now()
    first_seen = incident.get("created_at") or now
    evidence = incident.get("evidence") or []
    with connect(db_path) as connection:
        connection.execute("""INSERT INTO incidents
            (incident_id, device_id, scenario_id, status, severity, first_seen, last_seen,
             event_count, high_risk_event_count, evidence, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(incident_id) DO UPDATE SET status=excluded.status,
             severity=excluded.severity, last_seen=excluded.last_seen,
             event_count=excluded.event_count, high_risk_event_count=excluded.high_risk_event_count,
             evidence=excluded.evidence,
             updated_at=excluded.updated_at""",
            (incident["incident_id"], incident.get("device_id"), incident.get("scenario_id"),
             incident.get("status", "open"), incident.get("severity"), first_seen, now,
             1 + len(evidence), incident.get("high_risk_event_count", 0),
             json.dumps(evidence, ensure_ascii=False), first_seen, now))


def save_approval_request(request, db_path=DEFAULT_DB_PATH):
    request_id = request.get("request_id") or request.get("approval_id")
    if not request_id:
        # The agent's existing approval object has no ID; create a stable ID on it.
        from uuid import uuid4
        request_id = f"APR-{uuid4().hex[:10].upper()}"
        request["request_id"] = request_id
    status = request.get("status", "pending_approval")
    status = "pending" if status == "pending_approval" else status
    with connect(db_path) as connection:
        connection.execute("""INSERT INTO approval_requests
            (request_id, incident_id, device_id, reason, status, requested_at)
            VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING""",
            (request_id, request["incident_id"], request.get("device_id"), request.get("reason"),
             status, request.get("requested_at") or timestamp_now()))
    return request_id


def update_approval_status(request_id, status, review_note=None, db_path=DEFAULT_DB_PATH):
    if status not in ("approved", "rejected"):
        raise ValueError("status must be 'approved' or 'rejected'")
    with connect(db_path) as connection:
        cursor = connection.execute("""UPDATE approval_requests SET status=?, reviewed_at=?, review_note=?
            WHERE request_id=? AND status='pending'""",
            (status, timestamp_now(), review_note, request_id))
        return cursor.rowcount == 1


def _rows(query, params=(), db_path=DEFAULT_DB_PATH):
    with connect(db_path) as connection:
        return [dict(row) for row in connection.execute(query, params).fetchall()]


def get_recent_events(limit=100, db_path=DEFAULT_DB_PATH):
    return _rows("SELECT * FROM events ORDER BY created_at DESC LIMIT ?", (limit,), db_path)


def get_recent_decisions(limit=100, db_path=DEFAULT_DB_PATH):
    return _rows("SELECT * FROM decisions ORDER BY created_at DESC LIMIT ?", (limit,), db_path)


def get_incidents(db_path=DEFAULT_DB_PATH):
    incidents = _rows("SELECT * FROM incidents ORDER BY updated_at DESC", db_path=db_path)
    for incident in incidents:
        incident["evidence"] = json.loads(incident["evidence"] or "[]")
    return incidents


def get_pending_approval_requests(db_path=DEFAULT_DB_PATH):
    return _rows("SELECT * FROM approval_requests WHERE status='pending' ORDER BY requested_at", db_path=db_path)


def get_approval_requests(db_path=DEFAULT_DB_PATH):
    return _rows("SELECT * FROM approval_requests ORDER BY requested_at", db_path=db_path)


def get_dashboard_statistics(db_path=DEFAULT_DB_PATH):
    with connect(db_path) as connection:
        events = connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        categories = dict(connection.execute(
            "SELECT predicted_label, COUNT(*) FROM decisions GROUP BY predicted_label").fetchall())
        open_incidents = connection.execute("SELECT COUNT(*) FROM incidents WHERE status='open'").fetchone()[0]
        pending = connection.execute("SELECT COUNT(*) FROM approval_requests WHERE status='pending'").fetchone()[0]
    return {"total_events": events, "benign_predictions": categories.get("benign", 0),
            "malicious_predictions": categories.get("malicious", 0),
            "open_incidents": open_incidents, "pending_approvals": pending}


def main():
    initialize_database()
    print(f"NetShieldX database initialized: {DEFAULT_DB_PATH}")


if __name__ == "__main__":
    main()
