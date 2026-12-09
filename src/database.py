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
            CREATE TABLE IF NOT EXISTS devices (
                device_id TEXT PRIMARY KEY,
                name TEXT,
                device_type TEXT,
                control_status TEXT NOT NULL DEFAULT 'online'
                    CHECK(control_status IN ('online', 'isolated', 'offline')),
                last_seen TEXT,
                last_probability REAL,
                last_label TEXT,
                event_count INTEGER NOT NULL DEFAULT 0,
                malicious_count INTEGER NOT NULL DEFAULT 0,
                blocked_count INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS device_actions (
                id INTEGER PRIMARY KEY,
                device_id TEXT NOT NULL,
                action TEXT NOT NULL,
                previous_status TEXT,
                new_status TEXT,
                operator TEXT,
                reason TEXT,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS admin_alerts (
                id INTEGER PRIMARY KEY,
                alert_id TEXT UNIQUE NOT NULL,
                device_id TEXT,
                level TEXT NOT NULL,
                trigger TEXT NOT NULL,
                reason TEXT,
                recommended_action TEXT,
                event_id TEXT,
                incident_id TEXT,
                malicious_probability REAL,
                occurrences INTEGER NOT NULL DEFAULT 1,
                status TEXT NOT NULL DEFAULT 'new' CHECK(status IN ('new', 'acknowledged')),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                acknowledged_at TEXT,
                acknowledged_by TEXT,
                acknowledge_note TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_admin_alerts_status ON admin_alerts(status);
            CREATE INDEX IF NOT EXISTS idx_events_created ON events(created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_device_actions_created ON device_actions(created_at DESC);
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
        blocked = connection.execute("SELECT COUNT(*) FROM decisions WHERE action='blocked'").fetchone()[0]
        urgent = connection.execute("SELECT COUNT(*) FROM admin_alerts WHERE status='new'").fetchone()[0]
        devices = dict(connection.execute(
            "SELECT control_status, COUNT(*) FROM devices GROUP BY control_status").fetchall())
    return {"total_events": events, "benign_predictions": categories.get("benign", 0),
            "malicious_predictions": categories.get("malicious", 0),
            "open_incidents": open_incidents, "pending_approvals": pending,
            "blocked_events": blocked, "urgent_alerts": urgent,
            "devices_total": sum(devices.values()),
            "devices_isolated": devices.get("isolated", 0),
            "devices_offline": devices.get("offline", 0)}


# ==========================================
# SIMULATED DEVICE INVENTORY AND CONTROL
# ==========================================
# Every control below only changes rows in this database. Nothing here
# touches a real network, firewall or physical device.

DEVICE_PROFILES = {
    "device01": ("Living room camera", "IP camera"),
    "device02": ("Smart thermostat", "Thermostat"),
    "device03": ("Kitchen smart plug", "Smart plug"),
    "device04": ("Front door bell", "Video doorbell"),
    "device05": ("Home hub", "Smart hub"),
}

# action: (allowed current statuses, new status)
DEVICE_ACTIONS = {
    "isolate": (("online",), "isolated"),
    "release": (("isolated",), "online"),
    "switch_off": (("online", "isolated"), "offline"),
    "power_on": (("offline",), "online"),
    "mark_false_alarm": (("online", "isolated", "offline"), None),   # status unchanged
}

SUSPICIOUS_PROBABILITY = 0.25

# Operator actions that handle an urgent alert for the device
ALERT_RESOLVING_ACTIONS = ("isolate", "switch_off", "mark_false_alarm")


def _ensure_device(connection, device_id):
    name, device_type = DEVICE_PROFILES.get(device_id, (device_id, "IoT device"))
    now = timestamp_now()
    connection.execute("""INSERT INTO devices (device_id, name, device_type, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?) ON CONFLICT(device_id) DO NOTHING""",
        (device_id, name, device_type, now, now))


def record_device_activity(device_id, probability=None, label=None, timestamp=None,
                           blocked=False, db_path=DEFAULT_DB_PATH):
    """Update a device's live condition after one of its flows was processed."""
    if not isinstance(device_id, str) or not device_id.strip():
        return
    probability = _number_or_none(probability)
    with connect(db_path) as connection:
        _ensure_device(connection, device_id)
        connection.execute("""UPDATE devices SET
                last_seen = ?,
                last_probability = COALESCE(?, last_probability),
                last_label = COALESCE(?, last_label),
                event_count = event_count + 1,
                malicious_count = malicious_count + ?,
                blocked_count = blocked_count + ?,
                updated_at = ?
            WHERE device_id = ?""",
            (_iso_timestamp(timestamp) or timestamp_now(), probability, label,
             1 if label == "malicious" else 0, 1 if blocked else 0, timestamp_now(), device_id))


def get_device_control_status(device_id, db_path=DEFAULT_DB_PATH):
    """'online', 'isolated' or 'offline'. Unknown devices are online."""
    with connect(db_path) as connection:
        row = connection.execute("SELECT control_status FROM devices WHERE device_id=?",
                                 (device_id,)).fetchone()
    return row["control_status"] if row else "online"


def control_device(device_id, action, operator=None, reason=None, db_path=DEFAULT_DB_PATH):
    """
    Apply a simulated operator action and write it to the audit log.
    Returns the new control status. Raises ValueError for an unknown action
    or an action that is not allowed in the device's current status.
    """
    if action not in DEVICE_ACTIONS:
        raise ValueError(f"unknown device action: {action}")
    allowed, new_status = DEVICE_ACTIONS[action]
    now = timestamp_now()

    with connect(db_path) as connection:
        _ensure_device(connection, device_id)
        current = connection.execute("SELECT control_status FROM devices WHERE device_id=?",
                                     (device_id,)).fetchone()["control_status"]
        if current not in allowed:
            raise ValueError(f"cannot {action.replace('_', ' ')} a device that is {current}")
        new_status = new_status or current

        connection.execute("UPDATE devices SET control_status=?, updated_at=? WHERE device_id=?",
                           (new_status, now, device_id))

        if action in ("power_on", "mark_false_alarm"):
            # Fresh start: forget the last risk score
            connection.execute("""UPDATE devices SET last_probability=NULL, last_label=NULL
                WHERE device_id=?""", (device_id,))

        if action == "mark_false_alarm":
            open_ids = [row["incident_id"] for row in connection.execute(
                "SELECT incident_id FROM incidents WHERE device_id=? AND status='open'", (device_id,))]
            for incident_id in open_ids:
                connection.execute("UPDATE incidents SET status='closed', updated_at=? WHERE incident_id=?",
                                   (now, incident_id))
                connection.execute("""UPDATE approval_requests SET status='rejected', reviewed_at=?,
                    review_note=? WHERE incident_id=? AND status='pending'""",
                    (now, "Closed as false alarm", incident_id))

        connection.execute("""INSERT INTO device_actions
            (device_id, action, previous_status, new_status, operator, reason, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (device_id, action, current, new_status, operator or "operator", reason, now))

        if action in ALERT_RESOLVING_ACTIONS:
            connection.execute("""UPDATE admin_alerts SET status='acknowledged', acknowledged_at=?,
                acknowledged_by=?, acknowledge_note=?, updated_at=?
                WHERE device_id=? AND status='new'""",
                (now, operator or "operator", f"Resolved by action: {action}", now, device_id))
    return new_status


def review_approval_request(request_id, status, operator=None, review_note=None,
                            db_path=DEFAULT_DB_PATH):
    """
    Approve or reject an isolation request. Approving also isolates the
    device (simulated). Returns True if the request was still pending.
    """
    if not update_approval_status(request_id, status, review_note, db_path):
        return False
    if status == "approved":
        rows = _rows("SELECT device_id FROM approval_requests WHERE request_id=?", (request_id,), db_path)
        device_id = rows[0]["device_id"] if rows else None
        if device_id and get_device_control_status(device_id, db_path) == "online":
            control_device(device_id, "isolate", operator,
                           f"Approved isolation request {request_id}", db_path)
    return True


def get_incident_status(incident_id, db_path=DEFAULT_DB_PATH):
    rows = _rows("SELECT status FROM incidents WHERE incident_id=?", (incident_id,), db_path)
    return rows[0]["status"] if rows else None


def device_condition(device, open_incidents=0):
    """Human-readable condition shown on the dashboard."""
    if device["control_status"] == "offline":
        return "offline"
    if device["control_status"] == "isolated":
        return "isolated"
    if open_incidents:
        return "under_incident"
    probability = device.get("last_probability")
    if probability is not None and probability >= SUSPICIOUS_PROBABILITY:
        return "suspicious"
    return "healthy"


def get_devices(db_path=DEFAULT_DB_PATH):
    devices = _rows("SELECT * FROM devices ORDER BY device_id", db_path=db_path)
    incident_counts = dict((row["device_id"], row["n"]) for row in _rows(
        "SELECT device_id, COUNT(*) AS n FROM incidents WHERE status='open' GROUP BY device_id",
        db_path=db_path))
    pending_counts = dict((row["device_id"], row["n"]) for row in _rows(
        "SELECT device_id, COUNT(*) AS n FROM approval_requests WHERE status='pending' GROUP BY device_id",
        db_path=db_path))
    for device in devices:
        device["open_incidents"] = incident_counts.get(device["device_id"], 0)
        device["pending_approvals"] = pending_counts.get(device["device_id"], 0)
        device["condition"] = device_condition(device, device["open_incidents"])
    return devices


def get_device_actions(limit=100, db_path=DEFAULT_DB_PATH):
    return _rows("SELECT * FROM device_actions ORDER BY id DESC LIMIT ?", (limit,), db_path)


# ==========================================
# URGENT ADMIN ALERTS
# ==========================================

def save_admin_alert(alert, db_path=DEFAULT_DB_PATH):
    """
    Store an urgent alert. A device has at most one unacknowledged alert:
    if one exists, its occurrence count is increased instead.
    Returns (alert_id, created) where created is True for a new alert.
    """
    now = timestamp_now()
    with connect(db_path) as connection:
        existing = connection.execute("""SELECT alert_id FROM admin_alerts
            WHERE device_id=? AND status='new'""", (alert.get("device_id"),)).fetchone()
        if existing:
            connection.execute("""UPDATE admin_alerts SET occurrences = occurrences + 1,
                updated_at=?, reason=?, event_id=?, malicious_probability=?,
                level=CASE WHEN ?='critical' THEN 'critical' ELSE level END
                WHERE alert_id=?""",
                (now, alert.get("reason"), alert.get("event_id"),
                 _number_or_none(alert.get("malicious_probability")), alert.get("level"),
                 existing["alert_id"]))
            return existing["alert_id"], False

        from uuid import uuid4
        alert_id = alert.get("alert_id") or f"ALR-{uuid4().hex[:8].upper()}"
        connection.execute("""INSERT INTO admin_alerts
            (alert_id, device_id, level, trigger, reason, recommended_action, event_id,
             incident_id, malicious_probability, status, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?, ?)""",
            (alert_id, alert.get("device_id"), alert.get("level", "critical"),
             alert.get("trigger", "unknown"), alert.get("reason"),
             alert.get("recommended_action"), alert.get("event_id"), alert.get("incident_id"),
             _number_or_none(alert.get("malicious_probability")), now, now))
        return alert_id, True


def acknowledge_admin_alert(alert_id, operator=None, note=None, db_path=DEFAULT_DB_PATH):
    now = timestamp_now()
    with connect(db_path) as connection:
        cursor = connection.execute("""UPDATE admin_alerts SET status='acknowledged',
            acknowledged_at=?, acknowledged_by=?, acknowledge_note=?, updated_at=?
            WHERE alert_id=? AND status='new'""",
            (now, operator or "operator", note, now, alert_id))
        return cursor.rowcount == 1


def get_admin_alerts(status=None, limit=100, db_path=DEFAULT_DB_PATH):
    if status:
        return _rows("SELECT * FROM admin_alerts WHERE status=? ORDER BY id DESC LIMIT ?",
                     (status, limit), db_path)
    return _rows("SELECT * FROM admin_alerts ORDER BY id DESC LIMIT ?", (limit,), db_path)


def main():
    initialize_database()
    print(f"NetShieldX database initialized: {DEFAULT_DB_PATH}")


if __name__ == "__main__":
    main()
