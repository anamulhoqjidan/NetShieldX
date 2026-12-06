
"""
IoT Sentinel - Week 2
Simulated security response tools.

These functions record and simulate security actions.
They NEVER modify real firewall rules or disconnect real devices.
"""

from datetime import datetime, timezone
from uuid import uuid4


def current_timestamp():
    """Return the current UTC timestamp."""
    return datetime.now(timezone.utc).isoformat()


def monitor(event, reason="Normal or low-risk activity"):
    """Record normal device activity."""
    result = {
        "action": "monitor",
        "event_id": event.get("event_id"),
        "device_id": event.get("device_id"),
        "reason": reason,
        "timestamp": current_timestamp()
    }

    print("[MONITOR]", result)
    return result


def log_uncertain(event, reason, probability=None):
    """Record suspicious or uncertain activity."""
    result = {
        "action": "log_uncertain",
        "event_id": event.get("event_id"),
        "device_id": event.get("device_id"),
        "reason": reason,
        "malicious_probability": probability,
        "timestamp": current_timestamp()
    }

    print("[UNCERTAIN]", result)
    return result


def create_incident(event, prediction, reason, evidence=None):
    """Create a new simulated security incident."""
    incident = {
        "incident_id": f"INC-{uuid4().hex[:8].upper()}",
        "event_id": event.get("event_id"),
        "device_id": event.get("device_id"),
        "scenario_id": event.get("scenario_id"),
        "status": "open",
        "severity": "high",
        "predicted_label": prediction.get("predicted_label"),
        "malicious_probability": prediction.get(
            "malicious_probability"
        ),
        "reason": reason,
        "evidence": evidence or [],
        "created_at": current_timestamp(),
        "updated_at": current_timestamp()
    }

    print("[INCIDENT CREATED]", incident)
    return incident


def send_alert(incident, message):
    """Generate a simulated security alert."""
    alert = {
        "action": "send_alert",
        "incident_id": incident.get("incident_id"),
        "device_id": incident.get("device_id"),
        "message": message,
        "timestamp": current_timestamp()
    }

    print("[SECURITY ALERT]", alert)
    return alert


def request_isolation_approval(incident, reason):
    """
    Request administrator approval for simulated device isolation.

    No real isolation is performed.
    """
    request = {
        "action": "request_isolation_approval",
        "incident_id": incident.get("incident_id"),
        "device_id": incident.get("device_id"),
        "status": "pending_approval",
        "reason": reason,
        "requested_at": current_timestamp()
    }

    print("[APPROVAL REQUIRED]", request)
    return request


def update_existing_incident(incident, event, prediction, reason):
    """Update an existing incident instead of creating a duplicate."""
    incident.setdefault("evidence", [])

    incident["evidence"].append({
        "event_id": event.get("event_id"),
        "malicious_probability": prediction.get(
            "malicious_probability"
        ),
        "reason": reason,
        "timestamp": current_timestamp()
    })

    incident["updated_at"] = current_timestamp()

    print("[INCIDENT UPDATED]", incident)
    return incident
