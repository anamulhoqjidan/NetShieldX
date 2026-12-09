"""Week 2 security policy for simulated IoT traffic response."""

from src.response_tools import (
    create_incident,
    log_uncertain,
    monitor,
    request_isolation_approval,
    send_alert,
    update_existing_incident,
)

MEDIUM_RISK_THRESHOLD = 0.25
HIGH_RISK_THRESHOLD = 0.70
CRITICAL_RISK_THRESHOLD = 0.95

# Open incidents are keyed by the metadata pair required by the policy.
OPEN_INCIDENTS = {}


def clear_incident_registry():
    """Reset in-memory incidents so calls and tests start independently."""
    OPEN_INCIDENTS.clear()


def find_open_incident(device_id, scenario_id):
    """Return an open incident for this device and scenario, if present."""
    incident = OPEN_INCIDENTS.get((device_id, scenario_id))
    if incident is not None and incident.get("status") == "open":
        return incident
    OPEN_INCIDENTS.pop((device_id, scenario_id), None)
    return None


def register_incident(incident):
    """Register an incident with valid grouping metadata."""
    key = (incident.get("device_id"), incident.get("scenario_id"))
    if all(isinstance(value, str) and value.strip() for value in key):
        OPEN_INCIDENTS[key] = incident


def _rejected(event, reason, probability=None):
    response = log_uncertain(event, reason=reason, probability=probability)
    return {"decision": "reject", "risk_level": "unknown", "response": response}


def decide_action(prediction, recent_events=None, open_incident=None, valid_event=True, database=None):
    """Apply the risk policy to an ML prediction and return simulated actions.

    The prediction label is retained as metadata; the malicious probability
    determines the risk level. No real device isolation is ever performed.
    """
    prediction = prediction if isinstance(prediction, dict) else {}
    if database is not None:
        # Persistence is opt-in so existing policy tests and standalone callers
        # remain independent of the project's default database.
        from src import database as db
        db_path = getattr(database, "db_path", database)
        _forget_closed_incidents(db, db_path)
        db.save_event(prediction, db_path)
        if open_incident is None:
            for stored in db.get_incidents(db_path):
                if (stored["status"] == "open" and stored["device_id"] == prediction.get("device_id")
                        and stored["scenario_id"] == prediction.get("scenario_id")):
                    approvals = [request for request in db.get_approval_requests(db_path)
                                 if request["incident_id"] == stored["incident_id"]]
                    stored["isolation_approval_request"] = approvals[0] if approvals else None
                    open_incident = stored
                    break
    event = {key: prediction.get(key) for key in ("event_id", "device_id", "scenario_id")}
    device_id, scenario_id = event["device_id"], event["scenario_id"]
    probability = prediction.get("malicious_probability")
    label = prediction.get("predicted_label")

    if (not valid_event or not isinstance(event["event_id"], str) or not event["event_id"].strip()
            or not isinstance(device_id, str) or not device_id.strip()
            or not isinstance(scenario_id, str) or not scenario_id.strip()):
        result = _rejected(event, "Event requires valid event, device, and scenario IDs", probability)
        return _persist_result(prediction, result, database)
    if (isinstance(probability, bool) or not isinstance(probability, (int, float))
            or not 0 <= probability <= 1 or label not in ("benign", "malicious")):
        result = _rejected(event, "Invalid prediction data", probability)
        return _persist_result(prediction, result, database)

    if probability < MEDIUM_RISK_THRESHOLD:
        result = {"decision": "monitor", "risk_level": "low", "response": monitor(event)}
        return _persist_result(prediction, result, database)

    incident = find_open_incident(device_id, scenario_id)
    if incident is None and isinstance(open_incident, dict):
        if (open_incident.get("status") == "open"
                and open_incident.get("device_id") == device_id
                and open_incident.get("scenario_id") == scenario_id):
            incident = open_incident
            incident.setdefault("high_risk_event_count", 0)
            incident.setdefault("isolation_approval_request", None)
            register_incident(incident)

    if probability < HIGH_RISK_THRESHOLD:
        if incident is None:
            response = log_uncertain(event, "Medium-risk activity detected", probability)
            result = {"decision": "log_uncertain", "risk_level": "medium", "response": response}
            return _persist_result(prediction, result, database)
        updated = update_existing_incident(
            incident, event, prediction, "Additional medium-risk activity detected"
        )
        result = {"decision": "update_incident", "risk_level": "medium", "incident": updated}
        return _persist_result(prediction, result, database)

    is_critical = probability >= CRITICAL_RISK_THRESHOLD
    if incident is None:
        incident = create_incident(
            event, prediction,
            "Critical malicious probability detected" if is_critical else "High malicious probability detected",
            evidence=recent_events,
        )
        incident["high_risk_event_count"] = 1
        incident["isolation_approval_request"] = None
        incident["severity"] = "critical" if is_critical else "high"
        register_incident(incident)
        decision = "create_incident"
    else:
        incident = update_existing_incident(
            incident, event, prediction,
            "Critical activity detected" if is_critical else "Repeated high-risk activity detected",
        )
        incident["high_risk_event_count"] = incident.get("high_risk_event_count", 0) + 1
        if is_critical:
            incident["severity"] = "critical"
        decision = "update_incident"

    alert = send_alert(
        incident,
        message=f"{'Critical' if is_critical else 'High-risk'} activity detected on device {device_id}",
    )
    approval = None
    should_request = is_critical or incident["high_risk_event_count"] >= 2
    if should_request and incident.get("isolation_approval_request") is None:
        reason = ("Critical activity requires immediate administrator review" if is_critical
                  else "Repeated high-risk activity requires administrator review")
        approval = request_isolation_approval(incident, reason=reason)
        incident["isolation_approval_request"] = approval

    result = {
        "decision": decision,
        "risk_level": "critical" if is_critical else "high",
        "incident": incident,
        "alert": alert,
        "approval_request": approval,
    }
    return _persist_result(prediction, result, database)


def _forget_closed_incidents(db, db_path):
    """Drop in-memory incidents that an operator closed on the dashboard,
    so the agent opens a new incident instead of re-opening a closed one."""
    for key, incident in list(OPEN_INCIDENTS.items()):
        status = db.get_incident_status(incident.get("incident_id"), db_path)
        if status is not None and status != "open":
            OPEN_INCIDENTS.pop(key, None)


def _persist_result(prediction, result, database):
    if database is not None:
        from src import database as db
        db_path = getattr(database, "db_path", database)
        db.save_decision(prediction, result, db_path)
        if result.get("decision") != "reject":
            db.record_device_activity(
                prediction.get("device_id"), prediction.get("malicious_probability"),
                prediction.get("predicted_label"), prediction.get("timestamp"), db_path=db_path)
        incident = result.get("incident")
        if incident is not None:
            db.save_incident(incident, db_path)
        approval = result.get("approval_request")
        if approval is not None:
            db.save_approval_request(approval, db_path)
    return result
