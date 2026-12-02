
"""
IoT Sentinel - Week 2
Security Agent: decision-making engine.

Receives ML predictions and chooses simulated security responses.
Uses an in-memory registry to suppress duplicate open incidents.

No real firewall or device-isolation actions are performed.
"""

from src.response_tools import (
    monitor,
    log_uncertain,
    create_incident,
    send_alert,
    request_isolation_approval,
    update_existing_incident
)


# Agent policy thresholds
MEDIUM_RISK_THRESHOLD = 0.25
HIGH_RISK_THRESHOLD = 0.70

# Temporary incident registry.
# Key: (device_id, scenario_id)
# Value: incident dictionary
OPEN_INCIDENTS = {}


def find_open_incident(device_id, scenario_id):
    """Find an open incident for the same device and scenario."""

    key = (device_id, scenario_id)
    incident = OPEN_INCIDENTS.get(key)

    if incident is not None and incident.get("status") == "open":
        return incident

    # Remove stale or closed incidents from the registry.
    OPEN_INCIDENTS.pop(key, None)
    return None


def register_incident(incident):
    """Store an incident in the in-memory registry."""

    key = (
        incident.get("device_id"),
        incident.get("scenario_id")
    )

    OPEN_INCIDENTS[key] = incident


def decide_action(prediction, recent_events=None,
                  open_incident=None, valid_event=True):
    """
    Decide what security action should be taken.

    Parameters:
        prediction (dict): Output from predict_flow().
        recent_events (list): Recent prediction records.
        open_incident (dict or None): Optional existing incident.
        valid_event (bool): Whether the original event is valid.

    Returns:
        dict: Decision and response information.
    """

    if recent_events is None:
        recent_events = []

    # Preserve metadata passed through by the prediction interface.
    event = {
        "event_id": prediction.get("event_id"),
        "device_id": prediction.get("device_id"),
        "scenario_id": prediction.get("scenario_id")
    }

    device_id = event["device_id"]
    scenario_id = event["scenario_id"]

    probability = prediction.get("malicious_probability")
    label = prediction.get("predicted_label")

    # 1. Validate the event and prediction.
    if (
        not valid_event
        or not device_id
        or not event["event_id"]
    ):
        result = log_uncertain(
            event,
            reason="Event failed validation"
        )
        return {
            "decision": "reject",
            "risk_level": "unknown",
            "response": result
        }

    if (
        not isinstance(probability, (int, float))
        or isinstance(probability, bool)
        or not 0 <= probability <= 1
        or label not in ("benign", "malicious")
    ):
        result = log_uncertain(
            event,
            reason="Invalid prediction data",
            probability=probability
        )
        return {
            "decision": "reject",
            "risk_level": "unknown",
            "response": result
        }

    # 2. Low risk: monitor.
    if probability < MEDIUM_RISK_THRESHOLD:
        result = monitor(event)

        return {
            "decision": "monitor",
            "risk_level": "low",
            "response": result
        }

    # 3. Find an existing incident for this device/scenario.
    incident = find_open_incident(device_id, scenario_id)

    # Support an existing incident supplied by an external caller.
    if incident is None and open_incident is not None:
        if (
            open_incident.get("status") == "open"
            and open_incident.get("device_id") == device_id
            and open_incident.get("scenario_id") == scenario_id
        ):
            incident = open_incident
            register_incident(incident)

    # 4. Medium risk: log or update an existing incident.
    if probability < HIGH_RISK_THRESHOLD:

        if incident is not None:
            updated = update_existing_incident(
                incident,
                event,
                prediction,
                reason="Additional medium-risk activity detected"
            )

            return {
                "decision": "update_incident",
                "risk_level": "medium",
                "incident": updated
            }

        result = log_uncertain(
            event,
            reason="Medium-risk activity detected",
            probability=probability
        )

        return {
            "decision": "log_uncertain",
            "risk_level": "medium",
            "response": result
        }

    # 5. High risk: update or create an incident.
    if incident is not None:
        incident = update_existing_incident(
            incident,
            event,
            prediction,
            reason="Repeated high-risk activity detected"
        )
        decision = "update_incident"

    else:
        incident = create_incident(
            event,
            prediction,
            reason="High malicious probability detected",
            evidence=recent_events
        )
        register_incident(incident)
        decision = "create_incident"

    # 6. Generate alert and request approval.
    alert = send_alert(
        incident,
        message=(
            f"High-risk activity detected on device {device_id}"
        )
    )

    approval = request_isolation_approval(
        incident,
        reason="High-risk activity requires administrator review"
    )

    return {
        "decision": decision,
        "risk_level": "high",
        "incident": incident,
        "alert": alert,
        "approval_request": approval
    }


def clear_incident_registry():
    """Clear temporary registry. Useful for independent tests."""
    OPEN_INCIDENTS.clear()
