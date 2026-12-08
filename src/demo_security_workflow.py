"""Run a simulated security-agent and SQLite integration demonstration."""

import argparse

from src import database
from src.security_agent import clear_incident_registry, decide_action


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default=str(database.DEFAULT_DB_PATH), help="SQLite file to use")
    args = parser.parse_args()
    database.initialize_database(args.db)
    clear_incident_registry()
    events = [
        ("event-001", 0.05, "benign"),
        ("event-002", 0.45, "malicious"),
        ("event-003", 0.85, "malicious"),
        ("event-004", 0.88, "malicious"),
        ("event-005", 0.91, "malicious"),
        ("event-006", 0.97, "malicious"),
        ("event-007", 0.99, "malicious"),
    ]
    print("NetShieldX security-agent/database integration demo (simulated inputs)")
    print("This is not an MQTT inference demo. No device is isolated.\n")
    for event_id, probability, label in events:
        prediction = {
            "event_id": event_id,
            "device_id": "device-001",
            "scenario_id": "scenario-001",
            "predicted_label": label,
            "malicious_probability": probability,
        }
        result = decide_action(prediction, database=args.db)
        incident = result.get("incident")
        print(
            f"{event_id} | p={probability:.2f} | {result['decision']} | {result['risk_level']} | "
            f"incident={incident['incident_id'] if incident else '-'} | "
            f"alert={'yes' if result.get('alert') else 'no'} | "
            f"new approval={'yes' if result.get('approval_request') else 'no'} | "
            f"high-risk count={incident.get('high_risk_event_count', 0) if incident else 0}"
        )
    stats = database.get_dashboard_statistics(args.db)
    print("\nStored records:", stats)
    print("Incidents:", len(database.get_incidents(args.db)))
    print("Approval requests:", len(database.get_approval_requests(args.db)))


if __name__ == "__main__":
    main()
