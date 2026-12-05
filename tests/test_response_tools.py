
import unittest

from src.response_tools import (
    monitor,
    log_uncertain,
    create_incident,
    send_alert,
    request_isolation_approval,
    update_existing_incident
)


class TestResponseTools(unittest.TestCase):

    def setUp(self):
        self.event = {
            "event_id": "evt-test-001",
            "device_id": "device01",
            "scenario_id": "test-scenario"
        }

        self.prediction = {
            "event_id": "evt-test-001",
            "device_id": "device01",
            "predicted_label": "malicious",
            "malicious_probability": 0.91
        }

    def test_monitor(self):
        result = monitor(self.event)
        self.assertEqual(result["action"], "monitor")
        self.assertEqual(result["event_id"], self.event["event_id"])

    def test_log_uncertain(self):
        result = log_uncertain(
            self.event,
            "Suspicious activity",
            0.45
        )
        self.assertEqual(result["action"], "log_uncertain")
        self.assertEqual(result["malicious_probability"], 0.45)

    def test_create_incident(self):
        incident = create_incident(
            self.event,
            self.prediction,
            "High-risk activity"
        )
        self.assertEqual(incident["status"], "open")
        self.assertTrue(incident["incident_id"].startswith("INC-"))
        self.assertEqual(incident["scenario_id"], self.event["scenario_id"])

    def test_send_alert(self):
        incident = create_incident(
            self.event,
            self.prediction,
            "High-risk activity"
        )
        alert = send_alert(incident, "Test alert")
        self.assertEqual(alert["action"], "send_alert")
        self.assertEqual(alert["incident_id"], incident["incident_id"])

    def test_approval_required(self):
        incident = create_incident(
            self.event,
            self.prediction,
            "High-risk activity"
        )
        request = request_isolation_approval(
            incident,
            "Testing approval"
        )
        self.assertEqual(request["status"], "pending_approval")
        self.assertEqual(request["incident_id"], incident["incident_id"])

    def test_update_incident(self):
        incident = create_incident(
            self.event,
            self.prediction,
            "First detection"
        )

        updated = update_existing_incident(
            incident,
            self.event,
            self.prediction,
            "Repeated detection"
        )

        self.assertEqual(len(updated["evidence"]), 1)
        self.assertEqual(updated["evidence"][0]["event_id"], self.event["event_id"])
        self.assertEqual(updated["malicious_probability"], self.prediction["malicious_probability"])


if __name__ == "__main__":
    unittest.main()
