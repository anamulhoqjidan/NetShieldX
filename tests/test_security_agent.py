
import unittest

from src.security_agent import (
    decide_action,
    clear_incident_registry
)


class TestSecurityAgent(unittest.TestCase):

    def setUp(self):
        # Reset registry before every test
        clear_incident_registry()

        self.prediction = {
            "event_id": "evt-test-001",
            "device_id": "device01",
            "scenario_id": "CTU-IoT-Malware-Capture-34-1",
            "predicted_label": "benign",
            "malicious_probability": 0.10
        }

    def test_low_risk_monitor(self):
        result = decide_action(
            self.prediction,
            recent_events=[],
            valid_event=True
        )

        self.assertEqual(result["decision"], "monitor")
        self.assertEqual(result["risk_level"], "low")

    def test_medium_risk_log_uncertain(self):
        prediction = self.prediction.copy()
        prediction["predicted_label"] = "malicious"
        prediction["malicious_probability"] = 0.45

        result = decide_action(
            prediction,
            recent_events=[],
            valid_event=True
        )

        self.assertEqual(result["decision"], "log_uncertain")
        self.assertEqual(result["risk_level"], "medium")

    def test_high_risk_create_incident(self):
        prediction = self.prediction.copy()
        prediction["predicted_label"] = "malicious"
        prediction["malicious_probability"] = 0.91

        result = decide_action(
            prediction,
            recent_events=[],
            valid_event=True
        )

        self.assertEqual(result["decision"], "create_incident")
        self.assertEqual(result["risk_level"], "high")

        self.assertEqual(
            result["approval_request"]["status"],
            "pending_approval"
        )

    def test_existing_incident_is_updated(self):
        prediction = self.prediction.copy()
        prediction["predicted_label"] = "malicious"
        prediction["malicious_probability"] = 0.95

        existing_incident = {
            "incident_id": "INC-TEST-001",
            "device_id": "device01",
            "scenario_id": "CTU-IoT-Malware-Capture-34-1",
            "evidence": [],
            "status": "open"
        }

        result = decide_action(
            prediction,
            recent_events=[],
            open_incident=existing_incident,
            valid_event=True
        )

        self.assertEqual(result["decision"], "update_incident")

        self.assertEqual(
            result["incident"]["incident_id"],
            "INC-TEST-001"
        )

        self.assertEqual(
            len(existing_incident["evidence"]),
            1
        )

    def test_invalid_event_is_rejected(self):
        result = decide_action(
            self.prediction,
            recent_events=[],
            valid_event=False
        )

        self.assertEqual(result["decision"], "reject")
        self.assertEqual(result["risk_level"], "unknown")

    def test_invalid_probability_is_rejected(self):
        prediction = self.prediction.copy()
        prediction["malicious_probability"] = 1.5

        result = decide_action(
            prediction,
            recent_events=[],
            valid_event=True
        )

        self.assertEqual(result["decision"], "reject")

    def test_same_device_and_scenario_reuses_incident(self):
        prediction = self.prediction.copy()
        prediction["predicted_label"] = "malicious"
        prediction["malicious_probability"] = 0.91

        # First event: create an incident
        first = decide_action(
            prediction,
            recent_events=[],
            valid_event=True
        )

        # Second event: same device and scenario
        second_prediction = prediction.copy()
        second_prediction["event_id"] = "evt-test-002"

        second = decide_action(
            second_prediction,
            recent_events=[],
            valid_event=True
        )

        self.assertEqual(
            first["decision"],
            "create_incident"
        )

        self.assertEqual(
            second["decision"],
            "update_incident"
        )

        self.assertEqual(
            first["incident"]["incident_id"],
            second["incident"]["incident_id"]
        )

        self.assertEqual(
            len(second["incident"]["evidence"]),
            1
        )

    def test_different_scenario_creates_separate_incident(self):
        prediction = self.prediction.copy()
        prediction["predicted_label"] = "malicious"
        prediction["malicious_probability"] = 0.91

        # First scenario
        first = decide_action(
            prediction,
            recent_events=[],
            valid_event=True
        )

        # Second scenario, same device
        second_prediction = prediction.copy()
        second_prediction["event_id"] = "evt-test-002"
        second_prediction["scenario_id"] = "CTU-Honeypot-Capture-4-1"

        second = decide_action(
            second_prediction,
            recent_events=[],
            valid_event=True
        )

        self.assertEqual(
            first["decision"],
            "create_incident"
        )

        self.assertEqual(
            second["decision"],
            "create_incident"
        )

        self.assertNotEqual(
            first["incident"]["incident_id"],
            second["incident"]["incident_id"]
        )


if __name__ == "__main__":
    unittest.main()
