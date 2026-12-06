import unittest

from src.security_agent import clear_incident_registry, decide_action


class TestSecurityAgent(unittest.TestCase):
    def setUp(self):
        clear_incident_registry()
        self.base = {
            "event_id": "event-001", "device_id": "device-1",
            "scenario_id": "scenario-1", "predicted_label": "malicious",
            "malicious_probability": 0.1,
        }

    def predict(self, probability, event_id="event-001", **overrides):
        result = {**self.base, "event_id": event_id, "malicious_probability": probability, **overrides}
        return decide_action(result)

    def test_low_risk_only_monitors(self):
        result = self.predict(0.05)
        self.assertEqual((result["decision"], result["risk_level"]), ("monitor", "low"))
        self.assertEqual(result["response"]["action"], "monitor")
        self.assertNotIn("incident", result)
        self.assertNotIn("alert", result)

    def test_medium_risk_logs_without_incident_or_approval(self):
        result = self.predict(0.45)
        self.assertEqual(result["decision"], "log_uncertain")
        self.assertEqual(result["response"]["malicious_probability"], 0.45)
        self.assertNotIn("approval_request", result)

    def test_medium_risk_updates_existing_incident(self):
        self.predict(0.85)
        result = self.predict(0.45, "event-002")
        self.assertEqual(result["decision"], "update_incident")
        self.assertEqual(len(result["incident"]["evidence"]), 1)
        self.assertEqual(result["incident"]["high_risk_event_count"], 1)

    def test_first_high_creates_alert_without_approval(self):
        result = self.predict(0.85)
        self.assertEqual(result["decision"], "create_incident")
        self.assertEqual(result["risk_level"], "high")
        self.assertEqual(result["incident"]["high_risk_event_count"], 1)
        self.assertEqual(result["alert"]["action"], "send_alert")
        self.assertIsNone(result["approval_request"])

    def test_second_high_requests_approval_once_then_suppresses_duplicates(self):
        first = self.predict(0.85)
        second = self.predict(0.88, "event-002")
        third = self.predict(0.91, "event-003")
        fourth = self.predict(0.80, "event-004")
        self.assertIsNone(first["approval_request"])
        self.assertIsNotNone(second["approval_request"])
        self.assertIsNone(third["approval_request"])
        self.assertIsNone(fourth["approval_request"])
        self.assertEqual(first["incident"]["incident_id"], fourth["incident"]["incident_id"])
        self.assertEqual(fourth["incident"]["high_risk_event_count"], 4)
        self.assertEqual(len(fourth["incident"]["evidence"]), 3)
        self.assertEqual(second["incident"]["isolation_approval_request"]["status"], "pending_approval")

    def test_critical_first_requests_approval_and_repeats_suppress(self):
        first = self.predict(0.97)
        second = self.predict(0.99, "event-002")
        self.assertEqual(first["risk_level"], "critical")
        self.assertEqual(first["incident"]["severity"], "critical")
        self.assertIsNotNone(first["approval_request"])
        self.assertIsNone(second["approval_request"])
        self.assertEqual(second["incident"]["high_risk_event_count"], 2)
        self.assertEqual(len(second["incident"]["evidence"]), 1)

    def test_invalid_event_flag_and_missing_identifiers_rejected(self):
        self.assertEqual(decide_action(self.base, valid_event=False)["decision"], "reject")
        for field in ("event_id", "device_id", "scenario_id"):
            with self.subTest(field=field):
                event = {**self.base, field: None}
                result = decide_action(event)
                self.assertEqual(result["decision"], "reject")
                self.assertEqual(result["risk_level"], "unknown")

    def test_invalid_probabilities_rejected(self):
        for value in (None, "0.5", True, -0.01, 1.01):
            with self.subTest(value=value):
                result = decide_action({**self.base, "malicious_probability": value})
                self.assertEqual(result["decision"], "reject")

    def test_invalid_label_rejected(self):
        self.assertEqual(decide_action({**self.base, "predicted_label": "unknown"})["decision"], "reject")

    def test_incident_grouping_by_device_and_scenario(self):
        first = self.predict(0.85)
        same = self.predict(0.85, "event-002")
        other_scenario = self.predict(0.85, "event-003", scenario_id="scenario-2")
        other_device = self.predict(0.85, "event-004", device_id="device-2")
        self.assertEqual(first["incident"]["incident_id"], same["incident"]["incident_id"])
        self.assertNotEqual(first["incident"]["incident_id"], other_scenario["incident"]["incident_id"])
        self.assertNotEqual(first["incident"]["incident_id"], other_device["incident"]["incident_id"])

    def test_closed_incident_not_reused(self):
        first = self.predict(0.85)
        first["incident"]["status"] = "closed"
        next_result = self.predict(0.85, "event-002")
        self.assertEqual(next_result["decision"], "create_incident")
        self.assertNotEqual(first["incident"]["incident_id"], next_result["incident"]["incident_id"])

    def test_registry_reset(self):
        first = self.predict(0.85)
        clear_incident_registry()
        next_result = self.predict(0.85, "event-002")
        self.assertEqual(next_result["decision"], "create_incident")
        self.assertNotEqual(first["incident"]["incident_id"], next_result["incident"]["incident_id"])


if __name__ == "__main__":
    unittest.main()
