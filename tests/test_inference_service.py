"""
IoT Sentinel - Week 3
Tests for event validation and prediction in inference_service.py.

Run from the project folder:
    python -m unittest tests/test_inference_service.py -v
"""

import copy
import json
import unittest

from src.inference_service import ServiceStats, process_message, validate_event


# A real benign row from the TEST captures, in the replay's message format
GOOD_EVENT = {
    "event_id": "evt-000001",
    "device_id": "device01",
    "scenario_id": "CTU-Honeypot-Capture-4-1",
    "timestamp": 1795356362.26,
    "features": {
        "id.orig_p": 58687, "id.resp_p": 123, "proto": "udp",
        "service": None, "duration": 0.114184,
        "orig_bytes": 48.0, "resp_bytes": 48.0,
        "conn_state": "SF", "orig_pkts": 1, "resp_pkts": 1,
    },
}


def changed(**feature_changes):
    """Copy of GOOD_EVENT with some features changed."""
    event = copy.deepcopy(GOOD_EVENT)
    event["features"].update(feature_changes)
    return event


class TestValidEvents(unittest.TestCase):

    def test_good_event_as_json_bytes(self):
        result = validate_event(json.dumps(GOOD_EVENT).encode("utf-8"))
        self.assertTrue(result["valid"])
        self.assertEqual(result["errors"], [])

    def test_good_event_as_dict(self):
        self.assertTrue(validate_event(GOOD_EVENT)["valid"])

    def test_null_values_are_allowed(self):
        result = validate_event(changed(duration=None, orig_bytes=None, service=None))
        self.assertTrue(result["valid"])

    def test_unknown_category_is_warning_not_error(self):
        result = validate_event(changed(proto="sctp"))
        self.assertTrue(result["valid"])
        self.assertEqual(len(result["warnings"]), 1)

    def test_extra_feature_is_warning_not_error(self):
        result = validate_event(changed(src_ip="192.168.1.5"))
        self.assertTrue(result["valid"])
        self.assertEqual(len(result["warnings"]), 1)


class TestRejectedEvents(unittest.TestCase):

    def assertRejected(self, message):
        result = validate_event(message)
        self.assertFalse(result["valid"])
        self.assertGreater(len(result["errors"]), 0)
        return result

    def test_broken_json(self):
        result = self.assertRejected(b'{"event_id": "evt-1", ')
        self.assertIsNone(result["event"])

    def test_json_that_is_not_an_object(self):
        self.assertRejected(b"[1, 2, 3]")

    def test_missing_event_id(self):
        event = copy.deepcopy(GOOD_EVENT)
        del event["event_id"]
        self.assertRejected(event)

    def test_empty_device_id(self):
        event = copy.deepcopy(GOOD_EVENT)
        event["device_id"] = "  "
        self.assertRejected(event)

    def test_missing_features(self):
        event = copy.deepcopy(GOOD_EVENT)
        del event["features"]
        self.assertRejected(event)

    def test_missing_one_feature(self):
        event = copy.deepcopy(GOOD_EVENT)
        del event["features"]["conn_state"]
        self.assertRejected(event)

    def test_number_as_text(self):
        self.assertRejected(changed(orig_bytes="48"))

    def test_boolean_is_not_a_number(self):
        self.assertRejected(changed(orig_pkts=True))

    def test_negative_bytes(self):
        self.assertRejected(changed(resp_bytes=-10))

    def test_port_too_large(self):
        self.assertRejected(changed(**{"id.resp_p": 70000}))

    def test_category_not_text(self):
        self.assertRejected(changed(proto=6))


class TestProcessMessage(unittest.TestCase):

    def test_valid_message_is_predicted(self):
        record = process_message(json.dumps(GOOD_EVENT).encode("utf-8"))
        self.assertEqual(record["status"], "predicted")
        self.assertEqual(record["prediction"]["event_id"], "evt-000001")
        self.assertIn(record["prediction"]["predicted_label"], ["benign", "malicious"])
        self.assertIsNotNone(record["latency_ms"])

    def test_broken_message_is_rejected_without_crash(self):
        record = process_message(b"not json at all")
        self.assertEqual(record["status"], "rejected")
        self.assertIsNone(record["prediction"])
        self.assertGreater(len(record["errors"]), 0)

    def test_stats_count_both_kinds(self):
        stats = ServiceStats()
        stats.add(process_message(GOOD_EVENT))
        stats.add(process_message(b"{"))
        summary = stats.summary()
        self.assertEqual(summary["predicted"], 1)
        self.assertEqual(summary["rejected"], 1)


if __name__ == "__main__":
    unittest.main()
