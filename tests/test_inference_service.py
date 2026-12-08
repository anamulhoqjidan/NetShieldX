"""
IoT Sentinel - Week 3
Tests for event validation and prediction in inference_service.py.

Run from the project folder:
    python -m unittest tests/test_inference_service.py -v
"""

import copy
import json
import unittest
from unittest import mock

import src.inference_service as service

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


class TestAgentForwarding(unittest.TestCase):
    """Uses a fake decide_action, so these tests do not need Tanim's module."""

    def setUp(self):
        service._recent.clear()
        self.calls = []
        self.databases = []

        def fake_decide_action(prediction, recent_events=None,
                               open_incident=None, valid_event=True, database=None):
            self.calls.append((prediction, list(recent_events), valid_event))
            self.databases.append(database)
            return {"decision": "monitor", "risk_level": "low"}

        patcher = mock.patch.object(service, "decide_action", fake_decide_action)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_prediction_is_forwarded(self):
        record = process_message(GOOD_EVENT)
        service.forward_to_agent(record, quiet=True)
        prediction, recent, valid = self.calls[0]
        self.assertTrue(valid)
        self.assertEqual(prediction["event_id"], "evt-000001")
        self.assertEqual(record["agent"]["decision"], "monitor")

    def test_rejected_event_is_forwarded_as_invalid(self):
        bad = copy.deepcopy(GOOD_EVENT)
        bad["features"]["orig_bytes"] = -1
        record = process_message(bad)
        service.forward_to_agent(record, quiet=True)
        self.assertFalse(self.calls[0][2])

    def test_recent_events_grow_per_device(self):
        for _ in range(3):
            service.forward_to_agent(process_message(GOOD_EVENT), quiet=True)
        self.assertEqual(len(self.calls[2][1]), 2)   # two earlier predictions

    def test_agent_error_does_not_crash(self):
        with mock.patch.object(service, "decide_action", side_effect=RuntimeError("boom")):
            record = process_message(GOOD_EVENT)
            service.forward_to_agent(record, quiet=True)
        self.assertEqual(record["agent"]["decision"], "agent_error")

    def test_database_path_is_passed_to_agent(self):
        service.forward_to_agent(process_message(GOOD_EVENT), quiet=True, db_path="test.db")
        self.assertEqual(self.databases, ["test.db"])

    def test_no_database_means_memory_only(self):
        service.forward_to_agent(process_message(GOOD_EVENT), quiet=True)
        self.assertEqual(self.databases, [None])

    def test_event_timestamp_reaches_agent(self):
        service.forward_to_agent(process_message(GOOD_EVENT), quiet=True)
        self.assertEqual(self.calls[0][0]["timestamp"], GOOD_EVENT["timestamp"])

    def test_no_agent_module_means_no_forwarding(self):
        with mock.patch.object(service, "decide_action", None):
            record = process_message(GOOD_EVENT)
            service.forward_to_agent(record)
        self.assertNotIn("agent", record)


if __name__ == "__main__":
    unittest.main()
