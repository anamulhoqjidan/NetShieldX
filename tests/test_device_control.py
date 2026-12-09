"""
Tests for simulated device inventory, operator controls, approval-driven
isolation and traffic blocking in the inference service.

Run from the project folder:
    python -m unittest tests/test_device_control.py -v
"""

import copy
import tempfile
import unittest
from pathlib import Path

import src.inference_service as service
from src import database
from src.security_agent import clear_incident_registry, decide_action


EVENT = {
    "event_id": "evt-1", "device_id": "device01",
    "scenario_id": "CTU-IoT-Malware-Capture-34-1", "timestamp": 1795356362.26,
    "features": {
        "id.orig_p": 48986, "id.resp_p": 6667, "proto": "tcp", "service": None,
        "duration": 3.107733, "orig_bytes": 0.0, "resp_bytes": 0.0,
        "conn_state": "S0", "orig_pkts": 3, "resp_pkts": 0,
    },
}


def high(event_id, device="device01", p=0.85):
    return {"event_id": event_id, "device_id": device, "scenario_id": "s",
            "predicted_label": "malicious", "malicious_probability": p}


class DeviceTestCase(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db = Path(self.temp_dir.name) / "test.db"
        database.initialize_database(self.db)
        clear_incident_registry()
        service._recent.clear()

    def tearDown(self):
        clear_incident_registry()
        self.temp_dir.cleanup()


class TestDeviceInventory(DeviceTestCase):

    def test_tables_exist(self):
        with database.connect(self.db) as connection:
            tables = {row[0] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertTrue({"devices", "device_actions"}.issubset(tables))

    def test_agent_decisions_update_device(self):
        decide_action(high("a"), database=self.db)
        decide_action({**high("b"), "predicted_label": "benign", "malicious_probability": 0.1},
                      database=self.db)
        device = database.get_devices(self.db)[0]
        self.assertEqual(device["name"], "Living room camera")
        self.assertEqual((device["event_count"], device["malicious_count"]), (2, 1))
        self.assertEqual(device["last_probability"], 0.1)
        self.assertEqual(device["condition"], "under_incident")   # incident still open

    def test_conditions(self):
        decide_action({**high("a"), "predicted_label": "benign", "malicious_probability": 0.05},
                      database=self.db)
        self.assertEqual(database.get_devices(self.db)[0]["condition"], "healthy")
        decide_action({**high("b"), "malicious_probability": 0.4}, database=self.db)
        self.assertEqual(database.get_devices(self.db)[0]["condition"], "suspicious")
        database.control_device("device01", "isolate", db_path=self.db)
        self.assertEqual(database.get_devices(self.db)[0]["condition"], "isolated")
        database.control_device("device01", "switch_off", db_path=self.db)
        self.assertEqual(database.get_devices(self.db)[0]["condition"], "offline")


class TestDeviceControl(DeviceTestCase):

    def test_valid_transitions_and_audit_log(self):
        steps = [("isolate", "isolated"), ("release", "online"), ("switch_off", "offline"),
                 ("power_on", "online")]
        for action, expected in steps:
            self.assertEqual(database.control_device("device02", action, "alice", "test", self.db),
                             expected)
        log = database.get_device_actions(db_path=self.db)
        self.assertEqual(len(log), 4)
        self.assertEqual(log[0]["action"], "power_on")
        self.assertEqual(log[0]["operator"], "alice")

    def test_invalid_transitions_are_refused(self):
        with self.assertRaises(ValueError):
            database.control_device("device02", "release", db_path=self.db)   # not isolated
        with self.assertRaises(ValueError):
            database.control_device("device02", "power_on", db_path=self.db)  # not offline
        with self.assertRaises(ValueError):
            database.control_device("device02", "format_disk", db_path=self.db)
        self.assertEqual(database.get_device_actions(db_path=self.db), [])

    def test_approval_isolates_device(self):
        decide_action(high("a"), database=self.db)
        decide_action(high("b"), database=self.db)                # second high -> approval
        request = database.get_pending_approval_requests(self.db)[0]
        self.assertTrue(database.review_approval_request(request["request_id"], "approved",
                                                         "alice", db_path=self.db))
        self.assertEqual(database.get_device_control_status("device01", self.db), "isolated")
        self.assertEqual(database.get_device_actions(db_path=self.db)[0]["action"], "isolate")

    def test_rejected_approval_keeps_device_online(self):
        decide_action(high("a"), database=self.db)
        decide_action(high("b"), database=self.db)
        request = database.get_pending_approval_requests(self.db)[0]
        database.review_approval_request(request["request_id"], "rejected", db_path=self.db)
        self.assertEqual(database.get_device_control_status("device01", self.db), "online")

    def test_false_alarm_closes_incident_and_agent_does_not_reopen_it(self):
        decide_action(high("a"), database=self.db)
        decide_action(high("b"), database=self.db)
        first_incident = database.get_incidents(self.db)[0]["incident_id"]
        database.control_device("device01", "mark_false_alarm", db_path=self.db)
        self.assertEqual(database.get_incident_status(first_incident, self.db), "closed")
        self.assertEqual(database.get_pending_approval_requests(self.db), [])

        result = decide_action(high("c"), database=self.db)    # agent still has it in memory
        self.assertEqual(result["decision"], "create_incident")
        self.assertNotEqual(result["incident"]["incident_id"], first_incident)
        self.assertEqual(database.get_incident_status(first_incident, self.db), "closed")


class TestTrafficBlocking(DeviceTestCase):

    def run_event(self, event_id):
        event = copy.deepcopy(EVENT)
        event["event_id"] = event_id
        record = service.process_message(event)
        service.handle_record(record, use_agent=True, quiet=True, db_path=self.db)
        return record

    def test_online_device_goes_to_agent(self):
        record = self.run_event("e1")
        self.assertEqual(record["status"], "predicted")
        self.assertIn("agent", record)

    def test_isolated_device_is_blocked(self):
        database.control_device("device01", "isolate", db_path=self.db)
        record = self.run_event("e1")
        self.assertEqual(record["status"], "blocked")
        self.assertNotIn("agent", record)                      # agent not called
        self.assertEqual(database.get_incidents(self.db), [])   # no new incident
        stats = database.get_dashboard_statistics(self.db)
        self.assertEqual(stats["blocked_events"], 1)
        self.assertEqual(database.get_devices(self.db)[0]["blocked_count"], 1)

    def test_switched_off_device_is_blocked(self):
        database.control_device("device01", "switch_off", db_path=self.db)
        record = self.run_event("e1")
        self.assertEqual(record["status"], "blocked")
        self.assertIn("switched off", record["blocked_reason"])

    def test_released_device_goes_to_agent_again(self):
        database.control_device("device01", "isolate", db_path=self.db)
        self.run_event("e1")
        database.control_device("device01", "release", db_path=self.db)
        self.assertEqual(self.run_event("e2")["status"], "predicted")

    def test_no_database_means_no_blocking(self):
        record = service.process_message(copy.deepcopy(EVENT))
        self.assertTrue(service.enforce_device_state(record, db_path=None))

    def test_blocked_events_count_in_stats(self):
        database.control_device("device01", "isolate", db_path=self.db)
        stats = service.ServiceStats()
        stats.add(self.run_event("e1"))
        summary = stats.summary()
        self.assertEqual((summary["predicted"], summary["blocked"]), (1, 1))


if __name__ == "__main__":
    unittest.main()
