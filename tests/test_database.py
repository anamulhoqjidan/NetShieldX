import sqlite3
import tempfile
import unittest
from pathlib import Path

from src import database
from src.security_agent import clear_incident_registry, decide_action


class TestDatabase(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test.db"
        database.initialize_database(self.db_path)

    def tearDown(self):
        self.temp_dir.cleanup()
        clear_incident_registry()

    def test_initialization_creates_four_tables_and_foreign_keys(self):
        with database.connect(self.db_path) as connection:
            tables = {row[0] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertTrue({"events", "decisions", "incidents", "approval_requests"}.issubset(tables))
            self.assertEqual(connection.execute("PRAGMA foreign_keys").fetchone()[0], 1)

    def test_events_decisions_and_dashboard_statistics(self):
        event = {"event_id": "evt-1", "device_id": "d1", "scenario_id": "s1", "timestamp": 1000}
        self.assertEqual(database.save_event(event, self.db_path), "evt-1")
        database.save_event(event, self.db_path)
        prediction = {**event, "predicted_label": "benign", "malicious_probability": 0.1}
        result = {"decision": "monitor", "risk_level": "low"}
        database.save_decision(prediction, result, self.db_path)
        self.assertEqual(len(database.get_recent_events(db_path=self.db_path)), 1)
        self.assertEqual(database.get_recent_events(db_path=self.db_path)[0]["timestamp"],
                         "1970-01-01T00:16:40+00:00")
        stats = database.get_dashboard_statistics(self.db_path)
        self.assertEqual((stats["total_events"], stats["benign_predictions"]), (1, 1))

    def test_incident_approval_create_update_approve_and_reject(self):
        incident = {"incident_id": "INC-1", "device_id": "d1", "scenario_id": "s1",
            "status": "open", "severity": "high", "created_at": database.timestamp_now(),
            "updated_at": database.timestamp_now(), "evidence": [], "high_risk_event_count": 1}
        database.save_incident(incident, self.db_path)
        second_incident = {**incident, "incident_id": "INC-2", "device_id": "d2"}
        database.save_incident(second_incident, self.db_path)
        incident["evidence"].append({"event_id": "evt-2"})
        incident["updated_at"] = database.timestamp_now()
        database.save_incident(incident, self.db_path)
        self.assertEqual(database.get_incidents(self.db_path)[0]["event_count"], 2)
        for rid, status, incident_id in (("APR-1", "approved", "INC-1"), ("APR-2", "rejected", "INC-2")):
            database.save_approval_request({"request_id": rid, "incident_id": incident_id,
                "status": "pending_approval", "requested_at": database.timestamp_now()}, self.db_path)
            self.assertTrue(database.update_approval_status(rid, status, "reviewed", self.db_path))
            self.assertFalse(database.update_approval_status(rid, status, db_path=self.db_path))
        database.save_approval_request({"request_id": "APR-DUP", "incident_id": "INC-1",
            "status": "pending_approval", "requested_at": database.timestamp_now()}, self.db_path)
        self.assertEqual(len(database.get_approval_requests(self.db_path)), 2)
        self.assertEqual(database.get_pending_approval_requests(self.db_path), [])

    def test_foreign_key_rejects_orphan_approval(self):
        with self.assertRaises(sqlite3.IntegrityError):
            database.save_approval_request({"request_id": "APR-X", "incident_id": "missing"}, self.db_path)

    def test_agent_database_integration_and_duplicate_approval_suppression(self):
        clear_incident_registry()
        first = {"event_id": "a", "device_id": "d", "scenario_id": "s",
                 "predicted_label": "malicious", "malicious_probability": .85}
        second = {**first, "event_id": "b", "malicious_probability": .88}
        third = {**first, "event_id": "c", "malicious_probability": .9}
        self.assertIsNone(decide_action(first, database=self.db_path)["approval_request"])
        approval = decide_action(second, database=self.db_path)["approval_request"]
        self.assertIsNotNone(approval)
        self.assertIsNone(decide_action(third, database=self.db_path)["approval_request"])
        self.assertEqual(database.get_dashboard_statistics(self.db_path)["total_events"], 3)
        self.assertEqual(len(database.get_pending_approval_requests(self.db_path)), 1)


if __name__ == "__main__":
    unittest.main()
