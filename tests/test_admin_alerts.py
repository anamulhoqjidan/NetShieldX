"""
Tests for urgent admin alerts (src/notifier.py + database admin_alerts).

Run from the project folder:
    python -m unittest tests/test_admin_alerts.py -v
"""

import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import src.inference_service as service
from src import database, notifier
from src.security_agent import clear_incident_registry


def record(probability, device="device03", event_id="e1", status="predicted"):
    return {"status": status, "device_id": device, "event_id": event_id,
            "prediction": {"malicious_probability": probability},
            "agent": {"incident_id": "INC-1"}}


class TestAssess(unittest.TestCase):
    def setUp(self):
        notifier.reset()

    def test_low_and_medium_risk_never_alert(self):
        for p in [0.0, 0.3, 0.69]:
            self.assertIsNone(notifier.assess(record(p), now=0))

    def test_single_critical_flow_alerts(self):
        alert = notifier.assess(record(0.97), now=0)
        self.assertEqual(alert["trigger"], "critical_score")
        self.assertEqual(alert["device_name"], "Kitchen smart plug")

    def test_burst_of_high_risk_flows_alerts_on_fifth(self):
        results = [notifier.assess(record(0.8, event_id=f"e{i}"), now=i) for i in range(5)]
        self.assertEqual(results[:4], [None] * 4)
        self.assertEqual(results[4]["trigger"], "attack_burst")

    def test_slow_high_risk_flows_do_not_burst(self):
        results = [notifier.assess(record(0.8), now=i * 30) for i in range(6)]   # 1 every 30 s
        self.assertTrue(all(r is None for r in results))

    def test_bursts_are_counted_per_device(self):
        for i in range(4):
            notifier.assess(record(0.8, device="device01"), now=i)
        self.assertIsNone(notifier.assess(record(0.8, device="device03"), now=5))

    def test_blocked_or_rejected_events_are_ignored(self):
        self.assertIsNone(notifier.assess(record(0.99, status="blocked"), now=0))
        self.assertIsNone(notifier.assess(record(0.99, status="rejected"), now=0))


class TestChannels(unittest.TestCase):
    def setUp(self):
        notifier.reset()

    def test_notifications_sent_once_per_device_without_database(self):
        publish = mock.Mock()
        with mock.patch.object(notifier, "desktop_notification") as desktop:
            first = notifier.handle(record(0.97), publish=publish)
            second = notifier.handle(record(0.98), publish=publish)
        self.assertTrue(first["created"])
        self.assertFalse(second["created"])
        self.assertEqual(desktop.call_count, 1)
        topic, payload = publish.call_args[0]
        self.assertEqual(topic, "netshieldx/alerts/device03")
        self.assertEqual(json.loads(payload)["trigger"], "critical_score")

    def test_failing_channel_does_not_crash(self):
        def broken(*args):
            raise OSError("no network")
        with mock.patch.object(notifier, "desktop_notification", broken):
            alert = notifier.handle(record(0.97), publish=broken)
        self.assertIsNotNone(alert)

    def test_phone_skipped_without_topic(self):
        with mock.patch.dict("os.environ", {}, clear=True):
            self.assertFalse(notifier.phone_notification(notifier.assess(record(0.97), now=0)))

    def test_phone_request_format(self):
        sent = {}

        class Response:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *a): return False

        def fake_urlopen(request, timeout, **kwargs):
            sent.update(url=request.full_url, title=request.get_header("Title"),
                        priority=request.get_header("Priority"), body=request.data.decode())
            return Response()

        alert = notifier.assess(record(0.97), now=0)
        with mock.patch("urllib.request.urlopen", fake_urlopen):
            self.assertTrue(notifier.phone_notification(alert, topic="secret-topic"))
        self.assertEqual(sent["url"], "https://ntfy.sh/secret-topic")
        self.assertEqual(sent["priority"], "urgent")
        self.assertIn("Kitchen smart plug", sent["title"])
        self.assertIn("Power off or isolate", sent["body"])

    def test_certificate_checking_stays_on(self):
        context = notifier._ssl_context()
        self.assertEqual(context.verify_mode, notifier.ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)


class TestAlertsWithDatabase(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db = Path(self.temp_dir.name) / "test.db"
        database.initialize_database(self.db)
        notifier.reset()
        clear_incident_registry()
        service._recent.clear()
        patcher = mock.patch.object(notifier, "desktop_notification")
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        clear_incident_registry()
        self.temp_dir.cleanup()

    def handle(self, p):
        return notifier.handle(record(p), db_path=self.db, database=database)

    def test_one_open_alert_per_device_with_occurrence_count(self):
        self.assertTrue(self.handle(0.97)["created"])
        self.assertFalse(self.handle(0.99)["created"])
        alerts = database.get_admin_alerts("new", db_path=self.db)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["occurrences"], 2)
        self.assertEqual(database.get_dashboard_statistics(self.db)["urgent_alerts"], 1)

    def test_power_off_acknowledges_alert(self):
        self.handle(0.97)
        database.control_device("device03", "switch_off", "admin", "urgent", self.db)
        self.assertEqual(database.get_admin_alerts("new", db_path=self.db), [])
        handled = database.get_admin_alerts(db_path=self.db)[0]
        self.assertEqual((handled["status"], handled["acknowledged_by"]), ("acknowledged", "admin"))

    def test_acknowledge_only_then_new_alert_possible(self):
        alert = self.handle(0.97)
        self.assertTrue(database.acknowledge_admin_alert(alert["alert_id"], "admin", db_path=self.db))
        self.assertTrue(self.handle(0.98)["created"])

    def test_contained_device_gets_no_alert(self):
        database.control_device("device03", "isolate", db_path=self.db)
        self.assertIsNone(self.handle(0.99))

    def test_inference_service_raises_alert_end_to_end(self):
        event = {"event_id": "x1", "device_id": "device01", "scenario_id": "s", "timestamp": 1.0,
                 "features": {"id.orig_p": 1, "id.resp_p": 2, "proto": "tcp", "service": None,
                              "duration": None, "orig_bytes": None, "resp_bytes": None,
                              "conn_state": "S0", "orig_pkts": 1, "resp_pkts": 0}}
        rec = service.process_message(event)
        rec["prediction"]["malicious_probability"] = 0.97      # force a critical score
        service.handle_record(rec, use_agent=True, quiet=True, db_path=self.db)
        self.assertTrue(rec["urgent_alert"]["new"])
        self.assertEqual(len(database.get_admin_alerts("new", db_path=self.db)), 1)


if __name__ == "__main__":
    unittest.main()
