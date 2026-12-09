"""
IoT Sentinel - Week 3
Inference service.

Step 1: validate every incoming event BEFORE prediction.
Step 2: predict valid events, log every event, measure speed.
        Can be tested WITHOUT MQTT:
            python -m src.inference_service --offline 500
Step 3: receive events from the MQTT broker (Tanim's traffic replay).
            python -m src.inference_service
        Stop with Ctrl + C; a speed summary is printed.
Step 4: forward every prediction to the security agent
        (decide_action in src/security_agent.py). If the agent module is
        not in the project yet, predictions are still made and logged,
        and forwarding is simply skipped. Turn it off with --no-agent.
Step 5: the agent saves every event, decision, incident and approval
        request to SQLite (src/database.py), which the Streamlit dashboard
        reads. Default file: data/netshieldx.db. Use --db PATH for another
        file, or --no-db to keep decisions in memory only.
Step 6: simulated device control. When an operator isolates or switches
        off a device on the dashboard, its new events are BLOCKED here:
        they are still predicted and logged, but not passed to the agent,
        so no new incidents are opened for a contained device.
Step 7: urgent admin alerts (src/notifier.py). A critical score (>= 0.95)
        or a burst of high-risk flows from one device raises ONE urgent
        alert per device: dashboard banner, Windows notification, MQTT
        message on netshieldx/alerts/<device>, and a phone push
        notification with --phone-topic <ntfy topic>.
        Turn off with --no-alerts, or only the desktop pop-up with
        --no-desktop-alert.

A message is REJECTED (logged, never crashes the service) when:
- it is not valid JSON, or not a JSON object
- event_id or device_id is missing or empty
- "features" is missing or not a dictionary
- one of the 10 model features is missing
- a numeric feature is not a number (text, true/false, ...)
- a numeric value is impossible (negative bytes, port above 65535, ...)
- a categorical feature is not text

A message gets a WARNING (but is still accepted) when:
- a category was never seen in training (e.g. a new protocol);
  the model ignores it safely
- it contains extra fields the model does not use

A value of null / None is allowed: it means "missing" (Zeek's "-"),
and the model handles missing values the same way as in training.
"""

import argparse
import contextlib
import io
import json
import math
import os
import time
from collections import defaultdict, deque
from pathlib import Path

from src.predict import load_model, predict_flow

# The security agent is Tanim's module. Until it is merged into this
# branch, the service runs without it.
try:
    from src.security_agent import decide_action
except ImportError:
    decide_action = None

from src import notifier

# Set by main(); publish is filled in by MQTT mode
ALERT_SETTINGS = {"enabled": True, "desktop": True, "publish": None, "phone_topic": None}

# SQLite storage is Tanim's module (Week 3).
try:
    from src import database as agent_database
except ImportError:
    agent_database = None


LOG_FILE = Path("results/inference_log.jsonl")

# MQTT settings (same broker as traffic_replay.py)
BROKER = "localhost"
PORT = 1883
# "+" matches any device: iot/device01/traffic, iot/device02/traffic, ...
TOPIC = "iot/+/traffic"


# The 10 model features, grouped by type
NUMERIC_RANGES = {
    # feature: (minimum, maximum)   None = no upper limit
    "id.orig_p": (0, 65535),
    "id.resp_p": (0, 65535),
    "duration": (0, None),
    "orig_bytes": (0, None),
    "resp_bytes": (0, None),
    "orig_pkts": (0, None),
    "resp_pkts": (0, None),
}

CATEGORICAL_FEATURES = ["proto", "service", "conn_state"]

FEATURES = list(NUMERIC_RANGES) + CATEGORICAL_FEATURES

# Categories seen in the training data
KNOWN_CATEGORIES = {
    "proto": {"icmp", "tcp", "udp"},
    "service": {"dhcp", "dns", "http", "irc", "ssh", "ssl"},
    "conn_state": {
        "OTH", "REJ", "RSTO", "RSTR", "RSTRH", "S0",
        "S1", "S2", "S3", "SF", "SH", "SHR",
    },
}


def _check_numeric(name, value, errors):
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        errors.append(f"{name} must be a number, got {value!r}")
        return
    if math.isnan(value) or math.isinf(value):
        errors.append(f"{name} must be a finite number, got {value!r}")
        return
    low, high = NUMERIC_RANGES[name]
    if value < low:
        errors.append(f"{name} must be >= {low}, got {value}")
    if high is not None and value > high:
        errors.append(f"{name} must be <= {high}, got {value}")


def _check_categorical(name, value, errors, warnings):
    if value is None:
        return
    if not isinstance(value, str):
        errors.append(f"{name} must be text, got {value!r}")
        return
    if value not in KNOWN_CATEGORIES[name]:
        warnings.append(f"{name}={value!r} was not seen in training (ignored by the model)")


def validate_event(raw_message):
    """
    Check one incoming message.

    raw_message: bytes or str (the MQTT payload), or an already parsed dict.

    Returns a dictionary:
        {
            "valid": True / False,
            "event": the parsed event (or None if JSON was broken),
            "errors": [...],     reasons for rejection
            "warnings": [...],   accepted, but worth logging
        }
    """
    errors = []
    warnings = []

    # 1. Parse JSON
    if isinstance(raw_message, dict):
        event = raw_message
    else:
        try:
            if isinstance(raw_message, bytes):
                raw_message = raw_message.decode("utf-8")
            event = json.loads(raw_message)
        except (UnicodeDecodeError, json.JSONDecodeError, TypeError) as error:
            return {
                "valid": False,
                "event": None,
                "errors": [f"invalid JSON: {error}"],
                "warnings": [],
            }

    if not isinstance(event, dict):
        return {
            "valid": False,
            "event": None,
            "errors": ["message must be a JSON object"],
            "warnings": [],
        }

    # 2. Identity fields
    for key in ["event_id", "device_id"]:
        value = event.get(key)
        if not isinstance(value, str) or not value.strip():
            errors.append(f"{key} is missing or empty")

    # 3. Features dictionary
    features = event.get("features")
    if not isinstance(features, dict):
        errors.append("features is missing or not a dictionary")
        return {"valid": False, "event": event, "errors": errors, "warnings": warnings}

    # 4. Every model feature must be present (its value may be null)
    for name in FEATURES:
        if name not in features:
            errors.append(f"feature {name} is missing")

    # 5. Types and ranges
    for name in NUMERIC_RANGES:
        if name in features:
            _check_numeric(name, features[name], errors)

    for name in CATEGORICAL_FEATURES:
        if name in features:
            _check_categorical(name, features[name], errors, warnings)

    # 6. Extra fields are ignored, but noted
    extra = sorted(set(features) - set(FEATURES))
    if extra:
        warnings.append(f"extra features ignored: {extra}")

    return {
        "valid": not errors,
        "event": event,
        "errors": errors,
        "warnings": warnings,
    }


# ==========================================
# STEP 2: PREDICTION, LOGGING AND SPEED
# ==========================================

def process_message(raw_message):
    """
    Validate one message, then predict it if it is valid.

    Returns one record (also written to the log file):
        event_id, device_id, scenario_id, status ("predicted" / "rejected"),
        errors, warnings, prediction (or None), latency_ms
    """
    start = time.perf_counter()

    check = validate_event(raw_message)
    event = check["event"] or {}

    record = {
        "event_id": event.get("event_id"),
        "device_id": event.get("device_id"),
        "scenario_id": event.get("scenario_id"),
        "timestamp": event.get("timestamp"),
        "status": "rejected",
        "errors": check["errors"],
        "warnings": check["warnings"],
        "prediction": None,
        "latency_ms": None,
    }

    if check["valid"]:
        try:
            record["prediction"] = predict_flow(event)
            record["status"] = "predicted"
        except Exception as error:          # never crash the service
            record["errors"].append(f"prediction failed: {error}")

    record["latency_ms"] = round((time.perf_counter() - start) * 1000, 2)
    return record


# ==========================================
# STEP 4: FORWARD TO THE SECURITY AGENT
# ==========================================

# Last few predictions per device, passed to the agent as recent_events
RECENT_PER_DEVICE = 5
_recent = defaultdict(lambda: deque(maxlen=RECENT_PER_DEVICE))


def forward_to_agent(record, quiet=False, db_path=None):
    """
    Send one processed event to decide_action() and store a short summary
    of the decision in the record. Rejected events are forwarded with
    valid_event=False so the agent can log them too.
    quiet=True hides the agent's own print lines.
    db_path: SQLite file where the agent stores the decision (None = memory only).
    """
    if decide_action is None:
        return

    if record["status"] == "predicted":
        prediction = dict(record["prediction"])
        valid = True
    else:
        prediction = {
            "event_id": record["event_id"],
            "device_id": record["device_id"],
            "scenario_id": record["scenario_id"],
            "predicted_label": None,
            "malicious_probability": None,
        }
        valid = False

    # The original event time is stored with the event in SQLite
    prediction["timestamp"] = record.get("timestamp")

    agent_options = {"recent_events": list(_recent[record["device_id"]]),
                     "valid_event": valid}
    if db_path is not None:
        agent_options["database"] = str(db_path)

    device = record["device_id"]
    output = io.StringIO() if quiet else None
    try:
        with contextlib.redirect_stdout(output) if quiet else contextlib.nullcontext():
            result = decide_action(prediction, **agent_options)
    except Exception as error:              # agent errors never stop the service
        record["agent"] = {"decision": "agent_error", "error": str(error)}
        return

    summary = {
        "decision": result.get("decision"),
        "risk_level": result.get("risk_level"),
    }
    if result.get("incident"):
        summary["incident_id"] = result["incident"].get("incident_id")
    if result.get("approval_request"):
        summary["approval_requested"] = True
    record["agent"] = summary

    if valid:
        _recent[device].append(record["prediction"])


# ==========================================
# STEP 6: SIMULATED DEVICE CONTROL
# ==========================================

BLOCK_REASONS = {
    "isolated": "Device is isolated: traffic blocked",
    "offline": "Device is switched off: traffic dropped",
}


def enforce_device_state(record, db_path=None):
    """
    Check the device's control status (set on the dashboard).
    Returns True if the event may go to the agent. For an isolated or
    switched-off device the record is marked "blocked", stored in SQLite
    as a 'blocked' decision, and False is returned.
    """
    if db_path is None or agent_database is None or record["status"] != "predicted":
        return True

    device_id = record["device_id"]
    status = agent_database.get_device_control_status(device_id, db_path)
    if status not in BLOCK_REASONS:
        return True

    prediction = dict(record["prediction"])
    prediction["timestamp"] = record.get("timestamp")
    reason = BLOCK_REASONS[status]

    agent_database.save_event(prediction, db_path)
    agent_database.save_decision(
        prediction,
        {"decision": "blocked", "risk_level": None, "response": {"reason": reason}},
        db_path,
    )
    agent_database.record_device_activity(
        device_id, prediction["malicious_probability"], prediction["predicted_label"],
        record.get("timestamp"), blocked=True, db_path=db_path,
    )
    record["status"] = "blocked"
    record["blocked_reason"] = reason
    return False


def handle_record(record, use_agent, quiet, db_path):
    """Device check, then agent, then urgent-alert check.
    Used by both offline and MQTT mode."""
    if not use_agent:
        return
    if enforce_device_state(record, db_path):
        forward_to_agent(record, quiet, db_path)
        if ALERT_SETTINGS["enabled"]:
            try:
                notifier.handle(record, db_path=db_path,
                                publish=ALERT_SETTINGS["publish"],
                                desktop=ALERT_SETTINGS["desktop"],
                                database=agent_database,
                                phone_topic=ALERT_SETTINGS["phone_topic"])
            except Exception as error:      # alerts must never stop predictions
                print(f"[ALERT ERROR] {error}")


class ServiceStats:
    """Counts events and measures throughput and latency."""

    def __init__(self):
        self.started = time.perf_counter()
        self.predicted = 0
        self.rejected = 0
        self.blocked = 0
        self.urgent_alerts = 0
        self.with_warnings = 0
        self.latencies = []

    def add(self, record):
        if record["status"] in ("predicted", "blocked"):
            self.predicted += 1
            self.latencies.append(record["latency_ms"])
            if record["status"] == "blocked":
                self.blocked += 1
        else:
            self.rejected += 1
        if record["warnings"]:
            self.with_warnings += 1
        if (record.get("urgent_alert") or {}).get("new"):
            self.urgent_alerts += 1

    def summary(self):
        seconds = time.perf_counter() - self.started
        total = self.predicted + self.rejected
        lat = sorted(self.latencies)
        return {
            "events": total,
            "predicted": self.predicted,
            "rejected": self.rejected,
            "blocked": self.blocked,
            "urgent_alerts": self.urgent_alerts,
            "with_warnings": self.with_warnings,
            "seconds": round(seconds, 2),
            "events_per_second": round(total / seconds, 1) if seconds else None,
            "avg_latency_ms": round(sum(lat) / len(lat), 2) if lat else None,
            "p95_latency_ms": lat[int(0.95 * (len(lat) - 1))] if lat else None,
            "max_latency_ms": lat[-1] if lat else None,
        }


def write_log(record, log_file=LOG_FILE):
    """Append one record as a JSON line (one event per line)."""
    log_file.parent.mkdir(parents=True, exist_ok=True)
    with open(log_file, "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")


def print_record(record):
    if record["status"] == "predicted":
        p = record["prediction"]
        line = (f"[PREDICTED] {record['event_id']} {record['device_id']} "
                f"{p['predicted_label']:<9} p={p['malicious_probability']:.2f} "
                f"({record['latency_ms']} ms)")
        if record["warnings"]:
            line += f"  warnings: {record['warnings']}"
        if record.get("agent"):
            a = record["agent"]
            line += f"  -> agent: {a.get('decision')} ({a.get('risk_level')})"
            if a.get("incident_id"):
                line += f" {a['incident_id']}"
        if record.get("urgent_alert"):
            u = record["urgent_alert"]
            line += f"  🚨 URGENT {u['alert_id']}" + ("" if u["new"] else " (repeat)")
    elif record["status"] == "blocked":
        p = record["prediction"]
        line = (f"[BLOCKED]   {record['event_id']} {record['device_id']} "
                f"{p['predicted_label']:<9} p={p['malicious_probability']:.2f}  "
                f"-> {record['blocked_reason']}")
    else:
        line = f"[REJECTED]  {record['event_id']}  reasons: {record['errors']}"
    print(line)


# ==========================================
# OFFLINE TEST (no MQTT): read events from the test split
# ==========================================

def offline_events(limit):
    """Build events from data/splits/test.csv in the same format as the replay."""
    import pandas as pd

    df = pd.read_csv("data/splits/test.csv").sample(frac=1, random_state=42).head(limit)

    for number, (_, row) in enumerate(df.iterrows(), start=1):
        features = {}
        for name in FEATURES:
            value = row[name]
            if isinstance(value, float) and math.isnan(value):
                value = None
            elif hasattr(value, "item"):
                value = value.item()
            features[name] = value

        yield json.dumps({
            "event_id": f"offline-{number:06d}",
            "device_id": "device01",
            "scenario_id": row["scenario_id"],
            "timestamp": time.time(),
            "features": features,
        }).encode("utf-8")

    # Two broken messages, to show that rejection works
    yield b'{"event_id": "offline-broken-json", '
    yield json.dumps({"event_id": "offline-bad-bytes", "device_id": "device01",
                      "features": {"orig_bytes": -5}}).encode("utf-8")


def run_offline(limit, quiet, use_agent, db_path=None):
    load_model()            # load once before timing starts
    stats = ServiceStats()

    for message in offline_events(limit):
        record = process_message(message)
        handle_record(record, use_agent, quiet, db_path)
        write_log(record)
        stats.add(record)
        if not quiet or record["status"] in ("rejected", "blocked"):
            print_record(record)

    print("\n========== SUMMARY ==========")
    for key, value in stats.summary().items():
        print(f"{key:<18} {value}")
    print("Log file:", LOG_FILE)


# ==========================================
# STEP 3: MQTT SUBSCRIBER
# ==========================================

def run_mqtt(broker, port, topic, quiet, use_agent, db_path=None):
    # Imported here so the offline mode and the tests do not need paho-mqtt
    import paho.mqtt.client as mqtt

    load_model()            # load once, before the first event arrives
    stats = ServiceStats()

    def on_connect(client, userdata, flags, reason_code, properties):
        if reason_code.is_failure:
            print(f"MQTT connection failed: {reason_code}")
            return
        # Subscribing here means we subscribe again after a reconnect
        client.subscribe(topic, qos=1)
        print(f"Connected to {broker}:{port}, listening on '{topic}'")
        print(_agent_status(use_agent))
        print(_database_status(use_agent, db_path))
        print(_alert_status(use_agent))
        print("Waiting for events... (Ctrl + C to stop)\n")

    def on_message(client, userdata, message):
        # Any error here is caught, so one bad event never stops the service
        try:
            record = process_message(message.payload)
            record["topic"] = message.topic
            handle_record(record, use_agent, quiet, db_path)
        except Exception as error:
            record = {
                "event_id": None, "device_id": None, "scenario_id": None,
                "status": "rejected", "errors": [f"unexpected error: {error}"],
                "warnings": [], "prediction": None, "latency_ms": None,
                "topic": message.topic,
            }
        write_log(record)
        stats.add(record)
        if not quiet or record["status"] in ("rejected", "blocked"):
            print_record(record)

    client = mqtt.Client(
        callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
        # Unique name per running copy: the broker allows only one
        # connection per client_id and would keep kicking out duplicates.
        client_id=f"iot_sentinel_inference_{os.getpid()}",
    )
    client.on_connect = on_connect
    client.on_message = on_message
    ALERT_SETTINGS["publish"] = lambda alert_topic, payload: client.publish(
        alert_topic, payload, qos=1)

    try:
        client.connect(broker, port, 60)
    except OSError as error:
        print(f"Could not connect to MQTT broker at {broker}:{port}: {error}")
        print("Is Mosquitto running?  (PowerShell: Get-Service mosquitto)")
        return

    try:
        client.loop_forever()
    except KeyboardInterrupt:
        print("\nStopping...")
    finally:
        client.disconnect()
        print("\n========== SUMMARY ==========")
        for key, value in stats.summary().items():
            print(f"{key:<18} {value}")
        print("Log file:", LOG_FILE)


def _alert_status(use_agent):
    if not use_agent or decide_action is None or not ALERT_SETTINGS["enabled"]:
        return "Urgent alerts: off"
    channels = ["dashboard", "MQTT netshieldx/alerts/<device>"]
    if ALERT_SETTINGS["desktop"]:
        channels.append("desktop pop-up")
    if ALERT_SETTINGS["phone_topic"] or os.environ.get(notifier.PHONE_TOPIC_ENV):
        channels.append("phone (ntfy)")
    return "Urgent alerts: on (" + ", ".join(channels) + ")"


def _agent_status(use_agent):
    if not use_agent:
        return "Security agent: off (--no-agent)"
    if decide_action is None:
        return "Security agent: not available yet (src/security_agent.py missing)"
    return "Security agent: on (decide_action)"


def _database_status(use_agent, db_path):
    if not use_agent or decide_action is None:
        return "Database: not used"
    if db_path is None:
        return "Database: off (decisions kept in memory only)"
    return f"Database: {db_path} (open the dashboard to see decisions)"


def _prepare_database(use_agent, no_db, db_option):
    """Return the SQLite path to use, creating the tables if needed."""
    if not use_agent or no_db or agent_database is None or decide_action is None:
        return None
    db_path = db_option or agent_database.DEFAULT_DB_PATH
    agent_database.initialize_database(db_path)
    return db_path


def main():
    parser = argparse.ArgumentParser(description="IoT Sentinel inference service")
    parser.add_argument("--offline", type=int, metavar="N",
                        help="test without MQTT using N events from the test split")
    parser.add_argument("--quiet", action="store_true",
                        help="only print rejected events and the summary")
    parser.add_argument("--broker", default=BROKER)
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--topic", default=TOPIC)
    parser.add_argument("--no-agent", action="store_true",
                        help="only predict; do not forward to the security agent")
    parser.add_argument("--db", default=None,
                        help="SQLite file for agent decisions (default: data/netshieldx.db)")
    parser.add_argument("--no-db", action="store_true",
                        help="do not save agent decisions to SQLite")
    parser.add_argument("--no-alerts", action="store_true",
                        help="do not raise urgent admin alerts")
    parser.add_argument("--no-desktop-alert", action="store_true",
                        help="raise urgent alerts, but without the Windows pop-up")
    parser.add_argument("--phone-topic", default=None,
                        help="ntfy topic for phone push notifications")
    args = parser.parse_args()
    ALERT_SETTINGS["enabled"] = not args.no_alerts
    ALERT_SETTINGS["desktop"] = not args.no_desktop_alert
    ALERT_SETTINGS["phone_topic"] = args.phone_topic
    use_agent = not args.no_agent
    db_path = _prepare_database(use_agent, args.no_db, args.db)

    if args.offline:
        print(_agent_status(use_agent))
        print(_database_status(use_agent, db_path))
        print(_alert_status(use_agent))
        run_offline(args.offline, args.quiet, use_agent, db_path)
    else:
        run_mqtt(args.broker, args.port, args.topic, args.quiet, use_agent, db_path)


if __name__ == "__main__":
    main()
