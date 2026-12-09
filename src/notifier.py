"""
NetShieldX - urgent admin alerts.

Decides when activity is so risky that an administrator must act now
(power off or isolate the device), and notifies the administrator.

Urgent = one of:
  - CRITICAL score: a flow with malicious probability >= 0.95
  - ATTACK BURST:   >= 5 high-risk flows from the same device within 60 s

Only ONE unacknowledged alert exists per device. Repeated triggers increase
its occurrence count instead of sending new notifications. The alert is
acknowledged when the admin isolates or powers off the device (or clicks
Acknowledge) on the dashboard.

The system never powers off a device by itself: the alert RECOMMENDS the
action and the administrator decides.

Notification channels (each one is best-effort and can never stop the service):
  1. Windows desktop notification (PowerShell, no extra packages)
  2. MQTT message on netshieldx/alerts/<device_id> (local broker)
  3. Phone push notification through ntfy (free app, no account):
     install "ntfy" on the phone, subscribe to a secret topic name, and
     start the service with --phone-topic <name>
     (or set the environment variable NETSHIELDX_NTFY_TOPIC)
  4. SQLite admin_alerts table -> red banner on the dashboard
  5. Console line in the inference service

Test all channels before a demo:
    python -m src.notifier --test --phone-topic <name>
"""

import argparse
import json
import os
import platform
import ssl
import subprocess
import threading
import time
import urllib.request
from collections import defaultdict, deque

CRITICAL_PROBABILITY = 0.95
HIGH_PROBABILITY = 0.70
BURST_COUNT = 5
BURST_WINDOW_SECONDS = 60

ALERT_TOPIC = "netshieldx/alerts/{device_id}"
PHONE_TOPIC_ENV = "NETSHIELDX_NTFY_TOPIC"
PHONE_SERVER_ENV = "NETSHIELDX_NTFY_SERVER"
DEFAULT_PHONE_SERVER = "https://ntfy.sh"
RECOMMENDED_ACTION = "Power off or isolate the device immediately"

DEVICE_NAMES = {
    "device01": "Living room camera",
    "device02": "Smart thermostat",
    "device03": "Kitchen smart plug",
    "device04": "Front door bell",
    "device05": "Home hub",
}

# High-risk event times per device, for burst detection
_high_risk_times = defaultdict(lambda: deque(maxlen=50))
# Devices already alerted when running without a database
_alerted_without_db = set()


def reset():
    """Forget burst history and alerted devices (used by tests)."""
    _high_risk_times.clear()
    _alerted_without_db.clear()


# ==========================================
# 1. WHEN IS IT URGENT?
# ==========================================

def assess(record, now=None):
    """
    Look at one processed event (after the agent).
    Returns an alert dict if the situation is urgent, otherwise None.
    """
    if record.get("status") != "predicted" or not record.get("prediction"):
        return None

    prediction = record["prediction"]
    probability = prediction.get("malicious_probability")
    device_id = record.get("device_id")
    if not isinstance(probability, (int, float)) or not device_id:
        return None

    now = time.monotonic() if now is None else now
    name = DEVICE_NAMES.get(device_id, device_id)
    base = {
        "device_id": device_id,
        "device_name": name,
        "event_id": record.get("event_id"),
        "incident_id": (record.get("agent") or {}).get("incident_id"),
        "malicious_probability": probability,
        "recommended_action": RECOMMENDED_ACTION,
    }

    if probability >= HIGH_PROBABILITY:
        times = _high_risk_times[device_id]
        times.append(now)
        while times and now - times[0] > BURST_WINDOW_SECONDS:
            times.popleft()
    else:
        return None

    if probability >= CRITICAL_PROBABILITY:
        return {**base, "level": "critical", "trigger": "critical_score",
                "reason": f"Critical malicious probability {probability:.2f} on {name}"}

    if len(_high_risk_times[device_id]) >= BURST_COUNT:
        count = len(_high_risk_times[device_id])
        return {**base, "level": "critical", "trigger": "attack_burst",
                "reason": f"{count} high-risk flows from {name} within "
                          f"{BURST_WINDOW_SECONDS} seconds"}
    return None


# ==========================================
# 2. NOTIFICATION CHANNELS
# ==========================================

def _message(alert):
    return (f"URGENT: {alert['reason']}. "
            f"Recommended: {alert['recommended_action']}. "
            f"Open the NetShieldX dashboard to act.")


def desktop_notification(alert):
    """Windows balloon/toast notification. Does nothing on other systems."""
    if platform.system() != "Windows":
        return False
    title = f"NetShieldX urgent alert: {alert['device_name']}".replace("'", "''")
    text = _message(alert).replace("'", "''")[:250]
    script = (
        "Add-Type -AssemblyName System.Windows.Forms; Add-Type -AssemblyName System.Drawing; "
        "$n = New-Object System.Windows.Forms.NotifyIcon; "
        "$n.Icon = [System.Drawing.SystemIcons]::Warning; "
        "$n.BalloonTipIcon = 'Error'; "
        f"$n.BalloonTipTitle = '{title}'; $n.BalloonTipText = '{text}'; "
        "$n.Visible = $true; $n.ShowBalloonTip(15000); Start-Sleep -Seconds 15; $n.Dispose()"
    )
    subprocess.Popen(
        ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", script],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    return True


def _ssl_context():
    """
    Certificate check for HTTPS. Uses the up-to-date 'certifi' certificate
    list when installed, because the list built into some Windows Python
    installations is outdated ("certificate has expired" errors).
    Certificate checking is never switched off.
    """
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        return ssl.create_default_context()


def phone_notification(alert, topic=None, server=None, timeout=5):
    """
    Push notification to a phone through ntfy (https://ntfy.sh).
    The topic name works like a password: anyone who knows it can read the
    alerts, so use a long random name. Alerts contain no personal data.
    """
    topic = topic or os.environ.get(PHONE_TOPIC_ENV)
    if not topic:
        return False
    server = (server or os.environ.get(PHONE_SERVER_ENV) or DEFAULT_PHONE_SERVER).rstrip("/")
    body = (f"{alert['reason']}\n"
            f"Recommended: {alert['recommended_action']}\n"
            f"Probability {alert['malicious_probability']:.2f}"
            + (f" | {alert['incident_id']}" if alert.get("incident_id") else "")).encode("utf-8")
    request = urllib.request.Request(
        f"{server}/{topic}", data=body, method="POST",
        headers={
            "Title": f"NetShieldX URGENT: {alert['device_name']}",
            "Priority": "urgent",
            "Tags": "rotating_light,warning",
        })
    with urllib.request.urlopen(request, timeout=timeout, context=_ssl_context()) as response:
        return 200 <= response.status < 300


def mqtt_notification(alert, publish):
    """Publish the alert as JSON; publish(topic, payload) is the service's MQTT client."""
    if publish is None:
        return False
    publish(ALERT_TOPIC.format(device_id=alert["device_id"]),
            json.dumps({k: v for k, v in alert.items()}))
    return True


def _safe(channel, *args):
    try:
        return channel(*args)
    except Exception as error:          # a failing channel never stops the service
        print(f"[ALERT CHANNEL FAILED] {channel.__name__}: {error}")
        return False


# ==========================================
# 3. ENTRY POINT USED BY THE INFERENCE SERVICE
# ==========================================

def handle(record, db_path=None, publish=None, desktop=True, database=None, phone_topic=None):
    """
    Check one processed event. If urgent, store the alert and notify the admin
    (only the first time for each device until it is acknowledged).
    Returns the alert dict (with "created") or None.
    """
    alert = assess(record)
    if alert is None:
        return None

    if database is not None and db_path is not None:
        if database.get_device_control_status(alert["device_id"], db_path) != "online":
            return None
        alert_id, created = database.save_admin_alert(alert, db_path)
    else:
        alert_id = f"ALR-{alert['device_id']}"
        created = alert["device_id"] not in _alerted_without_db
        _alerted_without_db.add(alert["device_id"])
    alert["alert_id"] = alert_id
    alert["created"] = created

    record["urgent_alert"] = {"alert_id": alert_id, "new": created,
                              "trigger": alert["trigger"]}
    if not created:
        return alert

    print(f"\n🚨🚨 [URGENT ALERT {alert_id}] {alert['reason']} -> "
          f"{alert['recommended_action']} 🚨🚨\n")
    _safe(mqtt_notification, alert, publish)
    if desktop:
        _safe(desktop_notification, alert)
    # Phone push in the background so a slow network never delays predictions
    if phone_topic or os.environ.get(PHONE_TOPIC_ENV):
        threading.Thread(target=_safe, args=(phone_notification, alert, phone_topic),
                         daemon=True).start()
    return alert


# ==========================================
# 4. TEST ALL CHANNELS:  python -m src.notifier --test --phone-topic <name>
# ==========================================

def send_test(phone_topic=None, broker="localhost", port=1883):
    alert = {
        "alert_id": "ALR-TEST", "device_id": "device01", "device_name": "Living room camera",
        "level": "critical", "trigger": "test",
        "reason": "TEST alert from NetShieldX (no real attack)",
        "recommended_action": RECOMMENDED_ACTION, "malicious_probability": 0.99,
        "incident_id": None, "event_id": "test",
    }
    print("Sending a test alert on every channel...\n")

    print("1. Desktop pop-up:  ", "sent" if _safe(desktop_notification, alert)
          else "skipped (only on Windows)")

    try:
        import paho.mqtt.client as mqtt
        client = mqtt.Client(callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
                             client_id=f"netshieldx_alert_test_{os.getpid()}")
        client.connect(broker, port, 10)
        client.loop_start()
        client.publish(ALERT_TOPIC.format(device_id="device01"), json.dumps(alert),
                       qos=1).wait_for_publish(timeout=5)
        client.loop_stop()
        client.disconnect()
        print("2. MQTT message:    sent to", ALERT_TOPIC.format(device_id="device01"))
    except Exception as error:
        print(f"2. MQTT message:    FAILED ({error}). Is the broker running?")

    topic = phone_topic or os.environ.get(PHONE_TOPIC_ENV)
    if not topic:
        print("3. Phone (ntfy):    skipped (no --phone-topic given)")
    else:
        ok = _safe(phone_notification, alert, topic)
        print(f"3. Phone (ntfy):    {'sent' if ok else 'FAILED'} to topic '{topic}'")


def main():
    parser = argparse.ArgumentParser(description="NetShieldX urgent alerts")
    parser.add_argument("--test", action="store_true", help="send a test alert on all channels")
    parser.add_argument("--phone-topic", default=None, help="ntfy topic name used on the phone")
    parser.add_argument("--broker", default="localhost")
    parser.add_argument("--port", type=int, default=1883)
    args = parser.parse_args()
    if args.test:
        send_test(args.phone_topic, args.broker, args.port)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
