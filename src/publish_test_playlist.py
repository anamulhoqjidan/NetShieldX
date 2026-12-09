"""
IoT Sentinel - Week 3
Test playlist: publish benign AND malicious flows from the held-out TEST
captures (never used for training), then compare the inference service's
predictions with the true labels.

1) Start the broker and the inference service:
       python -m src.inference_service
2) In another terminal, publish the playlist:
       python -m src.publish_test_playlist
3) Stop the inference service (Ctrl + C), then compare:
       python -m src.publish_test_playlist --compare

The true labels are NOT sent over MQTT. They are saved separately in
results/test_playlist_truth.csv and only used by --compare.

By default the flows are spread over five simulated devices: two infected
devices receive the malicious flows (and some benign ones), three clean
devices receive only benign flows. Use --device NAME to send everything
as one device.
"""

import argparse
import json
import math
import time
from pathlib import Path

import pandas as pd

TEST_FILE = Path("data/splits/test.csv")
TRUTH_FILE = Path("results/test_playlist_truth.csv")
LOG_FILE = Path("results/inference_log.jsonl")
REPORT_FILE = Path("results/test_playlist_report.json")

# Simulated home network (names are shown on the dashboard)
INFECTED_DEVICES = ["device01", "device03"]
CLEAN_DEVICES = ["device02", "device04", "device05"]

BROKER = "localhost"
PORT = 1883

FEATURES = [
    "id.orig_p", "id.resp_p", "proto", "service", "duration",
    "orig_bytes", "resp_bytes", "conn_state", "orig_pkts", "resp_pkts",
]


def clean(value):
    if isinstance(value, float) and math.isnan(value):
        return None
    if hasattr(value, "item"):
        return value.item()
    return value


def assign_device(true_label, number, single_device=None):
    """Malicious flows go to infected devices, benign flows to all devices."""
    if single_device:
        return single_device
    if true_label == "malicious":
        return INFECTED_DEVICES[number % len(INFECTED_DEVICES)]
    devices = CLEAN_DEVICES + INFECTED_DEVICES
    return devices[number % len(devices)]


def build_playlist(n_benign, n_malicious, single_device, seed):
    """Pick flows from the test captures, mixed in random order."""
    df = pd.read_csv(TEST_FILE)
    benign = df[df["target"] == 0].sample(n_benign, random_state=seed)
    malicious = df[df["target"] == 1].sample(n_malicious, random_state=seed)
    rows = pd.concat([benign, malicious]).sample(frac=1, random_state=seed)

    run = time.strftime("%H%M%S")      # makes event IDs unique per run
    events, truth = [], []

    counters = {"benign": 0, "malicious": 0}
    for number, (_, row) in enumerate(rows.iterrows(), start=1):
        event_id = f"test-{run}-{number:04d}"
        true_label = "malicious" if row["target"] == 1 else "benign"
        device_id = assign_device(true_label, counters[true_label], single_device)
        counters[true_label] += 1
        events.append({
            "event_id": event_id,
            "device_id": device_id,
            "scenario_id": row["scenario_id"],
            "timestamp": time.time(),
            "features": {name: clean(row[name]) for name in FEATURES},
        })
        truth.append({
            "event_id": event_id,
            "device_id": device_id,
            "scenario_id": row["scenario_id"],
            "true_label": true_label,
        })

    return events, truth


def publish(args):
    import paho.mqtt.client as mqtt

    events, truth = build_playlist(args.benign, args.malicious, args.device, args.seed)

    TRUTH_FILE.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(truth).to_csv(TRUTH_FILE, index=False)

    client = mqtt.Client(
        callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
        client_id=f"iot_sentinel_playlist_{time.time_ns()}",
    )
    try:
        client.connect(args.broker, args.port, 60)
    except OSError as error:
        print(f"Could not connect to MQTT broker at {args.broker}:{args.port}: {error}")
        return
    client.loop_start()

    devices = sorted({event["device_id"] for event in events})
    print(f"Publishing {len(events)} test events "
          f"({args.benign} benign, {args.malicious} malicious) "
          f"from {len(devices)} device(s): {', '.join(devices)}\n")

    try:
        for event, label in zip(events, truth):
            topic = f"iot/{event['device_id']}/traffic"
            info = client.publish(topic, json.dumps(event), qos=1)
            info.wait_for_publish(timeout=10)
            print(f"Published {event['event_id']}  {event['device_id']}  "
                  f"(true: {label['true_label']})")
            time.sleep(args.interval)
    finally:
        client.loop_stop()
        client.disconnect()

    print(f"\nDone. True labels saved to {TRUTH_FILE}")
    print("Stop the inference service (Ctrl + C), then run:")
    print("    python -m src.publish_test_playlist --compare")


def compare():
    if not TRUTH_FILE.exists() or not LOG_FILE.exists():
        print("Run the playlist with the inference service first.")
        return

    truth = pd.read_csv(TRUTH_FILE)

    # Latest log record for each event of this playlist
    predictions = {}
    with open(LOG_FILE, encoding="utf-8") as f:
        for line in f:
            record = json.loads(line)
            if record.get("event_id") in set(truth["event_id"]):
                predictions[record["event_id"]] = record

    rows = []
    for _, t in truth.iterrows():
        record = predictions.get(t["event_id"])
        if record is None:
            status, predicted = "missing", None
        elif record["status"] not in ("predicted", "blocked") or not record.get("prediction"):
            status, predicted = "rejected", None
        else:
            status, predicted = "predicted", record["prediction"]["predicted_label"]
        rows.append({**t.to_dict(), "status": status, "predicted_label": predicted})

    result = pd.DataFrame(rows)
    done = result[result["status"] == "predicted"]

    tp = ((done.true_label == "malicious") & (done.predicted_label == "malicious")).sum()
    tn = ((done.true_label == "benign") & (done.predicted_label == "benign")).sum()
    fp = ((done.true_label == "benign") & (done.predicted_label == "malicious")).sum()
    fn = ((done.true_label == "malicious") & (done.predicted_label == "benign")).sum()

    def ratio(a, b):
        return round(a / b, 3) if b else None

    report = {
        "sent": len(result),
        "predicted": int(len(done)),
        "rejected": int((result.status == "rejected").sum()),
        "missing": int((result.status == "missing").sum()),
        "confusion_matrix": {"TN": int(tn), "FP": int(fp), "FN": int(fn), "TP": int(tp)},
        "accuracy": ratio(tp + tn, len(done)),
        "malicious_precision": ratio(tp, tp + fp),
        "malicious_recall": ratio(tp, tp + fn),
        "false_positive_rate": ratio(fp, fp + tn),
    }

    print("========== TEST PLAYLIST RESULT ==========")
    print(f"sent {report['sent']} | predicted {report['predicted']} | "
          f"rejected {report['rejected']} | missing {report['missing']}\n")
    print("                    predicted benign  predicted malicious")
    print(f"true benign         {tn:>16} {fp:>20}")
    print(f"true malicious      {fn:>16} {tp:>20}\n")
    for key in ["accuracy", "malicious_precision", "malicious_recall", "false_positive_rate"]:
        print(f"{key:<22} {report[key]}")

    print("\nBy capture:")
    for scenario, group in done.groupby("scenario_id"):
        correct = (group.true_label == group.predicted_label).sum()
        print(f"  {scenario:<32} {correct}/{len(group)} correct")

    REPORT_FILE.write_text(json.dumps(report, indent=2))
    print(f"\nSaved: {REPORT_FILE}")


def main():
    parser = argparse.ArgumentParser(description="Publish a test playlist / compare results")
    parser.add_argument("--compare", action="store_true",
                        help="compare the inference log with the true labels")
    parser.add_argument("--benign", type=int, default=20)
    parser.add_argument("--malicious", type=int, default=20)
    parser.add_argument("--interval", type=float, default=0.5,
                        help="seconds between events")
    parser.add_argument("--device", default=None,
                        help="send all events as this one device (default: 5 devices)")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--broker", default=BROKER)
    parser.add_argument("--port", type=int, default=PORT)
    args = parser.parse_args()

    if args.compare:
        compare()
    else:
        publish(args)


if __name__ == "__main__":
    main()
