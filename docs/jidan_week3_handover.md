# NetShieldX — Week 3 Handover

**Module / owner / week:** Inference service (MQTT → validation → model → security agent) / Jidan / Week 3
**Merged into `main`:** pull request #5

## 1. What is finished

- Inference service that subscribes to the MQTT broker and processes every replayed flow event.
- Validation of every incoming event before prediction; invalid events are logged and skipped, and never stop the service.
- Model loaded once, one prediction per event, with latency measurement.
- Every prediction is forwarded to the security agent (`decide_action`) and the decision is logged.
- Test playlist of unseen benign and malicious flows, with automatic comparison against the true labels.
- Unit tests for validation, prediction and agent forwarding.

## 2. Files changed

| File | Purpose |
|---|---|
| `src/inference_service.py` | MQTT subscriber, event validation, prediction, logging, agent forwarding, speed summary |
| `src/publish_test_playlist.py` | Publishes test-capture flows over MQTT and compares predictions with true labels |
| `src/predict.py` | Model now predicts with one CPU thread (about 3x faster for single events, same results) |
| `tests/test_inference_service.py` | 24 unit tests |

## 3. How to run

Three terminals, from the project folder, with the virtual environment active. The model must exist first (`python -m src.preprocess_flows` then `python -m src.train_model`).

1. **Broker** (leave open):
   ```
   & "C:\Program Files\mosquitto\mosquitto.exe" -v
   ```
2. **Inference service** — start it first and wait for `Waiting for events...`:
   ```
   python -m src.inference_service
   ```
   Options: `--quiet` (summary only), `--no-agent` (predict only), `--broker 127.0.0.1`, `--offline N` (test without MQTT).
3. **Traffic source** — either Tanim's replay or the test playlist:
   ```
   python src/traffic_replay.py --limit 10
   python -m src.publish_test_playlist
   ```
4. Stop the service with Ctrl + C to print the summary. After a playlist run:
   ```
   python -m src.publish_test_playlist --compare
   ```

## 4. Event validation

**Rejected** (logged with the reason, forwarded to the agent with `valid_event=False`):
broken JSON; message is not a JSON object; missing or empty `event_id` / `device_id`; missing `features`; any of the 10 model features missing; text or true/false where a number is expected; negative bytes, packets or duration; ports outside 0–65535; categorical value that is not text.

**Accepted with a warning:** a protocol, service or connection state never seen in training (the model ignores it safely); extra fields the model does not use.

**Accepted normally:** `null` values (Zeek's `-`), which the model handles as missing.

All 8,273 test-capture flows pass validation.

## 5. Output

Each event is written as one JSON line to `results/inference_log.jsonl`:

```json
{"event_id": "test-010733-0040", "device_id": "device02",
 "scenario_id": "CTU-IoT-Malware-Capture-34-1", "status": "predicted",
 "errors": [], "warnings": [],
 "prediction": {"event_id": "test-010733-0040", "device_id": "device02",
                "scenario_id": "CTU-IoT-Malware-Capture-34-1",
                "predicted_label": "malicious", "malicious_probability": 0.79},
 "latency_ms": 35.83, "topic": "iot/device02/traffic",
 "agent": {"decision": "create_incident", "risk_level": "high", "incident_id": "INC-C1B8892A"}}
```

Console line for the same event:

```
[PREDICTED] test-010733-0040 device02 malicious p=0.79 (35.83 ms)  -> agent: create_incident (high) INC-C1B8892A
```

## 6. Agent integration

- Call: `decide_action(prediction, recent_events=..., valid_event=...)` — signature unchanged from Tanim's Week 2 handover.
- `recent_events` = the last 5 predictions of the same device.
- If `src/security_agent.py` is missing, the service still predicts and logs, and says `Security agent: not available yet`.
- An error inside the agent is logged as `agent_error` and does not stop the service.

## 7. Results (Jidan's laptop, Windows)

**Speed**

| Run | Events | Throughput | Avg latency | p95 latency |
|---|---:|---:|---:|---:|
| Offline, no MQTT | 1,000 | 28.7 events/s | 33.1 ms | 38.7 ms |
| Live MQTT test playlist | 40 | limited by replay (1 event/s) | 41.3 ms | 48.6 ms |

The service is about 30x faster than the default replay rate of one event per second.

**Live test playlist** (20 benign + 20 malicious flows from the test captures, through MQTT and the agent):

| | Predicted benign | Predicted malicious |
|---|---:|---:|
| True benign | 18 | 2 |
| True malicious | 6 | 14 |

Accuracy 0.80, malicious precision 0.875, malicious recall 0.70, false positive rate 0.10. Honeypot-4-1: 6/6 correct; Malware-34-1: 26/34 correct. These match the offline test-set results, so the MQTT pipeline does not change the model's behaviour.

Agent decisions for the same 40 events: 24 monitor, 1 log uncertain, 1 incident created, 14 incident updates, 1 isolation approval request.

## 8. Normal test / failure test

- **Normal:** valid events are predicted; IDs and `scenario_id` are kept; predictions are forwarded to the agent; recent events grow per device; null values accepted.
- **Failure:** broken JSON, missing fields, wrong types, impossible values and agent errors are logged without stopping the service; the service runs without the agent module.

Result: 24 tests, all pass. Whole project: 52 tests, all pass.

## 9. Known issues and limitations

- The service must be started **before** the traffic source; events published while it is not connected are lost.
- On some Windows setups, `localhost` did not reach the Mosquitto service; running the broker manually (step 3.1) or using `--broker 127.0.0.1` fixed it.
- Rejected events reach the agent with `valid_event=False`, but are not counted in the agent decision summary.
- The test playlist is a small live demonstration (40 events); the model's performance numbers come from the full test set.
- Agent state and incidents are in memory only until Tanim's SQLite storage is added.

## 10. Next integration step

- Tanim: save the events, decisions, incidents and approval requests (the `agent` field in each log record) to SQLite, and show them on the Streamlit dashboard.
- Both: run one complete stream: replay → inference service → agent → database → dashboard.

## 11. Partner verification

- Verified by Tanim: ☐   Date: __________
