# NetShieldX Week 3 Handover

## Implementation

New files: `src/database.py`, `src/dashboard.py`, `tests/test_database.py`, and this handover.

Modified files: `src/security_agent.py` adds an optional `database` argument; `src/demo_security_workflow.py` now demonstrates persistent integration; `requirements.txt` lists Streamlit.

SQLite uses Python's built-in `sqlite3`. The default file is rooted at the repository path `data/netshieldx.db`, independent of the shell's current directory. `events` stores event identifiers and metadata (not flow feature payloads); `decisions` stores the unchanged model prediction and agent outcome; `incidents` stores grouped open/closed incident state and JSON evidence; `approval_requests` stores the simulated review state. Foreign keys connect decisions to events and approvals to incidents. Timestamps are stored in ISO 8601 format. Duplicate event IDs and request IDs are ignored; approval status only changes from pending once.

`initialize_database()` is called by the application/demo startup and creates tables without clearing existing data. To persist an agent call, initialize once and pass a database path to `decide_action(prediction, database=db_path)`. Without that argument the Week 2 in-memory/test behavior is unchanged. A database error raises to the caller; it is not turned into a successful decision. The same device/scenario incident is restored from SQLite between calls, including approval suppression state.

The dashboard reads the default database and displays event and prediction metrics, recent decisions, incident evidence, and pending approvals. Approve/reject records a status, review timestamp, and optional note in SQLite only. It never issues firewall commands or changes network access. Use the Refresh dashboard button for a manual refresh.

## MQTT integration boundary

`src/traffic_replay.py` publishes JSON to `iot/device01/traffic` with `event_id`, `device_id`, `scenario_id`, numeric Unix `timestamp`, and a `features` object. The current agent accepts a prediction dictionary with `event_id`, `device_id`, `scenario_id`, `predicted_label`, and `malicious_probability`. The database stores the timestamp converted to ISO 8601 and does not persist the large feature object or infer a prediction from `target`. Ground truth remains in `results/replay_ground_truth.csv`.

Jidan's MQTT inference service is not present in this repository, so end-to-end inference wiring remains pending. Its integration point is after it converts and classifies each replay message: pass the five prediction fields to `decide_action(..., database=database.DEFAULT_DB_PATH)`. Keep the replay and inference service configured for the same MQTT broker/topic and compatible event format. The demo below exercises simulated predictions through the agent/database only; it does not claim to simulate a real attack or model accuracy.

## Startup and commands

Run commands from the repository root in PowerShell. Activate/install dependencies in `.venv` as needed.

1. Start the MQTT broker, for example: `& "C:\Program Files\Mosquitto\mosquitto.exe" -v`
2. Start traffic replay: `\.venv\Scripts\python.exe src/traffic_replay.py --limit 10 --interval 1`
3. Start Jidan's inference service when available (its command is not yet defined in this repository).
4. Initialize/start the dashboard: `\.venv\Scripts\python.exe -m src.database`, then `\.venv\Scripts\streamlit.exe run src/dashboard.py`

Other commands:

```powershell
\.venv\Scripts\python.exe -m unittest discover -s tests -v
\.venv\Scripts\python.exe -m src.demo_security_workflow
```

The default project database is persistent; use a fresh temporary `--db` path or remove the ignored runtime database manually when a clean demonstration is needed. The replay publisher currently requires `data/processed/iot23_combined.csv`.

## Limitations

- The inference service is not implemented here; MQTT-to-prediction integration and a joint live broker demonstration remain pending.
- The current dashboard is a local development interface and has no authentication or deployment hardening.
- Approval and response actions are simulations only. No actual isolation is provided or attempted.
- Dashboard events contain metadata and decisions; raw network features are intentionally not copied into SQLite.
