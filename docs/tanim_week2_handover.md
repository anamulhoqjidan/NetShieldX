# NetShieldX Week 2 Security Agent Handover

## Scope and safety

The security agent consumes a prediction dictionary containing `event_id`, `device_id`, `scenario_id`, `predicted_label`, and `malicious_probability`. The probability determines the risk response; the model label is retained on the incident as output metadata. MQTT flow features and metadata remain separate. All response actions are in-memory simulations. The approval request asks an administrator to review possible isolation; it does not isolate a device or change firewall rules.

## Response tools

- `monitor`: records low-risk activity.
- `log_uncertain`: records medium-risk or invalid activity.
- `create_incident`: creates a uniquely identified open incident with prediction and event metadata.
- `update_existing_incident`: appends event evidence and advances the incident update timestamp.
- `send_alert`: creates a simulated alert associated with an incident.
- `request_isolation_approval`: creates a pending administrator approval record only.

## Risk policy

| Probability | Policy |
| --- | --- |
| Below 0.25 | Monitor only. |
| 0.25 to below 0.70 | Log uncertain activity, or update matching open incident evidence. No approval. |
| 0.70 to below 0.95 | Create/update incident and alert. First high-risk event does not request approval. A subsequent high-risk event requests approval once. |
| 0.95 or above | Critical incident/alert and immediate approval request. |

Thresholds are configurable constants in `src/security_agent.py`.

## Incident and approval state

The in-memory registry keys incidents by `(device_id, scenario_id)`. Matching open incidents are reused; closed incidents are removed from the registry and not reused. Missing or blank identifiers are rejected before registry access, preventing unrelated events from being grouped under missing metadata. The high-risk event count is stored on each incident. Approval state is stored on the incident, so later evidence and alerts can continue while duplicate approval requests are suppressed. `clear_incident_registry()` resets state for independent runs and tests.

## Run

From the repository root:

```bash
python -m unittest discover -s tests -v
python -m src.demo_security_workflow
```

The demo reuses one device/scenario through benign, medium, high, repeated high, and critical events. It displays the incident ID, alert state, new approval state, and high-risk count.

## Limitations and next integration steps

- Registry, evidence, and approval records exist only in process memory and reset when the process exits. Week 3 persistence can address this.
- The security agent is ready to consume Jidan's prediction interface as described above. Model artifacts and model training are not required by these independent unit tests.
- Joint integration should confirm the exact prediction field names and call point after MQTT replay. The agent does not extract model features or change Jidan's preprocessing/training pipeline.
- Responses are simulated; no actual IoT device isolation is implemented.
