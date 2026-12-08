"""Beginner-friendly Streamlit view of the local NetShieldX database."""

import pandas as pd
import streamlit as st

from src import database


st.set_page_config(page_title="NetShieldX Dashboard", page_icon="🛡️", layout="wide")
st.title("NetShieldX — IoT Security Monitoring Dashboard")
st.caption("Traffic predictions and simulated security responses")

if st.button("Refresh dashboard"):
    st.rerun()

try:
    database.initialize_database()
    stats = database.get_dashboard_statistics()
    recent_events = database.get_recent_events(200)
    decisions = database.get_recent_decisions(200)
    incidents = database.get_incidents()
    pending = database.get_pending_approval_requests()
except Exception as error:
    st.error(f"Could not read the NetShieldX database: {error}")
    st.stop()

st.subheader("Overview")
columns = st.columns(5)
for column, label, value in zip(columns,
        ("Events received", "Benign predictions", "Malicious predictions", "Open incidents", "Pending approvals"),
        (stats["total_events"], stats["benign_predictions"], stats["malicious_predictions"],
         stats["open_incidents"], stats["pending_approvals"])):
    column.metric(label, value)

st.subheader("Traffic and prediction statistics")
left, right = st.columns(2)
prediction_counts = pd.DataFrame({"Prediction": ["Benign", "Malicious"],
    "Events": [stats["benign_predictions"], stats["malicious_predictions"]]})
left.bar_chart(prediction_counts.set_index("Prediction"))
probability_rows = [row for row in decisions if row["malicious_probability"] is not None]
if probability_rows:
    probabilities = pd.DataFrame(probability_rows)[["created_at", "malicious_probability"]]
    right.line_chart(probabilities.set_index("created_at"))
else:
    right.info("No malicious probability data has been recorded yet.")

st.subheader("Recent events and decisions")
event_map = {row["event_id"]: row for row in recent_events}
joined = []
for decision in decisions:
    event = event_map.get(decision["event_id"], {})
    joined.append({"Event ID": decision["event_id"], "Device ID": decision["device_id"],
        "Scenario ID": decision["scenario_id"], "Predicted label": decision["predicted_label"],
        "Malicious probability": decision["malicious_probability"], "Risk level": decision["risk_level"],
        "Agent action": decision["action"], "Timestamp": event.get("timestamp") or decision["created_at"]})
st.dataframe(pd.DataFrame(joined), use_container_width=True, hide_index=True)

st.subheader("Incident monitoring")
if incidents:
    incident_rows = [{"Incident ID": i["incident_id"], "Device ID": i["device_id"],
        "Scenario ID": i["scenario_id"], "Severity": i["severity"], "Status": i["status"],
        "Event count": i["event_count"], "First seen": i["first_seen"], "Last seen": i["last_seen"]}
        for i in incidents]
    st.dataframe(pd.DataFrame(incident_rows), use_container_width=True, hide_index=True)
    selected_id = st.selectbox("Inspect incident evidence", [i["incident_id"] for i in incidents])
    selected = next(i for i in incidents if i["incident_id"] == selected_id)
    st.json(selected["evidence"])
else:
    st.info("No incidents recorded.")

st.subheader("Simulated isolation approval requests")
if pending:
    for request in pending:
        with st.container(border=True):
            st.write(f"**{request['request_id']}** · Incident {request['incident_id']} · Device {request['device_id']}")
            st.write(request["reason"] or "No reason recorded")
            st.caption(f"Requested: {request['requested_at']}")
            note = st.text_input("Optional review note", key=f"note-{request['request_id']}")
            approve, reject = st.columns(2)
            if approve.button("Approve", key=f"approve-{request['request_id']}"):
                database.update_approval_status(request["request_id"], "approved", note or None)
                st.success("Simulated request marked approved. No network action was taken.")
                st.rerun()
            if reject.button("Reject", key=f"reject-{request['request_id']}"):
                database.update_approval_status(request["request_id"], "rejected", note or None)
                st.success("Simulated request marked rejected. No network action was taken.")
                st.rerun()
    st.caption("Approval updates SQLite status only. It never changes firewall rules or disconnects devices.")
else:
    st.info("There are no pending approval requests.")
