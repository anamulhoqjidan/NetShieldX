"""NetShieldX security operations dashboard.

Shows live traffic predictions, agent decisions, incidents and the condition
of every simulated IoT device, and lets an operator control devices
(isolate, release, switch off, power on, mark as false alarm).

ALL CONTROLS ARE SIMULATED. They only change rows in the local SQLite
database; the inference service then blocks traffic from isolated or
switched-off devices. No real network, firewall or device is touched.

Run from the project folder:
    python -m streamlit run src/dashboard.py
"""

import time
from datetime import datetime

import altair as alt
import pandas as pd
import streamlit as st

from src import database


CONDITIONS = {
    "healthy": ("🟢", "Healthy"),
    "suspicious": ("🟡", "Suspicious"),
    "under_incident": ("🔴", "Under incident"),
    "isolated": ("⛔", "Isolated"),
    "offline": ("⚫", "Switched off"),
}

ACTIONS = {
    "isolate": "⛔ Isolate",
    "release": "🔓 Release",
    "switch_off": "⏻ Switch off",
    "power_on": "🔌 Power on",
    "mark_false_alarm": "✅ Mark as false alarm",
}

ACTION_ICONS = {
    "monitor": "👁️", "log_uncertain": "❔", "create_incident": "🚨",
    "update_incident": "🔁", "blocked": "⛔", "reject": "⚠️",
}

ALERT_ACTIONS = ("create_incident", "update_incident", "log_uncertain", "blocked", "reject")
LOCAL_TZ = datetime.now().astimezone().tzinfo
REFRESH_SECONDS = 5


# ==========================================
# HELPERS
# ==========================================

def to_local(series):
    return pd.to_datetime(series, utc=True, errors="coerce").dt.tz_convert(LOCAL_TZ)


def short_time(value):
    stamp = pd.to_datetime(value, utc=True, errors="coerce")
    if pd.isna(stamp):
        return "–"
    return stamp.tz_convert(LOCAL_TZ).strftime("%H:%M:%S")


def condition_label(condition):
    icon, text = CONDITIONS.get(condition, ("❔", condition))
    return f"{icon} {text}"


def device_title(device):
    return f"{device['name']} ({device['device_id']})"


def flash(kind, message):
    st.session_state["flash"] = (kind, message)


def show_flash():
    if "flash" in st.session_state:
        kind, message = st.session_state.pop("flash")
        getattr(st, kind)(message)


def load_data():
    database.initialize_database()
    return {
        "stats": database.get_dashboard_statistics(),
        "devices": database.get_devices(),
        "decisions": database.get_recent_decisions(500),
        "incidents": database.get_incidents(),
        "approvals": database.get_approval_requests(),
        "actions": database.get_device_actions(200),
        "urgent": database.get_admin_alerts("new"),
        "alert_history": database.get_admin_alerts(limit=100),
    }


def apply_device_action(device_id, action, operator, reason):
    try:
        new_status = database.control_device(device_id, action, operator, reason or None)
        flash("success", f"{ACTIONS[action]} applied to {device_id}. "
                         f"Status is now **{new_status}** (simulated, no real network action).")
    except ValueError as error:
        flash("warning", f"Not applied: {error}")


# ==========================================
# PAGE SETUP AND DATA
# ==========================================

st.set_page_config(page_title="NetShieldX SOC", page_icon="🛡️", layout="wide")

try:
    data = load_data()
except Exception as error:
    st.error(f"Could not read the NetShieldX database: {error}")
    st.stop()

stats = data["stats"]
devices = data["devices"]
device_names = {d["device_id"]: d["name"] for d in devices}
decisions = pd.DataFrame(data["decisions"])
if not decisions.empty:
    decisions["time"] = to_local(decisions["created_at"])
    decisions["device"] = decisions["device_id"].map(device_names).fillna(decisions["device_id"])


# ==========================================
# SIDEBAR: OPERATOR + DEVICE CONDITION
# ==========================================

with st.sidebar:
    st.header("🛡️ NetShieldX")
    operator = st.text_input("Operator", value="admin", key="operator")
    auto_refresh = st.toggle(f"Auto-refresh every {REFRESH_SECONDS} s", key="auto_refresh")
    if st.button("Refresh now", use_container_width=True):
        st.rerun()

    st.divider()
    st.subheader("Devices")
    if not devices:
        st.caption("No devices yet. Start the inference service and send traffic.")
    for device in devices:
        with st.container(border=True):
            st.markdown(f"**{device['name']}**  \n`{device['device_id']}` · {device['device_type']}")
            st.markdown(condition_label(device["condition"]))
            probability = device["last_probability"]
            if probability is not None:
                st.progress(min(max(float(probability), 0.0), 1.0),
                            text=f"Last risk score {probability:.2f}")
            else:
                st.progress(0.0, text="Last risk score –")
            st.caption(
                f"Last seen {short_time(device['last_seen'])} · {device['event_count']} events · "
                f"{device['malicious_count']} malicious · {device['blocked_count']} blocked"
                + (f" · {device['open_incidents']} open incident(s)" if device["open_incidents"] else "")
            )

    st.divider()
    st.caption("All device controls are simulated. They change this database only; "
               "no firewall rule, network or physical device is touched.")


# ==========================================
# HEADER + KEY NUMBERS
# ==========================================

st.title("NetShieldX — IoT Security Operations")
st.caption("ML botnet detection on replayed IoT-23 traffic, with agent decisions and "
           "simulated device control")
show_flash()


# ==========================================
# URGENT ALERT BANNER
# ==========================================

seen = st.session_state.setdefault("seen_alerts", set())
for alert in data["urgent"]:
    if alert["alert_id"] not in seen:
        st.toast(f"🚨 Urgent: {alert['reason']}", icon="🚨")
        seen.add(alert["alert_id"])

for alert in data["urgent"]:
    device_status = next((d["control_status"] for d in devices
                          if d["device_id"] == alert["device_id"]), "online")
    with st.container(border=True):
        st.error(
            f"🚨 **URGENT — {device_names.get(alert['device_id'], alert['device_id'])}**: "
            f"{alert['reason']}  \n"
            f"Recommended: **{alert['recommended_action']}** · "
            f"probability {alert['malicious_probability']:.2f} · "
            f"seen {alert['occurrences']}x · since {short_time(alert['created_at'])} · "
            f"{alert['alert_id']}")
        off, isolate, ack = st.columns(3)
        if off.button("⏻ Power off now", key=f"alert-off-{alert['alert_id']}", type="primary",
                      disabled=device_status not in database.DEVICE_ACTIONS["switch_off"][0],
                      use_container_width=True):
            apply_device_action(alert["device_id"], "switch_off", operator,
                                f"Urgent alert {alert['alert_id']}")
            st.rerun()
        if isolate.button("⛔ Isolate", key=f"alert-iso-{alert['alert_id']}",
                          disabled=device_status not in database.DEVICE_ACTIONS["isolate"][0],
                          use_container_width=True):
            apply_device_action(alert["device_id"], "isolate", operator,
                                f"Urgent alert {alert['alert_id']}")
            st.rerun()
        if ack.button("✔ Acknowledge only", key=f"alert-ack-{alert['alert_id']}",
                      use_container_width=True):
            database.acknowledge_admin_alert(alert["alert_id"], operator,
                                             "Acknowledged without action")
            flash("info", f"{alert['alert_id']} acknowledged. The device stays "
                          f"{device_status}.")
            st.rerun()

at_risk = sum(1 for d in devices if d["condition"] in ("suspicious", "under_incident"))
predicted = stats["benign_predictions"] + stats["malicious_predictions"]
malicious_share = stats["malicious_predictions"] / predicted if predicted else 0

metrics = st.columns(7)
metrics[0].metric("Events received", stats["total_events"])
metrics[1].metric("Malicious share", f"{malicious_share:.0%}")
metrics[2].metric("Devices at risk", f"{at_risk} / {len(devices)}")
metrics[3].metric("Open incidents", stats["open_incidents"])
metrics[4].metric("Pending approvals", stats["pending_approvals"])
metrics[5].metric("Blocked events", stats["blocked_events"])
metrics[6].metric("Urgent alerts", stats["urgent_alerts"])

overview_tab, control_tab, incident_tab, approval_tab, audit_tab = st.tabs(
    ["📊 Overview", "🎛️ Device control", "🚨 Incidents", "✅ Approvals", "📜 Audit log"])


# ==========================================
# TAB 1: OVERVIEW
# ==========================================

with overview_tab:
    if decisions.empty:
        st.info("No traffic yet. Start the broker, the inference service and the traffic source.")
    else:
        feed_col, chart_col = st.columns([2, 3])

        with feed_col:
            st.subheader("Live alert feed")
            alerts = decisions[decisions["action"].isin(ALERT_ACTIONS)].head(15)
            if alerts.empty:
                st.success("No alerts. All traffic looks normal.")
            for _, row in alerts.iterrows():
                icon = ACTION_ICONS.get(row["action"], "•")
                probability = ("" if pd.isna(row["malicious_probability"])
                               else f" · p={row['malicious_probability']:.2f}")
                st.markdown(
                    f"{icon} `{row['time'].strftime('%H:%M:%S')}` **{row['device']}** — "
                    f"{row['action'].replace('_', ' ')}{probability}  \n"
                    f"<small>{row['reason'] or ''}</small>",
                    unsafe_allow_html=True)

        with chart_col:
            st.subheader("Predictions per device")
            counts = (decisions.dropna(subset=["predicted_label"])
                      .groupby(["device", "predicted_label"]).size()
                      .reset_index(name="events"))
            bars = alt.Chart(counts).mark_bar().encode(
                x=alt.X("device:N", title=None, sort=sorted(counts["device"].unique())),
                y=alt.Y("events:Q", title="Events", scale=alt.Scale(zero=True)),
                color=alt.Color("predicted_label:N", title="Prediction",
                                scale=alt.Scale(domain=["benign", "malicious"],
                                                range=["#4c9be8", "#e8604c"])),
                xOffset="predicted_label:N",
                tooltip=["device", "predicted_label", "events"],
            ).properties(height=260)
            st.altair_chart(bars, use_container_width=True)

            st.subheader("Malicious probability over time")
            points = decisions.dropna(subset=["malicious_probability"])
            line = alt.Chart(points).mark_line(point=True, opacity=0.8).encode(
                x=alt.X("time:T", title="Time"),
                y=alt.Y("malicious_probability:Q", title="Malicious probability",
                        scale=alt.Scale(domain=[0, 1])),
                color=alt.Color("device:N", title="Device"),
                tooltip=["device", "event_id", "malicious_probability", "action"],
            )
            bands = pd.DataFrame({"y": [database.SUSPICIOUS_PROBABILITY, 0.70],
                                  "label": ["medium risk", "high risk"]})
            rules = alt.Chart(bands).mark_rule(strokeDash=[4, 4], color="gray").encode(y="y:Q")
            st.altair_chart((line + rules).properties(height=260), use_container_width=True)

        st.subheader("Recent decisions")
        filter_cols = st.columns(2)
        chosen_devices = filter_cols[0].multiselect("Device", sorted(decisions["device"].unique()))
        chosen_actions = filter_cols[1].multiselect("Agent action", sorted(decisions["action"].unique()))
        table = decisions
        if chosen_devices:
            table = table[table["device"].isin(chosen_devices)]
        if chosen_actions:
            table = table[table["action"].isin(chosen_actions)]
        st.dataframe(
            table.assign(Time=table["time"].dt.strftime("%Y-%m-%d %H:%M:%S"))[
                ["Time", "device", "event_id", "predicted_label", "malicious_probability",
                 "risk_level", "action", "reason"]].rename(columns={
                    "device": "Device", "event_id": "Event", "predicted_label": "Prediction",
                    "malicious_probability": "Probability", "risk_level": "Risk",
                    "action": "Agent action", "reason": "Reason"}),
            use_container_width=True, hide_index=True)


# ==========================================
# TAB 2: DEVICE CONTROL
# ==========================================

with control_tab:
    if not devices:
        st.info("No devices yet.")
    else:
        device_ids = [d["device_id"] for d in devices]
        selected_id = st.selectbox(
            "Device", device_ids,
            format_func=lambda device_id: device_title(next(d for d in devices if d["device_id"] == device_id)))
        device = next(d for d in devices if d["device_id"] == selected_id)

        st.markdown(f"### {device['name']}  \n{condition_label(device['condition'])} · "
                    f"control status **{device['control_status']}** · {device['device_type']}")
        info = st.columns(5)
        info[0].metric("Events", device["event_count"])
        info[1].metric("Malicious", device["malicious_count"])
        info[2].metric("Blocked", device["blocked_count"])
        info[3].metric("Open incidents", device["open_incidents"])
        last = device["last_probability"]
        info[4].metric("Last risk score", "–" if last is None else f"{last:.2f}")

        with st.container(border=True):
            st.markdown("**Simulated controls**")
            reason = st.text_input("Reason (saved in the audit log)", key=f"reason-{selected_id}")
            confirmed = st.checkbox("I confirm this action", key=f"confirm-{selected_id}")
            buttons = st.columns(len(ACTIONS))
            for column, (action, label) in zip(buttons, ACTIONS.items()):
                allowed = device["control_status"] in database.DEVICE_ACTIONS[action][0]
                if action == "mark_false_alarm":
                    allowed = allowed and (device["open_incidents"] > 0 or last is not None)
                if column.button(label, key=f"{action}-{selected_id}", disabled=not allowed,
                                 use_container_width=True):
                    if not confirmed:
                        flash("warning", "Tick 'I confirm this action' first.")
                    else:
                        apply_device_action(selected_id, action, operator, reason)
                    st.rerun()
            st.caption("Isolated devices: new traffic is blocked by the inference service and "
                       "no new incidents are opened. Switched-off devices: traffic is dropped. "
                       "Mark as false alarm closes the device's open incidents and resets its risk.")

        if not decisions.empty:
            device_rows = decisions[decisions["device_id"] == selected_id]
            if not device_rows.empty:
                history = alt.Chart(device_rows.dropna(subset=["malicious_probability"])).mark_line(
                    point=True).encode(
                    x=alt.X("time:T", title="Time"),
                    y=alt.Y("malicious_probability:Q", title="Malicious probability",
                            scale=alt.Scale(domain=[0, 1])),
                    tooltip=["event_id", "malicious_probability", "action"],
                ).properties(height=220)
                st.altair_chart(history, use_container_width=True)
                st.dataframe(
                    device_rows.assign(Time=device_rows["time"].dt.strftime("%H:%M:%S"))[
                        ["Time", "event_id", "predicted_label", "malicious_probability",
                         "action", "reason"]].head(30),
                    use_container_width=True, hide_index=True)


# ==========================================
# TAB 3: INCIDENTS
# ==========================================

with incident_tab:
    incidents = data["incidents"]
    if not incidents:
        st.info("No incidents recorded.")
    else:
        st.dataframe(pd.DataFrame([{
            "Incident": i["incident_id"],
            "Device": device_names.get(i["device_id"], i["device_id"]),
            "Severity": i["severity"], "Status": i["status"], "Events": i["event_count"],
            "High-risk events": i["high_risk_event_count"],
            "First seen": short_time(i["first_seen"]), "Last seen": short_time(i["last_seen"]),
        } for i in incidents]), use_container_width=True, hide_index=True)

        selected_incident = st.selectbox("Inspect incident", [i["incident_id"] for i in incidents])
        incident = next(i for i in incidents if i["incident_id"] == selected_incident)
        st.markdown(f"**{incident['incident_id']}** · {device_names.get(incident['device_id'], incident['device_id'])}"
                    f" · {incident['status']} · {len(incident['evidence'])} evidence events")
        if incident["status"] == "open":
            if st.button("✅ Close as false alarm", key=f"close-{selected_incident}"):
                apply_device_action(incident["device_id"], "mark_false_alarm", operator,
                                    f"Incident {selected_incident} closed as false alarm")
                st.rerun()
        with st.expander("Evidence"):
            st.json(incident["evidence"])


# ==========================================
# TAB 4: APPROVALS
# ==========================================

with approval_tab:
    approvals = data["approvals"]
    pending = [a for a in approvals if a["status"] == "pending"]
    st.caption("The agent never isolates a device on its own. Approving a request isolates the "
               "device in this simulation; rejecting leaves it online.")
    if not pending:
        st.info("There are no pending isolation requests.")
    for request in pending:
        with st.container(border=True):
            st.markdown(f"**{request['request_id']}** · Incident {request['incident_id']} · "
                        f"{device_names.get(request['device_id'], request['device_id'])}")
            st.write(request["reason"] or "No reason recorded")
            st.caption(f"Requested {short_time(request['requested_at'])}")
            note = st.text_input("Review note", key=f"note-{request['request_id']}")
            approve, reject = st.columns(2)
            if approve.button("Approve and isolate", key=f"approve-{request['request_id']}",
                              type="primary", use_container_width=True):
                database.review_approval_request(request["request_id"], "approved", operator, note or None)
                status = database.get_device_control_status(request["device_id"])
                if status == "isolated":
                    flash("success", f"Approved. {request['device_id']} is now isolated (simulated).")
                else:
                    flash("info", f"Approved. {request['device_id']} is {status}, so it was not "
                                  "isolated again.")
                st.rerun()
            if reject.button("Reject", key=f"reject-{request['request_id']}",
                             use_container_width=True):
                database.review_approval_request(request["request_id"], "rejected", operator, note or None)
                flash("info", "Request rejected. The device stays online.")
                st.rerun()
    reviewed = [a for a in approvals if a["status"] != "pending"]
    if reviewed:
        st.subheader("Reviewed requests")
        st.dataframe(pd.DataFrame([{
            "Request": a["request_id"], "Incident": a["incident_id"],
            "Device": device_names.get(a["device_id"], a["device_id"]),
            "Decision": a["status"], "Reviewed": short_time(a["reviewed_at"]),
            "Note": a["review_note"]} for a in reviewed]),
            use_container_width=True, hide_index=True)


# ==========================================
# TAB 5: AUDIT LOG
# ==========================================

with audit_tab:
    history = data["alert_history"]
    if history:
        st.subheader("Urgent alerts")
        st.dataframe(pd.DataFrame([{
            "Alert": a["alert_id"], "Device": device_names.get(a["device_id"], a["device_id"]),
            "Trigger": a["trigger"].replace("_", " "), "Reason": a["reason"],
            "Seen": a["occurrences"], "Status": a["status"],
            "Raised": short_time(a["created_at"]), "Handled": short_time(a["acknowledged_at"]),
            "By": a["acknowledged_by"], "Note": a["acknowledge_note"]} for a in history]),
            use_container_width=True, hide_index=True)
        st.subheader("Operator actions")
    actions = data["actions"]
    if not actions:
        st.info("No operator actions yet.")
    else:
        st.dataframe(pd.DataFrame([{
            "Time": short_time(a["created_at"]),
            "Device": device_names.get(a["device_id"], a["device_id"]),
            "Action": ACTIONS.get(a["action"], a["action"]),
            "From": a["previous_status"], "To": a["new_status"],
            "Operator": a["operator"], "Reason": a["reason"]} for a in actions]),
            use_container_width=True, hide_index=True)


# ==========================================
# AUTO-REFRESH
# ==========================================

if auto_refresh:
    time.sleep(REFRESH_SECONDS)
    st.rerun()
