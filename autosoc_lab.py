"""AutoSOC Lab: SSH brute-force noise reduction. Needs triage.py alongside."""
import json
import random
import re
from datetime import datetime, timedelta

import pandas as pd
import streamlit as st

from triage import decide

WINDOW, MIN_FAILS = timedelta(minutes=10), 5
LINE = re.compile(r"(Failed|Accepted) (?:password|publickey) for "
                  r"(?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)")
# Simulated reputation scores, used ONLY for the built-in sample data
SIM_SCORES = {"203.0.113.50": 96, "198.51.100.23": 88, "192.0.2.77": 91,
              "203.0.113.9": 12}


def make_sample():
    rnd, t0, lines = random.Random(7), datetime(2026, 12, 27, 9, 0, 0), []

    def add(sec, status, user, ip):
        t = (t0 + timedelta(seconds=sec)).strftime("%Y-%m-%dT%H:%M:%S")
        what = "Failed password" if status == "F" else "Accepted password"
        lines.append(f"{t} srv sshd[1]: {what} for {user} from {ip} port 22")

    for i in range(140):   # botnet-style flood
        add(i * 3, "F", rnd.choice(["root", "admin", "test", "oracle"]),
            "203.0.113.50")
    for i in range(60):    # second flood
        add(900 + i * 5, "F", rnd.choice(["ubuntu", "pi", "user"]),
            "198.51.100.23")
    for i in range(30):    # attacker who gets in
        add(1800 + i * 4, "F", "admin", "192.0.2.77")
    add(1925, "S", "admin", "192.0.2.77")
    for i in range(12):    # internal host, possible compromise
        add(2400 + i * 6, "F", "svc_backup", "192.168.1.44")
    for i in range(3):     # normal typos, never an incident
        add(3000 + i * 40, "F", "gaurav", "203.0.113.9")
    return "\n".join(sorted(lines))


def parse(text):
    groups, live, raw = [], {}, 0
    for line in text.splitlines():
        m = LINE.search(line)
        try:
            t = datetime.strptime(line[:19], "%Y-%m-%dT%H:%M:%S")
        except ValueError:
            continue
        if not m:
            continue
        status, user, ip = m.groups()
        g = live.get(ip)
        if g is None or t - g["start"] > WINDOW:
            if status == "Accepted":
                continue
            g = {"type": "brute_force", "src_ip": ip, "start": t, "fails": 0,
                 "users": set(), "login_success": False}
            live[ip] = g
            groups.append(g)
        g["users"].add(user)
        if status == "Failed":
            g["fails"] += 1
            raw += 1
        elif g["fails"] >= MIN_FAILS:
            g["login_success"] = True
    return groups, raw


def triage(groups, scores):
    out = []
    for g in groups:
        if g["fails"] < MIN_FAILS:
            continue
        action, why = decide(g, scores.get(g["src_ip"]))
        if scores is SIM_SCORES:
            why = why.replace("AbuseIPDB", "Simulated")
        out.append({"time": g["start"].isoformat(), "src_ip": g["src_ip"],
                    "failed_attempts": g["fails"],
                    "users_tried": len(g["users"]),
                    "login_success": g["login_success"], "action": action,
                    "reason": why, "mitre": "T1110"})
    return out


st.set_page_config(page_title="AutoSOC Lab", layout="wide")
st.title("AutoSOC: L1 Alert Triage & Noise Reduction")
st.caption("Brute-force triage on SSH auth logs. Sample data is simulated.")

mins = st.sidebar.slider("Analyst minutes per raw alert (assumption)", 1, 5, 2)
up = st.sidebar.file_uploader("Upload your own auth.log", type=["log", "txt"])
if up:
    text, scores, src = up.getvalue().decode(errors="replace"), {}, "your log"
else:
    text, scores, src = make_sample(), SIM_SCORES, "simulated sample"
st.sidebar.write(f"Data source: **{src}**")
if not up:
    st.sidebar.write("Reputation scores here are simulated.")

groups, raw = parse(text)
inc = triage(groups, scores)
df = pd.DataFrame(inc)

a, b, c, d = st.columns(4)
a.metric("Raw failed logins", raw)
b.metric("Incidents raised", len(inc))
c.metric("Noise reduced", f"{100 * (1 - len(inc) / raw):.1f}%" if raw else "0%")
d.metric("Analyst hours saved", f"{(raw - len(inc)) * mins / 60:.1f}")

if inc:
    st.subheader("Incidents and decisions")
    st.dataframe(df)
    st.bar_chart(df["action"].value_counts())
    st.download_button("Download incidents.json", json.dumps(inc, indent=2),
                       "incidents.json")
else:
    st.info("No incidents found in this log.")

with st.expander("Decision rules"):
    st.markdown(
        "- Successful login after repeated failures: **ESCALATE**\n"
        "- Internal source IP: **REVIEW** (possible compromised host)\n"
        "- No threat-intel result: **REVIEW** (fail safe)\n"
        "- Reputation score 75 or higher: **AUTO_BLOCK** (simulated)\n"
        "- Failures from one IP inside 10 minutes become one incident")
with st.expander("Sample log preview"):
    st.code("\n".join(text.splitlines()[:8]))
