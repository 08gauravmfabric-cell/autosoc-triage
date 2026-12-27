# AutoSOC: L1 Alert Triage & Noise Reduction

**Live demo:** https://autosoc-triage.streamlit.app/

A SOC L1 automation prototype that turns floods of SSH failed-login
events into a few triaged incidents, with a decision and a reason for each.

## What it does
- Groups failed logins from one IP inside a 10-minute window into one incident
- Escalates when a login succeeds after repeated failures
- Sends internal-source alerts to human review (possible compromised host)
- Fails safe: no threat-intel result means a human reviews it
- Tags incidents with MITRE ATT&CK T1110 (Brute Force)
- Accepts an uploaded real `auth.log` for the same analysis

## Sample result (simulated data)
245 raw failed logins became 4 incidents (98.4% noise reduction).

## Honest limits
- The built-in sample logs and IP reputation scores are **simulated**
- Blocking actions are simulated; nothing is actually blocked
- Hours saved is an estimate based on an adjustable minutes-per-alert assumption
- Currently covers SSH brute force only
- Public demo: do not upload sensitive or production logs.
## Roadmap
Phishing email triage, DoS/DDoS request-rate detection, live
AbuseIPDB enrichment, Discord alerts for high-severity events.

## Stack
Python, Streamlit, pandas. Built and deployed from a phone at zero cost.
