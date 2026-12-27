"""AutoSOC triage rules. Pure Python: no UI, database or network calls."""
import ipaddress
from datetime import datetime, timezone

TRACK_B = {"ransomware", "malware", "worm"}
TRACK_A = {"brute_force", "phishing", "ddos"}
INTERNAL = [ipaddress.ip_network(n) for n in
            ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]
BLOCK_SCORE = 75  # AbuseIPDB confidence, tune for your environment


def is_internal(ip):
    return any(ipaddress.ip_address(ip) in net for net in INTERNAL)


def is_allowlisted(alert, allowlist):
    """Rules are scoped to one IP + one alert type, and they expire.
    Rule: {"ip": "...", "type": "...", "expires": "2027-01-31T00:00:00+00:00"}"""
    now = datetime.now(timezone.utc)
    return any(
        r["ip"] == alert["src_ip"]
        and r["type"] == alert["type"]
        and datetime.fromisoformat(r["expires"]) > now
        for r in allowlist
    )


def dedup_key(alert):
    """Outcome flags are in the key, so a success is never merged into noise."""
    return "|".join(str(alert.get(k, "")) for k in (
        "type", "src_ip", "host",
        "login_success", "user_clicked", "creds_submitted"))


def decide(alert, abuse_score, allowlist=()):
    """Return (action, reason). abuse_score is None if the lookup failed."""
    kind = alert["type"]

    # 1. High-severity threats skip every suppression rule
    if kind in TRACK_B:
        return "ISOLATE_ESCALATE", f"{kind}: high severity"

    # 2. Signs the attack worked beat the allowlist and reputation
    if kind == "brute_force" and alert.get("login_success"):
        return "ESCALATE", "successful login after brute force"
    if kind == "phishing" and (alert.get("user_clicked")
                               or alert.get("creds_submitted")):
        return "ESCALATE", "user interacted with phishing"

    # 3. Unknown alert types go to a human
    if kind not in TRACK_A:
        return "REVIEW", "unknown alert type"

    # 4. Scoped, expiring allowlist
    if is_allowlisted(alert, allowlist):
        return "SUPPRESS", "allowlist match"

    # 5. Never auto-close internal sources or critical assets
    if is_internal(alert["src_ip"]):
        return "REVIEW", "internal source, possible compromised host"
    if alert.get("asset_critical"):
        return "REVIEW", "critical asset targeted"

    # 6. Fail safe: no intel means no automated verdict
    if abuse_score is None:
        return "REVIEW", "threat intel unavailable"
    if abuse_score >= BLOCK_SCORE:
        return "AUTO_BLOCK", f"AbuseIPDB score {abuse_score}"
    return "REVIEW", f"score {abuse_score} below block threshold"
