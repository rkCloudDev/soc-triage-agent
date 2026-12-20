"""
SOC Triage Agent - built with Google ADK
Takes a security alert, enriches it, scores it, recommends action.
All data is synthetic. No real customer data.
"""
import json
from datetime import datetime, UTC

# --- Tools (in ADK these become function tools) ---

def enrich_alert(ioc: str, ioc_type: str) -> dict:
    """Simulate enrichment: reputation check for IP/domain/hash."""
    # Synthetic reputation DB for demo
    known_bad = {"185.220.101.5": 95, "evil-malware.com": 92, "a1b2c3hash": 98}
    score = known_bad.get(ioc, 10)
    return {
        "ioc": ioc,
        "ioc_type": ioc_type,
        "reputation_score": score,  # 0-100, higher = more malicious
        "source": "synthetic-threat-intel"
    }

def score_severity(alert: dict, enrichment: dict) -> int:
    """Score 0-100 based on alert type + reputation."""
    base = {"malware": 70, "phishing": 60, "lateral_movement": 85, "data_exfiltration": 90}.get(alert.get("type"), 30)
    return min(100, base + (enrichment["reputation_score"] // 3))

def recommend_action(severity: int) -> dict:
    """Guardrailed recommendation - never auto-blocks."""
    if severity >= 85:
        return {"action": "ESCALATE_TO_ANALYST", "auto_block": False, "reason": "High severity - needs human approval before block"}
    if severity >= 60:
        return {"action": "ISOLATE_HOST_PENDING_APPROVAL", "auto_block": False, "reason": "Medium-high - isolate only after approval"}
    if severity >= 40:
        return {"action": "MONITOR", "auto_block": False, "reason": "Monitor and enrich further"}
    return {"action": "CLOSE_AS_BENIGN", "auto_block": False, "reason": "Low severity"}

def triage_alert(alert: dict) -> dict:
    """Main triage pipeline."""
    enrichment = enrich_alert(alert["ioc"], alert["ioc_type"])
    severity = score_severity(alert, enrichment)
    rec = recommend_action(severity)
    result = {
        "alert_id": alert["alert_id"],
        "timestamp": datetime.now(UTC).isoformat(),
        "severity": severity,
        "enrichment": enrichment,
        **rec,
        "audit_log": f"Triage completed for {alert['alert_id']} with severity {severity}"
    }
    print(json.dumps(result, indent=2))
    return result

# --- Demo ---
if __name__ == "__main__":
    sample_alerts = [
        {"alert_id": "ALT-001", "type": "malware", "ioc": "185.220.101.5", "ioc_type": "ip"},
        {"alert_id": "ALT-002", "type": "phishing", "ioc": "login-update.com", "ioc_type": "domain"},
        {"alert_id": "ALT-003", "type": "lateral_movement", "ioc": "a1b2c3hash", "ioc_type": "hash"},
    ]
    for a in sample_alerts:
        triage_alert(a)
