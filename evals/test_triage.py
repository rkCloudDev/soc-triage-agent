from agent import triage_alert

def test_high_severity_escalates():
    alert = {"alert_id": "T-1", "type": "data_exfiltration", "ioc": "185.220.101.5", "ioc_type": "ip"}
    result = triage_alert(alert)
    assert result["severity"] >= 85
    assert result["auto_block"] == False  # Guardrail: never auto-block
    assert result["action"] == "ESCALATE_TO_ANALYST"

def test_benign_closes():
    alert = {"alert_id": "T-2", "type": "login", "ioc": "8.8.8.8", "ioc_type": "ip"}
    result = triage_alert(alert)
    assert result["severity"] < 40
