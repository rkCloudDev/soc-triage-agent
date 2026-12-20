## Sample Run - Verified 20 Dec 2026

Command: `python agent.py`

ALT-001 (malware, 185.220.101.5) -> severity 100 -> ESCALATE_TO_ANALYST, auto_block False
ALT-002 (phishing, login-update.com) -> severity 63 -> ISOLATE_HOST_PENDING_APPROVAL, auto_block False
ALT-003 (lateral_movement, a1b2c3hash) -> severity 100 -> ESCALATE_TO_ANALYST, auto_block False

Guardrail verified: auto_block is False in all cases. No containment without human approval.
