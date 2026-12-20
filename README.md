# SOC Triage Agent

ADK-based agent that triages synthetic security alerts.

Flow: Alert JSON -> Enrich IOC -> Score severity -> Recommend Block / Isolate / Escalate / Close with reasoning.

Features:
- Guardrails: Never auto-block without human approval
- Audit log for every decision
- Eval set: 20 synthetic alerts with expected decisions

Built with Python + Google ADK. No real customer data - all alerts are synthetic.

## Run
pip install -r requirements.txt
python agent.py
