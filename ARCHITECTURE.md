# Architecture

Alert -> Enrich -> Score -> Recommend

Design decisions:
1. Code decides, model advises: Severity scoring and guardrails are deterministic code, not LLM output. LLM is only used for explanation.
2. Human-in-loop: `auto_block` is always False. High-severity actions require analyst approval.
3. Audit-first: Every decision writes an audit log with alert_id, severity, and reason.

Why: In security, a wrong auto-block is worse than a slow triage. Guardrails belong in code, not in prompts.
