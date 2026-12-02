"""A tiny fake triage-agents tree (synthetic) so tests do not depend on the real project."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

RUN = "run-20261202T000000000000Z-baseline"


def _hash(alert_id, run_id, kind, target):
    body = json.dumps({"alert_id": alert_id, "run_id": run_id, "kind": kind, "target": target}, sort_keys=True)
    return hashlib.sha256(body.encode()).hexdigest()


def action(alert_id, kind, target, run_id=RUN):
    hx = _hash(alert_id, run_id, kind, target)
    return {"action_hash": hx, "action_id": "ACT-" + hx[:12], "alert_id": alert_id, "kind": kind,
            "proposed_at": "2026-12-02T00:00:00Z", "reason": "test", "run_id": run_id,
            "status": "pending_approval", "target": target}


def write_jsonl(p: Path, rows):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows))


def make_triage_root(base: Path, description: str = "Sign-in from 203.0.113.66") -> dict:
    root = base / "triage-agents"
    (root / "triage").mkdir(parents=True)
    (root / "triage" / "approval.py").write_text(
        'AGENT_IDENTITIES = frozenset({"judge", "system", "planner"})\n'
        'raise RuntimeError("this module must be parsed, never imported")\n')
    (root / "data").mkdir()
    (root / "data" / "alerts.json").write_text(json.dumps([
        {"AlertId": "A01", "AlertType": "anomalous_signin", "AlertName": "Anomalous sign-in location", "Severity": "High",
         "TimeGenerated": "2026-11-16T09:05:00Z", "Entities": {"user": "u@corp.example", "ip": "203.0.113.66"},
         "Description": description}]))
    (root / "data" / "labels.json").write_text(json.dumps(
        {"A01": {"label": "true_positive", "rationale": "r", "evidence": [{"table": "SigninLogs", "row_id": "SI-1"}]}}))
    write_jsonl(root / "data" / "fixture" / "SigninLogs.jsonl", [
        {"RowId": "SI-1", "UserPrincipalName": "u@corp.example"},
        {"RowId": "SI-2", "UserPrincipalName": "u@corp.example"},
        {"RowId": "SI-999", "UserPrincipalName": "uncited@corp.example"}])
    run = root / "runs" / RUN
    acts = [action("A01", "revoke_sessions", "u@corp.example"), action("A01", "block_ip", "203.0.113.66"),
            action("A01", "disable_account", "u@corp.example"), action("A01", "isolate_device", "WS-1")]
    # tamper with the last one after proposal: its stored hash no longer matches the target
    acts[3] = {**acts[3], "target": "SRV-PAYROLL01"}
    write_jsonl(run / "approval_queue.jsonl", acts)
    write_jsonl(run / "approval_ledger.jsonl", [
        {"action_id": acts[0]["action_id"], "action_hash": acts[0]["action_hash"], "approver": "Pat Reviewer",
         "decision": "approved", "note": "", "decided_at": "2026-12-02T00:01:00Z"},
        {"action_id": acts[1]["action_id"], "action_hash": acts[1]["action_hash"], "approver": "Pat Reviewer",
         "decision": "rejected", "note": "", "decided_at": "2026-12-02T00:02:00Z"},
        {"action_id": acts[2]["action_id"], "action_hash": acts[2]["action_hash"], "approver": "Judge",
         "decision": "approved", "note": "", "decided_at": "2026-12-02T00:03:00Z"}])
    write_jsonl(run / "results.jsonl", [{
        "alert_id": "A01", "alert_type": "anomalous_signin", "plan": ["user_signin_history"], "plan_notes": [],
        "workers": [{"step": "user_signin_history", "status": "ok", "error": None, "rows_read": 2, "duration_ms": 0,
                     "signals": [{"name": "mfa_denied_burst", "polarity": "malicious", "severity": "high",
                                  "detail": "d", "entity": "u@corp.example", "rows": ["SI-2"]}]}],
        "proposal": {"verdict": "true_positive", "confidence": 0.9, "rationale": "x", "suggested_actions": []},
        "model": "stub-rules-v1", "model_error": None, "final_verdict": "true_positive", "confidence": 0.9,
        "overrides": [], "contradictions": [], "injection_flags": [], "dropped_actions": [], "cited_rows": ["SI-2"],
        "handoff_note": "note", "duration_ms": 1, "actions": [], "run_id": RUN}])
    (run / "metrics.json").write_text(json.dumps({
        "meta": {"run_id": RUN, "model": "stub-rules-v1", "faults": {}, "timeout_s": 2.0}, "alerts": 1,
        "strict_accuracy": 1.0, "routed_accuracy": 1.0, "escalation_recall": 1.0, "tp_recall": 1.0,
        "missed_malicious": 0, "human_review_rate": 0.0,
        "per_alert": [{"alert_id": "A01", "strict_ok": True, "routed_ok": True, "evidence_recall": 1.0}]}))
    (root / ".env").write_text("SECRET_SHOULD_NEVER_BE_READ=1\n")
    return {"root": root, "run": run, "actions": acts}


def tree_state(root: Path) -> dict:
    """Every file under root with its size and mtime, to prove nothing was written."""
    return {str(p.relative_to(root)): (p.stat().st_size, p.stat().st_mtime_ns)
            for p in sorted(root.rglob("*")) if p.is_file()}
