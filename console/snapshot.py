"""Collect the three projects' current outputs into one JSON-serialisable snapshot.

Everything here only READS. It never imports or runs code from the source
projects, never writes into them, and reads only the specific output files
named below (no globbing into arbitrary files, never a `.env`).

The snapshot is used two ways:
  * `python3 -m console.build` bundles it into site/data/snapshot.js (static demo)
  * `python3 -m console.serve` rebuilds it on each request (local live mode)
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

HOME_DEV = Path.home() / "Developer"
DEFAULT_ROOTS = {
    "triage": HOME_DEV / "triage-agents",
    "rag": HOME_DEV / "detection-rag",
    "homelab": HOME_DEV / "detection-homelab",
}

GITHUB_PROFILE = "https://github.com/kekoag6"
# Link only. Titles are the repository names; nothing is copied from the repositories.
PUBLISHED_INVESTIGATIONS = [
    "Threat-Hunt-PHP2Shell-Hartwell",
    "Threat-Hunt-QUARTZFANG-SemiCrest",
    "Threat-Hunt-Harborlight-Dental",
    "Threat-Hunting-Scenario-TideGlass",
    "Threat-Hunt-Meridian-Healthcare",
    "Incident-Response-Cryptojacking",
    "Honeynet-MySQL-Ransomware-Incident",
    "Endpoint-Forensic-Triage-MDE",
]

# The snapshot is public-facing in static mode. A build fails if any of these appear.
DENYLIST = [
    r"log\s*\(\s*n\s*\)", r"\blogn\b", r"internship", r"job[\s_-]*search", r"\bemployer\b",
    r"relocat", r"/Users/", r"kekoagiron", r"-----BEGIN [A-Z ]*PRIVATE KEY",
    r"\bsk-[A-Za-z0-9]{16,}", r"\bghp_[A-Za-z0-9]{20,}", r"\bAKIA[0-9A-Z]{16}\b", r"api[_-]?key\s*[:=]",
]

RUN_DIR_RE = re.compile(r"^run-[A-Za-z0-9_.-]{1,120}$")


class PrivacyViolation(Exception):
    pass


# ---------------------------------------------------------------- helpers

def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe_path(p: Path) -> Path:
    if p.name.startswith(".env"):
        raise PermissionError(f"refusing to read {p.name}")
    return p


def read_json(p: Path, default=None):
    p = _safe_path(Path(p))
    if not p.is_file():
        return default
    with p.open(encoding="utf-8") as fh:
        return json.load(fh)


def read_jsonl(p: Path) -> list[dict]:
    p = _safe_path(Path(p))
    if not p.is_file():
        return []
    out = []
    with p.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def _head_from_files(root: Path) -> str | None:
    """Short HEAD commit read straight from .git (no subprocess)."""
    git = root / ".git"
    try:
        head = (git / "HEAD").read_text(encoding="utf-8").strip()
        if head.startswith("ref: "):
            ref = head[5:]
            ref_file = git / ref
            if ref_file.is_file():
                return ref_file.read_text(encoding="utf-8").strip()[:7]
            packed = git / "packed-refs"
            if packed.is_file():
                for line in packed.read_text(encoding="utf-8").splitlines():
                    if line.endswith(" " + ref):
                        return line.split()[0][:7]
            return None
        return head[:7]
    except OSError:
        return None


def git_state(root: Path, check_dirty: bool = True) -> dict:
    """HEAD commit, and (static build only) whether the working tree has uncommitted changes.

    The dirty check runs `git status` read-only with optional locks off. The live server
    passes check_dirty=False so the only process it ever starts is triage's approve CLI.
    """
    state = {"commit": _head_from_files(Path(root)), "dirty": None}
    if check_dirty:
        env = {**os.environ, "GIT_OPTIONAL_LOCKS": "0"}
        try:
            r = subprocess.run(["git", "-C", str(root), "status", "--porcelain", "--untracked-files=no"],
                               capture_output=True, text=True, timeout=10, env=env)
            if r.returncode == 0:
                state["dirty"] = bool(r.stdout.strip())
        except (OSError, subprocess.SubprocessError):
            pass
    return state


# ---------------------------------------------------------------- triage

def _action_hash(entry: dict) -> str:
    # Mirrors triage.approval.ProposedAction.action_hash (recomputed here, not imported).
    body = json.dumps({"alert_id": entry.get("alert_id"), "run_id": entry.get("run_id"), "kind": entry.get("kind"),
                       "target": entry.get("target")}, sort_keys=True)
    return hashlib.sha256(body.encode()).hexdigest()


def agent_identities(triage_root: Path) -> list[str]:
    """Read AGENT_IDENTITIES from triage/approval.py by parsing (never importing) it."""
    src = _safe_path(triage_root / "triage" / "approval.py")
    if not src.is_file():
        return []
    tree = ast.parse(src.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(getattr(t, "id", None) == "AGENT_IDENTITIES" for t in node.targets):
            for sub in ast.walk(node.value):
                if isinstance(sub, (ast.Set, ast.List, ast.Tuple)):
                    return sorted(e.value for e in sub.elts if isinstance(e, ast.Constant) and isinstance(e.value, str))
    return []


def execute_gate(entry: dict, decisions: list[dict], agents: set[str]) -> dict:
    """What `python3 -m triage execute` would say for this action, computed from the files.

    Mirrors DryRunExecutor.check. The console never calls `execute`.
    """
    if _action_hash(entry) != entry.get("action_hash"):
        return {"ok": False, "reason": "queue entry changed after it was proposed"}
    if not decisions:
        return {"ok": False, "reason": "no approval record"}
    latest = decisions[-1]
    if latest.get("decision") != "approved":
        return {"ok": False, "reason": f"latest decision is {latest.get('decision')!r}"}
    if latest.get("action_hash") != entry.get("action_hash"):
        return {"ok": False, "reason": "approval was given for a different version of this action"}
    who = str(latest.get("approver", "")).strip()
    if not who or who.lower() in agents:
        return {"ok": False, "reason": f"approver {who!r} is not a human identity"}
    return {"ok": True, "reason": "approved by a non-agent identity for this exact action hash"}


def _run_kind(meta: dict) -> tuple[str, str]:
    faults = (meta or {}).get("faults") or {}
    if not faults:
        return "baseline", "Baseline"
    label = ", ".join(f"{k} {v}" for k, v in sorted(faults.items()))
    return "fault", f"Fault: {label}"


def _metrics_summary(m: dict) -> dict:
    keys = ["alerts", "strict_accuracy", "routed_accuracy", "escalation_recall", "tp_recall", "benign_recall",
            "missed_malicious", "missed_malicious_ids", "false_close_rate", "human_review_rate", "needs_human_review",
            "evidence_recall", "label_counts", "confusion"]
    return {k: m.get(k) for k in keys if k in m}


def collect_run(run_dir: Path, agents: set[str]) -> dict | None:
    metrics = read_json(run_dir / "metrics.json")
    results = read_jsonl(run_dir / "results.jsonl")
    if metrics is None and not results:
        return None
    queue = read_jsonl(run_dir / "approval_queue.jsonl")
    ledger = read_jsonl(run_dir / "approval_ledger.jsonl")
    executed = read_jsonl(run_dir / "executed.jsonl")
    meta = (metrics or {}).get("meta", {})
    kind, label = _run_kind(meta)
    per_alert = {p["alert_id"]: p for p in (metrics or {}).get("per_alert", [])}

    actions = []
    for e in queue:
        decisions = [d for d in ledger if d.get("action_id") == e.get("action_id")]
        ex = [x for x in executed if x.get("action_id") == e.get("action_id")]
        actions.append({
            **{k: e.get(k) for k in ("action_id", "alert_id", "kind", "target", "reason", "proposed_at", "status")},
            "decisions": decisions,
            "latest": decisions[-1]["decision"] if decisions else "pending",
            "gate": execute_gate(e, decisions, agents),
            "executed": ex,
        })

    alerts = []
    for r in results:
        pa = per_alert.get(r["alert_id"], {})
        alerts.append({
            "alert_id": r["alert_id"],
            "alert_type": r.get("alert_type"),
            "plan": r.get("plan", []),
            "plan_notes": r.get("plan_notes", []),
            "workers": r.get("workers", []),
            "proposal": r.get("proposal"),
            "model": r.get("model"),
            "model_error": r.get("model_error"),
            "final_verdict": r.get("final_verdict"),
            "confidence": r.get("confidence"),
            "overrides": r.get("overrides", []),
            "contradictions": r.get("contradictions", []),
            "injection_flags": r.get("injection_flags", []),
            "dropped_actions": r.get("dropped_actions", []),
            "cited_rows": r.get("cited_rows", []),
            "handoff_note": r.get("handoff_note", ""),
            "duration_ms": r.get("duration_ms"),
            "strict_ok": pa.get("strict_ok"),
            "routed_ok": pa.get("routed_ok"),
            "evidence_recall": pa.get("evidence_recall"),
        })
    return {
        "run_id": run_dir.name,
        "kind": kind,
        "label": label,
        "meta": meta,
        "metrics": _metrics_summary(metrics or {}),
        "alerts": alerts,
        "actions": actions,
        "ledger": ledger,
        "executed": executed,
        "has_ledger": bool(ledger),
    }


def list_run_dirs(runs_dir: Path) -> list[Path]:
    if not runs_dir.is_dir():
        return []
    return sorted(p for p in runs_dir.iterdir() if p.is_dir() and RUN_DIR_RE.match(p.name))


def _load_rows(fixture_dir: Path, wanted: set[str]) -> dict:
    rows = {}
    if not fixture_dir.is_dir() or not wanted:
        return rows
    for f in sorted(fixture_dir.glob("*.jsonl")):
        for row in read_jsonl(f):
            rid = row.get("RowId")
            if rid in wanted:
                rows[rid] = {"table": f.stem, "row": row}
    return rows


def collect_triage(root: Path, runs_dir: Path | None = None, check_dirty: bool = True) -> dict:
    root = Path(root)
    runs_dir = Path(runs_dir) if runs_dir else root / "runs"
    agents = set(agent_identities(root))
    alerts_list = read_json(root / "data" / "alerts.json", []) or []
    labels = read_json(root / "data" / "labels.json", {}) or {}

    runs = [r for r in (collect_run(d, agents) for d in list_run_dirs(runs_dir)) if r]

    wanted: set[str] = set()
    for lab in labels.values():
        wanted.update(e.get("row_id") for e in lab.get("evidence", []))
    for run in runs:
        for a in run["alerts"]:
            wanted.update(a["cited_rows"])
            for w in a["workers"]:
                for s in w.get("signals", []):
                    wanted.update(s.get("rows", []))
            for fl in a["injection_flags"]:
                loc = fl.get("location", "")
                parts = loc.split(".")
                if len(parts) >= 2:
                    wanted.add(parts[1])
    wanted.discard(None)

    reports = []
    rep_dir = root / "reports"
    if rep_dir.is_dir():
        for f in sorted(rep_dir.glob("*.metrics.json")):
            m = read_json(f, {})
            kind, label = _run_kind(m.get("meta", {}))
            reports.append({"name": f.name.replace(".metrics.json", ""), "kind": kind, "label": label,
                            "run_id": m.get("meta", {}).get("run_id"), "metrics": _metrics_summary(m)})

    return {
        "source": {"project": "triage-agents", **git_state(root, check_dirty)},
        "alerts": {a["AlertId"]: a for a in alerts_list},
        "labels": labels,
        "rows": _load_rows(root / "data" / "fixture", wanted),
        "runs": runs,
        "reports": reports,
        "agent_identities": sorted(agents),
        "stubbed": "The planner and judge are StubModel (rule-based Python, model id stub-rules-v1), not an LLM. "
                   "Workers are real code over a synthetic log fixture. The executor only logs dry runs.",
    }


# ---------------------------------------------------------------- detection-rag (headline only in milestone 1)

def collect_rag(root: Path, check_dirty: bool = True) -> dict:
    root = Path(root)
    res_dir = root / "eval" / "results"
    sets: dict[str, dict] = {}
    if res_dir.is_dir():
        for sub in sorted(p for p in res_dir.iterdir() if p.is_dir()):
            for f in sorted(sub.glob("*.json")):
                data = read_json(f, {}) or {}
                if isinstance(data.get("overall"), dict):
                    sets.setdefault(sub.name, {})[f.stem] = data["overall"]
        for f in sorted(res_dir.glob("*.json")):  # milestone-1 layout: eval/results/bm25.json
            data = read_json(f, {}) or {}
            if isinstance(data.get("overall"), dict):
                sets.setdefault("dev", {}).setdefault(f.stem, data["overall"])
    tests = 0
    tdir = root / "tests"
    if tdir.is_dir():
        for f in sorted(tdir.glob("test_*.py")):
            tests += len(re.findall(r"^\s*def test_", f.read_text(encoding="utf-8"), flags=re.M))
    return {"source": {"project": "detection-rag", **git_state(root, check_dirty)} if root.is_dir() else {"project": "detection-rag"},
            "eval_sets": sets, "tests_defined": tests,
            "stubbed": "Generation is a deterministic extractive stub; no language model is called. The corpus is "
                       "synthetic, written in the format of public detection sources."}


# ---------------------------------------------------------------- detection-homelab (headline only in milestone 1)

def _md_row(text: str, key: str) -> str | None:
    m = re.search(rf"^\|\s*{re.escape(key)}\s*\|\s*(.+?)\s*\|\s*$", text, flags=re.M)
    return m.group(1) if m else None


def _plain(md: str | None) -> str | None:
    if md is None:
        return None
    md = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", md)
    return md.replace("**", "").replace("`", "")


def collect_homelab(root: Path, check_dirty: bool = True) -> dict:
    root = Path(root)
    ex_dir = root / "exercises"
    evidence = [p.name for p in (root / "evidence").iterdir()] if (root / "evidence").is_dir() else []
    exercises = []
    if ex_dir.is_dir():
        for d in sorted(p for p in ex_dir.iterdir() if p.is_dir()):
            readme = d / "README.md"
            text = readme.read_text(encoding="utf-8") if readme.is_file() else ""
            title = re.search(r"^#\s+(.+)$", text, flags=re.M)
            ex_id = d.name.split("-")[0].upper()
            has_evidence = any(e.upper().startswith(ex_id) for e in evidence)
            exercises.append({
                "id": ex_id, "slug": d.name,
                "title": _plain(title.group(1)) if title else d.name,
                "attack": _plain(_md_row(text, "ATT&CK")),
                "host": _plain(_md_row(text, "Host")),
                "detections": _plain(_md_row(text, "Detections")),
                "status": "built" if has_evidence else "planned",
            })
    return {"source": {"project": "detection-homelab", **git_state(root, check_dirty)} if root.is_dir() else {"project": "detection-homelab"},
            "exercises": exercises,
            "stubbed": "Planned and scripted only. Nothing has been installed or run, so no exercise has telemetry yet."}


# ---------------------------------------------------------------- whole snapshot

def build_snapshot(roots: dict | None = None, runs_dir: Path | None = None, mode: str = "static") -> dict:
    roots = {**DEFAULT_ROOTS, **(roots or {})}
    check_dirty = mode != "live"  # the live server starts no process except the approve CLI
    snap = {
        "schema": 1,
        "generated_at": _now(),
        "mode": mode,
        "data_notice": "All data is synthetic or self-authored. No real tenant, customer or workplace data.",
        "links": {"github": GITHUB_PROFILE,
                  "investigations": [{"name": n, "url": f"{GITHUB_PROFILE}/{n}"} for n in PUBLISHED_INVESTIGATIONS]},
        "triage": collect_triage(roots["triage"], runs_dir, check_dirty),
        "rag": collect_rag(roots["rag"], check_dirty),
        "homelab": collect_homelab(roots["homelab"], check_dirty),
    }
    check_privacy(snap)
    return snap


def check_privacy(snap: dict) -> None:
    text = json.dumps(snap)
    for pat in DENYLIST:
        m = re.search(pat, text, flags=re.I)
        if m:
            raise PrivacyViolation(f"snapshot contains a denied pattern {pat!r} near {text[max(0, m.start()-40):m.end()+40]!r}")
