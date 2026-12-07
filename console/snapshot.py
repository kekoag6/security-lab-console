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
import importlib.util
import json
import os
import re
import subprocess
import sys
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
# Generic patterns ship with the code: local paths, private keys and common token formats.
BASE_DENYLIST = [
    r"/Users/", r"/home/[a-z]", r"-----BEGIN [A-Z ]*PRIVATE KEY",
    r"\bsk-[A-Za-z0-9]{16,}", r"\bghp_[A-Za-z0-9]{20,}", r"\bAKIA[0-9A-Z]{16}\b", r"api[_-]?key\s*[:=]",
]
# Personal patterns (names of people, places or projects that must never appear) live in
# console/privacy.local.txt, one regular expression per line, which git ignores. Keeping them out of
# the source means publishing the code does not publish the list.
LOCAL_DENYLIST_FILE = Path(__file__).with_name("privacy.local.txt")


def load_local_denylist(path: Path = LOCAL_DENYLIST_FILE) -> list[str]:
    if not path.is_file():
        return []
    pats = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines()]
    pats = [p for p in pats if p and not p.startswith("#")]
    for p in pats:
        re.compile(p)  # a typo in the local list must fail loudly, not silently match nothing
    return pats


DENYLIST = BASE_DENYLIST + load_local_denylist()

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


STUB_MODEL = "stub-rules-v1"
DEFAULT_DATASET = "data"


def _dataset_name(root: Path, meta: dict) -> str:
    """Which data set a run used, as a path relative to the triage-agents root ("data", "data/heldout").
    Absolute paths in run metadata are reduced to this relative name and never copied into the snapshot."""
    raw = (meta or {}).get("data")
    if not raw:
        return DEFAULT_DATASET
    p = Path(str(raw))
    if not p.is_absolute():
        p = Path(root) / p
        # A run started with a bare set name ("heldout9") means the set under data/.
        alt = Path(root) / DEFAULT_DATASET / str(raw)
        if not (p / "alerts.json").is_file() and (alt / "alerts.json").is_file():
            p = alt
    try:
        return p.resolve().relative_to(Path(root).resolve()).as_posix()
    except (ValueError, OSError):
        return "unknown"


def _run_kind(meta: dict, dataset: str = DEFAULT_DATASET, in_progress: bool = False) -> tuple[str, str]:
    faults = (meta or {}).get("faults") or {}
    model = (meta or {}).get("model") or STUB_MODEL
    parts = []
    if model != STUB_MODEL:
        parts.append("Local model " + model.split(":", 1)[1] if model.startswith("ollama:") else "Model " + model)
    if faults:
        parts.append("fault: " + ", ".join(f"{k} {v}" for k, v in sorted(faults.items())))
    if dataset != DEFAULT_DATASET:
        parts.append("held-out set" if dataset.endswith("heldout") else f"data set {dataset}")
    if not parts:
        parts.append("baseline")
    label = ", ".join(parts)
    label = label[0].upper() + label[1:]
    if in_progress:
        label += " (in progress)"
    kind = "fault" if faults else ("model" if model != STUB_MODEL else ("heldout" if dataset != DEFAULT_DATASET else "baseline"))
    return kind, label


def _safe_meta(meta: dict, dataset: str) -> dict:
    keep = {k: meta.get(k) for k in ("run_id", "model", "faults", "timeout_s") if k in (meta or {})}
    keep["dataset"] = dataset
    return keep


def _metrics_summary(m: dict) -> dict:
    keys = ["alerts", "strict_accuracy", "routed_accuracy", "escalation_recall", "tp_recall", "benign_recall",
            "missed_malicious", "missed_malicious_ids", "false_close_rate", "human_review_rate", "needs_human_review",
            "evidence_recall", "label_counts", "confusion"]
    return {k: m.get(k) for k in keys if k in m}


def collect_run(run_dir: Path, agents: set[str], root: Path | None = None) -> dict | None:
    metrics = read_json(run_dir / "metrics.json")
    results = read_jsonl(run_dir / "results.jsonl")
    if metrics is None and not results:
        return None
    queue = read_jsonl(run_dir / "approval_queue.jsonl")
    ledger = read_jsonl(run_dir / "approval_ledger.jsonl")
    executed = read_jsonl(run_dir / "executed.jsonl")
    raw_meta = (metrics or {}).get("meta", {})
    if not raw_meta.get("model") and results:
        raw_meta = {**raw_meta, "model": results[0].get("model")}
    dataset = _dataset_name(root or run_dir.parent.parent, raw_meta)
    in_progress = metrics is None
    kind, label = _run_kind(raw_meta, dataset, in_progress)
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
        "dataset": dataset,
        "in_progress": in_progress,
        "meta": _safe_meta(raw_meta, dataset),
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


def _wanted_rows(labels: dict, runs: list[dict]) -> set[str]:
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
                parts = fl.get("location", "").split(".")
                if len(parts) >= 2:
                    wanted.add(parts[1])
    wanted.discard(None)
    return wanted


def collect_triage(root: Path, runs_dir: Path | None = None, check_dirty: bool = True) -> dict:
    root = Path(root)
    runs_dir = Path(runs_dir) if runs_dir else root / "runs"
    agents = set(agent_identities(root))
    runs = [r for r in (collect_run(d, agents, root) for d in list_run_dirs(runs_dir)) if r]

    datasets = {}
    for name in sorted({DEFAULT_DATASET, *(r["dataset"] for r in runs)} - {"unknown"}):
        ddir = root / name
        alerts_list = read_json(ddir / "alerts.json", []) or []
        labels = read_json(ddir / "labels.json", {}) or {}
        ds_runs = [r for r in runs if r["dataset"] == name]
        datasets[name] = {"alerts": {a["AlertId"]: a for a in alerts_list}, "labels": labels,
                          "rows": _load_rows(ddir / "fixture", _wanted_rows(labels, ds_runs))}

    reports = []
    rep_dir = root / "reports"
    if rep_dir.is_dir():
        for f in sorted(rep_dir.glob("*.metrics.json")):
            m = read_json(f, {})
            meta = m.get("meta", {})
            kind, label = _run_kind(meta, _dataset_name(root, meta))
            reports.append({"name": f.name.replace(".metrics.json", ""), "kind": kind, "label": label,
                            "run_id": meta.get("run_id"), "metrics": _metrics_summary(m)})

    models = sorted({r["meta"].get("model") for r in runs if r["meta"].get("model")})
    return {
        "source": {"project": "triage-agents", **git_state(root, check_dirty)},
        "datasets": datasets,
        "runs": runs,
        "reports": reports,
        "models": models,
        "agent_identities": sorted(agents),
        "stubbed": "Runs marked stub-rules-v1 use StubModel (rule-based Python). Runs marked ollama:* use a local model "
                   "through triage-agents' PromptedModel. Workers are real code over a synthetic log fixture. The "
                   "executor only logs dry runs.",
    }


# ---------------------------------------------------------------- detection-rag

RAG_QUESTION_FILES = {"dev": "questions.jsonl", "heldout": "questions_heldout.jsonl", "public": "questions_public.jsonl"}
PROBE = Path(__file__).resolve().parent / "rag_probe.py"


def _rag_variant(data: dict, questions: dict) -> dict:
    per_q = []
    for q in data.get("per_question", []):
        meta = questions.get(q.get("id"), {})
        per_q.append({"id": q.get("id"), "question": meta.get("question", ""), "tags": q.get("tags", []),
                      "answerable": bool(meta.get("relevant")) if meta else ("rr" in q),
                      "confidence": q.get("confidence"), "rr": q.get("rr"),
                      "recall@5": q.get("recall@5"), "top5": (q.get("top5") or [])[:5]})
    return {"overall": data.get("overall", {}), "slices": data.get("slices", {}), "refusal": data.get("refusal", {}),
            "capped_recall": data.get("capped_recall", False), "per_question": per_q}


def numpy_path() -> str | None:
    """The directory this interpreter imports numpy from, if it has numpy.

    detection-rag's dense and hybrid retrievers (and the tests that use them) need numpy, which is installed
    outside the standard library (here, in the user site-packages). The probe runs with user site-packages
    off (-s, PYTHONNOUSERSITE), so it is handed just that directory on PYTHONPATH: no .pth files in it run."""
    spec = importlib.util.find_spec("numpy")
    if not spec or not spec.origin:
        return None
    return str(Path(spec.origin).resolve().parent.parent)


def run_rag_probe(root: Path, mode: str) -> dict:
    """Run console/rag_probe.py against detection-rag (read-only, no bytecode). Static build only."""
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1",
           "HOME": os.environ.get("HOME", "/tmp"), "LANG": "C.UTF-8"}
    if numpy_path():
        env["PYTHONPATH"] = numpy_path()
    args = [sys.executable, "-B", "-s", str(PROBE)] + (["tests"] if mode == "tests" else []) + [str(root)]
    try:
        r = subprocess.run(args, cwd=str(root), env=env, capture_output=True, text=True, timeout=180)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}
    if r.returncode != 0:
        return {"error": (r.stderr or r.stdout).strip()[-600:]}
    try:
        return {**json.loads(r.stdout), "ran_at": _now()}
    except json.JSONDecodeError as exc:
        return {"error": f"probe output was not JSON: {exc}"}


def collect_rag(root: Path, check_dirty: bool = True, probe: dict | None = None) -> dict:
    """Eval results are read from files. `probe` carries the example queries and security-test outcomes:
    the static build runs the probe; the live server passes in the copy bundled by the last build."""
    root = Path(root)
    res_dir = root / "eval" / "results"
    sets: dict[str, dict] = {}
    questions: dict[str, dict] = {}
    for name, fname in RAG_QUESTION_FILES.items():
        questions[name] = {q.get("id"): q for q in read_jsonl(root / "eval" / fname)}
    if res_dir.is_dir():
        for sub in sorted(p for p in res_dir.iterdir() if p.is_dir()):
            for f in sorted(sub.glob("*.json")):
                data = read_json(f, {}) or {}
                if isinstance(data.get("overall"), dict):
                    sets.setdefault(sub.name, {})[f.stem] = _rag_variant(data, questions.get(sub.name, {}))
        for f in sorted(res_dir.glob("*.json")):  # milestone-1 layout: eval/results/bm25.json
            data = read_json(f, {}) or {}
            if isinstance(data.get("overall"), dict):
                sets.setdefault("dev", {}).setdefault(f.stem, _rag_variant(data, questions["dev"]))
    tests = 0
    tdir = root / "tests"
    if tdir.is_dir():
        for f in sorted(tdir.glob("test_*.py")):
            tests += len(re.findall(r"^\s*def test_", f.read_text(encoding="utf-8"), flags=re.M))
    probe = probe or {}
    return {"source": {"project": "detection-rag", **git_state(root, check_dirty)} if root.is_dir() else {"project": "detection-rag"},
            "eval_sets": sets, "tests_defined": tests,
            "set_notes": {"dev": "Tuned on. Same author wrote the questions and the documents, so it flatters.",
                          "heldout": "Written separately and never tuned on. The honest synthetic number.",
                          "public": "Real public corpus (SigmaHQ, Azure-Sentinel, ATT&CK). Recall capped at "
                                    "min(k, number relevant) because many questions have dozens of matching rules."},
            "walkthrough": collect_rag_walkthrough(root),
            "examples": probe.get("examples"), "corpus": probe.get("corpus"), "probe_ran_at": probe.get("ran_at"),
            "probe_error": probe.get("error"),
            "security_tests": probe.get("security_tests"),
            "stubbed": "Generation is a deterministic extractive stub; no language model is called. Example queries run "
                       "against the committed synthetic corpus."}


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
    # Three of the owner's own homelab files, for the annotated script-reading lessons (read-only copies).
    files = {}
    for key, rel, max_lines in (("sigma_ex01", "detections/sigma/ex01_lsass_dump_comsvcs_proc_creation.yml", 80),
                                ("kql_ex01", "detections/kql/ex01_lsass_dump_comsvcs.kql", 120),
                                ("wazuh_setup", "scripts/linux/10-wazuh-server.sh", 48)):
        f = _safe_path(root / rel)
        if f.is_file():
            files[key] = {"path": rel, "text": "\n".join(f.read_text(encoding="utf-8").splitlines()[:max_lines])}
    return {"source": {"project": "detection-homelab", **git_state(root, check_dirty)} if root.is_dir() else {"project": "detection-homelab"},
            "exercises": exercises, "files": files, "guide": collect_guide(root),
            "stubbed": "Planned and scripted only. Nothing has been installed or run, so no exercise has telemetry yet."}


GUIDE_STATUSES = ("done", "current", "todo")


def collect_guide(root: Path, rel: str = "guide/lab-guide.json", label: str = "The lab guide",
                  project: str = "detection-homelab") -> dict | None:
    """A sibling project's step-by-step guide, read-only and whitelisted: only the fields the guide pages
    render, every value coerced to plain text. Defaults to detection-homelab's guide/lab-guide.json;
    detection-rag's guide/walkthrough.json uses the same schema."""
    try:
        g = read_json(Path(root) / rel)
    except (ValueError, UnicodeDecodeError):
        return {"error": f"{label} was left out of this build: {rel} in {project} is not valid JSON."}
    if not isinstance(g, dict) or not isinstance(g.get("parts"), list):
        return None
    txt = lambda v: "" if v is None else str(v)[:2000]
    strs = lambda xs: [txt(x) for x in xs[:40] if isinstance(x, (str, int, float))] if isinstance(xs, list) else []
    pairs = lambda d, keys: {str(k): {f: txt((v or {}).get(f)) for f in keys} for k, v in list((d or {}).items())[:60]
                             if isinstance(v, dict)} if isinstance(d, dict) else {}
    parts = []
    for p in g["parts"][:40]:
        if not isinstance(p, dict):
            continue
        steps = []
        for st in (p.get("steps") or [])[:60]:
            if not isinstance(st, dict) or not st.get("id"):
                continue
            cmd = st.get("cmd") if isinstance(st.get("cmd"), dict) and st["cmd"].get("text") else None
            steps.append({
                "id": txt(st["id"]), "title": txt(st.get("title")), "where": txt(st.get("where")),
                "status": st.get("status") if st.get("status") in GUIDE_STATUSES else "todo",
                "owner_only": bool(st.get("owner_only")), "why": txt(st.get("why")),
                "do": strs(st.get("do")), "see": strs(st.get("see")), "read": strs(st.get("read")),
                "watch": strs(st.get("watch")), "skills": strs(st.get("skills")), "files": strs(st.get("files")),
                "cmd": {"shell": txt(cmd.get("shell") or "bash"), "text": txt(cmd.get("text"))} if cmd else None,
            })
        parts.append({"id": txt(p.get("id")), "title": txt(p.get("title")), "goal": txt(p.get("goal")), "steps": steps})
    legend = g.get("legend") if isinstance(g.get("legend"), dict) else {}
    guide = {"version": txt(g.get("version")), "updated": txt(g.get("updated")), "title": txt(g.get("title")),
            "intro": txt(g.get("intro")), "caveat": txt(g.get("caveat")),
            "legend": {str(k): txt(v) for k, v in legend.items()},
            "places": pairs(g.get("places"), ("name", "what")), "skills": pairs(g.get("skills"), ("name", "why")),
            "parts": parts}
    try:
        check_privacy(guide)
    except PrivacyViolation:
        # Leave the guide out rather than fail the whole snapshot; do not echo the matched text.
        return {"error": f"{label} was left out of this build: it contains text the privacy check refuses. "
                         f"Fix {rel} in {project} and rebuild."}
    return guide


def collect_rag_walkthrough(root: Path) -> dict | None:
    """detection-rag's hands-on walkthrough (guide/walkthrough.json), same schema and checks as the lab guide."""
    return collect_guide(root, "guide/walkthrough.json", "The detection-rag walkthrough", "detection-rag")


# ---------------------------------------------------------------- MITRE ATT&CK (static build only)

# Console-authored mapping of the synthetic triage alert types to ATT&CK techniques. An analyst's
# judgement, not data from triage-agents; the Coverage view labels it as such.
TRIAGE_ATTACK = {
    "anomalous_signin": ["T1078.004", "T1621"],
    "password_spray": ["T1110.003"],
    "suspicious_process": ["T1059.001", "T1027"],
    "c2_beacon": ["T1071.001"],
    "phishing_delivered": ["T1566.002"],
}
ATTACK_FILE = "enterprise-attack-20.1.json"
ATTACK_ATTRIBUTION = ("MITRE ATT&CK\u00ae Enterprise v20.1. \u00a9 The MITRE Corporation. Reproduced and distributed "
                      "with the permission of The MITRE Corporation under the ATT&CK terms of use.")
TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


def collect_attack(rag_root: Path, wanted: set[str]) -> dict:
    """Tactic order and the names and tactics of the techniques this console references, read from the
    ATT&CK STIX bundle detection-rag downloaded, after checking it against detection-rag's SHA-256 manifest."""
    import hashlib
    path = Path(rag_root) / "data" / "raw" / ATTACK_FILE
    manifest = read_json(Path(rag_root) / "corpus_manifest.json", {}) or {}
    expected = None
    for v in manifest.values() if isinstance(manifest, dict) else []:
        if isinstance(v, dict) and isinstance(v.get(ATTACK_FILE), str):
            expected = v[ATTACK_FILE]
    def _find(o):
        nonlocal expected
        if isinstance(o, dict):
            for k, v in o.items():
                if k == ATTACK_FILE and isinstance(v, str) and len(v) == 64:
                    expected = v
                else:
                    _find(v)
        elif isinstance(o, list):
            for v in o:
                _find(v)
    if expected is None:
        _find(manifest)
    if not path.is_file():
        return {"error": "ATT&CK bundle not present (detection-rag has not fetched its public corpus)"}
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    if not expected or h.hexdigest() != expected:
        return {"error": "ATT&CK bundle hash does not match detection-rag's manifest; not used"}
    objs = json.loads(path.read_text(encoding="utf-8"))["objects"]
    live = [o for o in objs if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    ext = lambda o: next((r["external_id"] for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
    tactics_by_ref = {o["id"]: o for o in live if o.get("type") == "x-mitre-tactic"}
    matrix = next((o for o in live if o.get("type") == "x-mitre-matrix"), None)
    order = [tactics_by_ref[r] for r in (matrix or {}).get("tactic_refs", []) if r in tactics_by_ref]
    totals: dict[str, int] = {}
    techniques = {}
    for o in live:
        if o.get("type") != "attack-pattern":
            continue
        phases = [k["phase_name"] for k in o.get("kill_chain_phases", []) if k.get("kill_chain_name") == "mitre-attack"]
        if not o.get("x_mitre_is_subtechnique"):
            for ph in phases:
                totals[ph] = totals.get(ph, 0) + 1
        tid = ext(o)
        if tid in wanted:
            techniques[tid] = {"name": o.get("name"), "tactics": phases}
    for tid in list(wanted):  # a sub-technique's parent name helps the reader
        parent = tid.split(".")[0]
        if "." in tid and parent not in techniques:
            for o in live:
                if o.get("type") == "attack-pattern" and ext(o) == parent:
                    techniques.setdefault(parent, {"name": o.get("name"), "tactics": [], "parent_only": True})
                    break
    return {"version": "Enterprise ATT&CK v20.1", "attribution": ATTACK_ATTRIBUTION,
            "tactics": [{"id": ext(t), "name": t["name"], "short": t["x_mitre_shortname"],
                         "techniques_total": totals.get(t["x_mitre_shortname"], 0)} for t in order],
            "techniques": techniques, "triage_mapping": TRIAGE_ATTACK}


def attack_ids_in(snap: dict) -> set[str]:
    ids = {t for ts in TRIAGE_ATTACK.values() for t in ts}
    for d in (snap.get("rag", {}).get("corpus") or []):
        ids.update(t for t in d.get("attack", []) if TECH_RE.fullmatch(t))
    for e in snap.get("homelab", {}).get("exercises", []):
        ids.update(TECH_RE.findall(e.get("attack") or ""))
    return ids


# ---------------------------------------------------------------- full lab tables (Hunt, Network, Toolbox)

def collect_tables(triage_root: Path) -> dict:
    """Every synthetic fixture table of each triage-agents data set, for the in-browser query engine.
    Only `*/fixture/*.jsonl` under the project is read; the result passes the same privacy check."""
    root = Path(triage_root)
    out = {}
    for fixture in sorted([root / "data" / "fixture", *sorted((root / "data").glob("*/fixture"))]):
        if not fixture.is_dir():
            continue
        name = fixture.parent.relative_to(root).as_posix()
        out[name] = {f.stem: read_jsonl(f) for f in sorted(fixture.glob("*.jsonl"))}
    payload = {"datasets": out, "notice": "Synthetic log tables from triage-agents. No real data."}
    check_privacy(payload)
    return payload


# ---------------------------------------------------------------- whole snapshot

def build_snapshot(roots: dict | None = None, runs_dir: Path | None = None, mode: str = "static",
                   rag_probe: dict | None = None, run_probe: bool | None = None) -> dict:
    """mode="static" may start read-only helper processes (git status, the RAG probe).
    mode="live" starts none; pass rag_probe (the bundled copy) to keep the RAG examples."""
    roots = {**DEFAULT_ROOTS, **(roots or {})}
    check_dirty = mode != "live"  # the live server starts no process except the approve CLI
    if run_probe is None:
        run_probe = mode != "live"
    if run_probe and Path(roots["rag"]).is_dir():
        examples = run_rag_probe(Path(roots["rag"]), "examples")
        tests = run_rag_probe(Path(roots["rag"]), "tests")
        rag_probe = {**{k: v for k, v in examples.items() if k != "error"},
                     "security_tests": tests if "error" not in tests else {"error": tests["error"]},
                     "error": examples.get("error")}
    snap = {
        "schema": 2,
        "generated_at": _now(),
        "mode": mode,
        "data_notice": "All data is synthetic or self-authored. No real tenant, customer or workplace data.",
        "links": {"github": GITHUB_PROFILE,
                  "investigations": [{"name": n, "url": f"{GITHUB_PROFILE}/{n}"} for n in PUBLISHED_INVESTIGATIONS]},
        "triage": collect_triage(roots["triage"], runs_dir, check_dirty),
        "rag": collect_rag(roots["rag"], check_dirty, rag_probe),
        "homelab": collect_homelab(roots["homelab"], check_dirty),
    }
    if run_probe and Path(roots["rag"]).is_dir():
        snap["attack"] = collect_attack(Path(roots["rag"]), attack_ids_in(snap))
    else:
        snap["attack"] = (rag_probe or {}).get("attack")
    if mode == "static":
        neutral_approvers(snap)
    check_privacy(snap)
    return snap


def neutral_approvers(snap: dict) -> dict:
    """Replace human approver names with stable neutral labels ("Analyst 1", "Analyst 2", ...).

    The static snapshot is the public demo; the approve CLI records whatever name a person typed,
    which may be a real name. Live mode, which only runs on 127.0.0.1, keeps the names as recorded.
    Agent identities (judge, system, ...) are kept: they are not people, and they show the refusals."""
    agents = {a.lower() for a in snap.get("triage", {}).get("agent_identities", [])}
    labels: dict[str, str] = {}

    def label(name):
        key = str(name or "").strip()
        # ledger rows and per-action decisions are the same dicts, so a label can come round again
        if not key or key.lower() in agents or key in labels.values():
            return name
        if key.lower() not in labels:
            labels[key.lower()] = f"Analyst {len(labels) + 1}"
        return labels[key.lower()]

    for run in snap.get("triage", {}).get("runs", []):
        for d in run.get("ledger", []):
            if "approver" in d:
                d["approver"] = label(d["approver"])
        for a in run.get("actions", []):
            for d in a.get("decisions", []):
                if "approver" in d:
                    d["approver"] = label(d["approver"])
            for x in a.get("executed", []):
                if "approved_by" in x:
                    x["approved_by"] = label(x["approved_by"])
        for x in run.get("executed", []):
            if "approved_by" in x:
                x["approved_by"] = label(x["approved_by"])
    return snap


def check_privacy(snap: dict) -> None:
    text = json.dumps(snap)
    for pat in DENYLIST:
        m = re.search(pat, text, flags=re.I)
        if m:
            raise PrivacyViolation(f"snapshot contains a denied pattern {pat!r} near {text[max(0, m.start()-40):m.end()+40]!r}")
