"""Build the static demo: bundle a snapshot of the projects' current outputs into site/data/snapshot.js.

    python3 -m console.build
    python3 -m console.build --triage-root PATH --rag-root PATH --homelab-root PATH

The snapshot is written as a script (`window.SNAPSHOT = {...}`) so the site also
works when index.html is opened straight from disk (file://), where fetch() of a
local JSON file is blocked.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .snapshot import DEFAULT_ROOTS, PrivacyViolation, build_snapshot, collect_tables

REPO = Path(__file__).resolve().parent.parent
OUT = REPO / "site" / "data" / "snapshot.js"
PREFIX = "window.SNAPSHOT = "
TABLES_PREFIX = "window.LAB_TABLES = "


def render(snapshot: dict) -> str:
    # Escape "<" so no string in the data can close the <script> element.
    body = json.dumps(snapshot, separators=(",", ":"), sort_keys=True, ensure_ascii=False).replace("<", "\\u003c")
    return PREFIX + body + ";\n"


def parse(js: str) -> dict:
    assert js.startswith(PREFIX)
    return json.loads(js[len(PREFIX):].rstrip().rstrip(";"))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python3 -m console.build")
    ap.add_argument("--triage-root", type=Path, default=DEFAULT_ROOTS["triage"])
    ap.add_argument("--rag-root", type=Path, default=DEFAULT_ROOTS["rag"])
    ap.add_argument("--homelab-root", type=Path, default=DEFAULT_ROOTS["homelab"])
    ap.add_argument("--runs-dir", type=Path, default=None, help="triage run folders (default: <triage-root>/runs)")
    ap.add_argument("--out", type=Path, default=OUT)
    args = ap.parse_args(argv)
    try:
        snap = build_snapshot({"triage": args.triage_root, "rag": args.rag_root, "homelab": args.homelab_root},
                              runs_dir=args.runs_dir, mode="static")
    except PrivacyViolation as exc:
        print(f"build refused: {exc}", file=sys.stderr)
        return 3
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(render(snap), encoding="utf-8")
    try:
        tables = collect_tables(args.triage_root)
    except PrivacyViolation as exc:
        print(f"build refused (tables): {exc}", file=sys.stderr)
        return 3
    tables_out = args.out.parent / "tables.js"
    tables_out.write_text(render(tables).replace(PREFIX, TABLES_PREFIX, 1), encoding="utf-8")
    t = snap["triage"]
    print(f"wrote {args.out.relative_to(REPO) if args.out.is_relative_to(REPO) else args.out}: "
          f"{len(t['runs'])} triage runs over {len(t['datasets'])} data sets, "
          f"{sum(len(d['alerts']) for d in t['datasets'].values())} alerts, "
          f"{sum(len(d['rows']) for d in t['datasets'].values())} cited rows, "
          f"{sum(len(r['actions']) for r in t['runs'])} proposed actions, "
          f"{len(snap['rag']['eval_sets'])} RAG eval sets, {len(snap['homelab']['exercises'])} lab exercises")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
