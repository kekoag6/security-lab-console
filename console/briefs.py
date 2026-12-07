"""Bundle the daily security podcast briefs (briefs/YYYY-MM-DD.md) into site/data/briefs.js.

    python3 -m console.briefs

Reads only briefs/*.md named by date, keeps the newest 14, and writes `window.SLC_BRIEFS = {...}`.
It touches nothing else: not the snapshot, not the sibling projects, and it starts no process.
The live server serves the file as is, so a new brief shows up on the next page load.

Briefs are personal reading, not portfolio content: briefs/ and site/data/briefs.js are git-ignored,
and the Daily brief nav link stays hidden when the file is absent or empty. Each brief still passes
the console's privacy check on its own; one that fails is left out with a notice that does not echo
the matched text, and the other briefs are kept.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from pathlib import Path

from .snapshot import PrivacyViolation, check_privacy

REPO = Path(__file__).resolve().parent.parent
BRIEFS_DIR = REPO / "briefs"
OUT = REPO / "site" / "data" / "briefs.js"
PREFIX = "window.SLC_BRIEFS = "
KEEP = 14
MAX_CHARS = 40_000
NAME_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})\.md$")


def _date(name: str) -> str | None:
    m = NAME_RE.match(name)
    if not m:
        return None
    try:
        dt.date.fromisoformat(m.group(1))
    except ValueError:
        return None
    return m.group(1)


def collect_briefs(folder: Path = BRIEFS_DIR, keep: int = KEEP) -> dict:
    folder = Path(folder)
    dated = []
    if folder.is_dir():
        for p in folder.iterdir():
            d = _date(p.name)
            if d and p.is_file() and not p.is_symlink():
                dated.append((d, p))
    dated.sort(reverse=True)
    briefs = []
    for d, p in dated[:keep]:
        try:
            text = p.read_text(encoding="utf-8")[:MAX_CHARS]
        except (OSError, UnicodeDecodeError):
            briefs.append({"date": d, "error": f"briefs/{d}.md could not be read as UTF-8 text."})
            continue
        title = re.search(r"^#\s+(.+?)\s*$", text, flags=re.M)
        entry = {"date": d, "title": title.group(1) if title else f"Brief for {d}", "markdown": text}
        try:
            check_privacy(entry)
        except PrivacyViolation:
            entry = {"date": d, "error": f"The brief for {d} was left out: it contains text the console's privacy "
                                         f"check refuses. Reword briefs/{d}.md and run python3 -m console.briefs."}
        briefs.append(entry)
    return {"briefs": briefs, "total_files": len(dated), "kept": keep}


def render(data: dict) -> str:
    # Escape "<" so no text in a brief can close the <script> element.
    body = json.dumps(data, separators=(",", ":"), sort_keys=True, ensure_ascii=False).replace("<", "\\u003c")
    return PREFIX + body + ";\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python3 -m console.briefs")
    ap.add_argument("--briefs-dir", type=Path, default=BRIEFS_DIR)
    ap.add_argument("--out", type=Path, default=OUT)
    args = ap.parse_args(argv)
    data = collect_briefs(args.briefs_dir)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(render(data), encoding="utf-8")
    ok = [b["date"] for b in data["briefs"] if "error" not in b]
    left_out = [b["date"] for b in data["briefs"] if "error" in b]
    print(f"wrote {args.out.name}: {len(ok)} brief(s)" + (f", newest {ok[0]}" if ok else ""))
    for d in left_out:
        print(f"left out {d}: failed the privacy check or could not be read (see the Daily brief page)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
