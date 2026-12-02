"""Local live mode: a loopback-only server that reads fresh run outputs and records
approve / reject decisions through triage-agents' own CLI.

    python3 -m console.serve                 # copies of the runs in var/live-runs (default)
    python3 -m console.serve --use-real-runs # the real triage-agents/runs (only with the owner's OK)

Safety properties (each one has a test in tests/test_serve.py):

* It binds 127.0.0.1 and nothing else. There is no --host option.
* Requests whose Host header is not 127.0.0.1/localhost on this port are refused
  (DNS-rebinding guard). POSTs also need a same-origin Origin header and a JSON
  body, so a page on another site cannot drive it.
* The only subprocess it can start is
      python3 -m triage approve --run <run> --action <ACT-id> --approver=<name> [--reject] [--note=<note>]
  built as an argument list (no shell). There is no route, function or argv that
  calls `execute`. Refusals from the CLI (agent identities, unknown actions) are
  passed back to the UI verbatim, never worked around.
* The approver name is a typed string with no authentication. triage-agents
  documents the same gap.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from functools import partial
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .snapshot import DEFAULT_ROOTS, RUN_DIR_RE, PrivacyViolation, build_snapshot

HOST = "127.0.0.1"  # never configurable
REPO = Path(__file__).resolve().parent.parent
SITE = REPO / "site"
DEFAULT_COPY_DIR = REPO / "var" / "live-runs"

ACTION_RE = re.compile(r"^ACT-[0-9a-f]{12}$")
MAX_BODY = 4096
CLI_SUBCOMMAND = "approve"  # the only triage subcommand this server may run
CLI_TIMEOUT_S = 30


class Config:
    def __init__(self, triage_root: Path, rag_root: Path, homelab_root: Path, runs_dir: Path, real_runs: bool):
        self.triage_root = Path(triage_root).resolve()
        self.rag_root = Path(rag_root)
        self.homelab_root = Path(homelab_root)
        self.runs_dir = Path(runs_dir).resolve()
        self.real_runs = real_runs


# ---------------------------------------------------------------- the one subprocess

def build_approve_argv(run_path: Path, action_id: str, approver: str, reject: bool, note: str) -> list[str]:
    argv = [sys.executable, "-m", "triage", CLI_SUBCOMMAND, "--run", str(run_path), "--action", action_id,
            f"--approver={approver}"]
    if reject:
        argv.append("--reject")
    if note:
        argv.append(f"--note={note}")
    assert argv[3] == "approve" and "execute" not in argv[:4]
    return argv


def run_cli(argv: list[str], cwd: Path) -> subprocess.CompletedProcess:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONDONTWRITEBYTECODE": "1",
           "PYTHONNOUSERSITE": "1", "LANG": "C.UTF-8"}
    return subprocess.run(argv, cwd=str(cwd), env=env, capture_output=True, text=True,
                          timeout=CLI_TIMEOUT_S, shell=False)


# ---------------------------------------------------------------- validation

class BadRequest(Exception):
    def __init__(self, msg: str, status: int = 400):
        super().__init__(msg)
        self.status = status


def validate_decision(body: dict, cfg: Config) -> tuple[Path, str, str, bool, str]:
    if not isinstance(body, dict):
        raise BadRequest("body must be a JSON object")
    run = body.get("run")
    action = body.get("action")
    decision = body.get("decision")
    approver = body.get("approver")
    note = body.get("note", "") or ""
    if not isinstance(run, str) or not RUN_DIR_RE.match(run):
        raise BadRequest("run must be a run folder name like run-...")
    if not isinstance(action, str) or not ACTION_RE.match(action):
        raise BadRequest("action must look like ACT-<12 hex>")
    if decision not in ("approve", "reject"):
        raise BadRequest("decision must be 'approve' or 'reject'")
    if not isinstance(approver, str) or not approver.strip():
        raise BadRequest("an approver name is required")
    approver = approver.strip()
    if len(approver) > 64 or not approver.isprintable():
        raise BadRequest("approver name must be printable and at most 64 characters")
    if not isinstance(note, str) or len(note) > 200 or not note.isprintable():
        raise BadRequest("note must be printable and at most 200 characters")
    run_path = (cfg.runs_dir / run).resolve()
    if run_path.parent != cfg.runs_dir or not (run_path / "approval_queue.jsonl").is_file():
        raise BadRequest("unknown run", 404)
    return run_path, action, approver, decision == "reject", note.strip()


# ---------------------------------------------------------------- bundled RAG probe

_probe_cache: dict = {"mtime": None, "data": None}


def bundled_rag_probe() -> dict | None:
    """The RAG example queries and security-test outcomes from the last static build.

    The live server never runs the probe itself (it starts no process except the
    approve CLI), so it reuses what `python3 -m console.build` bundled."""
    path = SITE / "data" / "snapshot.js"
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return None
    if _probe_cache["mtime"] != mtime:
        from .build import parse
        try:
            rag = parse(path.read_text(encoding="utf-8")).get("rag", {})
        except (ValueError, AssertionError):
            rag = {}
        _probe_cache.update(mtime=mtime, data={"examples": rag.get("examples"), "corpus": rag.get("corpus"),
                                                "security_tests": rag.get("security_tests"),
                                                "ran_at": rag.get("probe_ran_at"), "error": rag.get("probe_error"),
                                                "attack": parse(path.read_text(encoding="utf-8")).get("attack")})
    return _probe_cache["data"]


# ---------------------------------------------------------------- copies

def sync_copies(source_runs: Path, copy_dir: Path) -> list[str]:
    """Copy run folders that are not yet in copy_dir. Never overwrites a copy (it may hold decisions)."""
    copy_dir.mkdir(parents=True, exist_ok=True)
    copied = []
    if source_runs.is_dir():
        for d in sorted(source_runs.iterdir()):
            if d.is_dir() and RUN_DIR_RE.match(d.name) and not (copy_dir / d.name).exists():
                shutil.copytree(d, copy_dir / d.name)
                copied.append(d.name)
    return copied


# ---------------------------------------------------------------- HTTP

class Handler(SimpleHTTPRequestHandler):
    server_version = "security-lab-console"
    sys_version = ""
    cfg: Config = None  # set by make_server

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").strip().lower()
        port = self.server.server_address[1]
        return host in {f"127.0.0.1:{port}", f"localhost:{port}"}

    def _origin_ok(self) -> bool:
        origin = (self.headers.get("Origin") or "").strip().lower()
        port = self.server.server_address[1]
        return origin in {f"http://127.0.0.1:{port}", f"http://localhost:{port}"}

    def _json(self, status: int, obj) -> None:
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def end_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if not self.path.startswith("/api/"):
            self.send_header("Cache-Control", "no-cache")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                         "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        super().end_headers()

    def list_directory(self, path):  # no directory listings
        self.send_error(HTTPStatus.NOT_FOUND)
        return None

    def log_message(self, fmt, *args):
        sys.stderr.write("[console] " + (fmt % args) + "\n")

    # GET ---------------------------------------------------------------
    def do_GET(self):
        if not self._host_ok():
            return self._json(421, {"error": "Host not allowed"})
        path = self.path.split("?", 1)[0]
        if path == "/api/live":
            return self._json(200, {"mode": "live", "host": HOST, "real_runs": self.cfg.real_runs,
                                    "runs_dir": "triage-agents/runs" if self.cfg.real_runs else "var/live-runs (copies)"})
        if path == "/api/snapshot":
            try:
                snap = build_snapshot({"triage": self.cfg.triage_root, "rag": self.cfg.rag_root,
                                       "homelab": self.cfg.homelab_root}, runs_dir=self.cfg.runs_dir, mode="live",
                                      rag_probe=bundled_rag_probe())
            except PrivacyViolation as exc:
                return self._json(500, {"error": str(exc)})
            snap["live"] = {"real_runs": self.cfg.real_runs}
            return self._json(200, snap)
        if path.startswith("/api/"):
            return self._json(404, {"error": "no such endpoint"})
        return super().do_GET()

    def do_HEAD(self):
        if not self._host_ok():
            return self._json(421, {"error": "Host not allowed"})
        return super().do_HEAD()

    # POST --------------------------------------------------------------
    def do_POST(self):
        if not self._host_ok():
            return self._json(421, {"error": "Host not allowed"})
        if self.path != "/api/decision":
            return self._json(404, {"error": "no such endpoint"})
        if not self._origin_ok():
            return self._json(403, {"error": "cross-origin request refused"})
        if (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() != "application/json":
            return self._json(415, {"error": "Content-Type must be application/json"})
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length <= 0 or length > MAX_BODY:
            return self._json(413, {"error": "body missing or too large"})
        try:
            body = json.loads(self.rfile.read(length))
            run_path, action, approver, reject, note = validate_decision(body, self.cfg)
        except json.JSONDecodeError:
            return self._json(400, {"error": "body is not JSON"})
        except BadRequest as exc:
            return self._json(exc.status, {"error": str(exc)})
        argv = build_approve_argv(run_path, action, approver, reject, note)
        try:
            proc = run_cli(argv, self.cfg.triage_root)
        except subprocess.TimeoutExpired:
            return self._json(504, {"error": "triage CLI timed out"})
        shown = ["python3", "-m", "triage", *argv[3:]]
        shown[shown.index("--run") + 1] = run_path.name
        self.log_message("decision %s %s by %r -> exit %s", "reject" if reject else "approve", action, approver,
                         proc.returncode)
        return self._json(200, {"ok": proc.returncode == 0, "exit_code": proc.returncode,
                                "stdout": proc.stdout[-4000:], "stderr": proc.stderr[-4000:],
                                "command": shlex.join(shown)})

    def do_PUT(self):
        self._json(405, {"error": "method not allowed"})

    do_DELETE = do_PATCH = do_PUT

    def do_OPTIONS(self):  # no CORS: preflights are refused
        self._json(405, {"error": "method not allowed"})


def make_server(cfg: Config, port: int = 8787) -> ThreadingHTTPServer:
    handler = type("BoundHandler", (Handler,), {"cfg": cfg})
    httpd = ThreadingHTTPServer((HOST, port), partial(handler, directory=str(SITE)))
    assert httpd.server_address[0] == "127.0.0.1"
    return httpd


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="python3 -m console.serve")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--triage-root", type=Path, default=DEFAULT_ROOTS["triage"])
    ap.add_argument("--rag-root", type=Path, default=DEFAULT_ROOTS["rag"])
    ap.add_argument("--homelab-root", type=Path, default=DEFAULT_ROOTS["homelab"])
    ap.add_argument("--copy-dir", type=Path, default=DEFAULT_COPY_DIR,
                    help="where run copies live (default var/live-runs, gitignored)")
    ap.add_argument("--use-real-runs", action="store_true",
                    help="record decisions in triage-agents/runs itself instead of copies (owner's OK only)")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    source_runs = args.triage_root / "runs"
    if args.use_real_runs:
        runs_dir = source_runs
        print("WARNING: decisions will be appended to the REAL ledgers in triage-agents/runs.")
    else:
        copied = sync_copies(source_runs, args.copy_dir)
        runs_dir = args.copy_dir
        print(f"run copies in {args.copy_dir} ({len(copied)} new)")
    cfg = Config(args.triage_root, args.rag_root, args.homelab_root, runs_dir, args.use_real_runs)
    httpd = make_server(cfg, args.port)
    print(f"security lab console (live) on http://{HOST}:{args.port}/  (Ctrl-C to stop)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
