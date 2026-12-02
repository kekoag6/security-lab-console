import ast
import http.client
import io
import json
import shutil
import subprocess
import tempfile
import threading
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

from console import serve, snapshot
from tests._fake import RUN, make_triage_root, tree_state

SERVE_SRC = Path(serve.__file__).read_text(encoding="utf-8")


class StaticSafetyTests(unittest.TestCase):
    """Properties checked by reading the server's source and configuration."""

    def test_host_is_loopback_and_not_configurable(self):
        self.assertEqual(serve.HOST, "127.0.0.1")
        opts = {o for a in serve.build_parser()._actions for o in a.option_strings}
        self.assertFalse({"--host", "--bind", "-b"} & opts, opts)
        self.assertNotIn("0.0.0.0", SERVE_SRC)

    def test_only_one_subprocess_call_site(self):
        tree = ast.parse(SERVE_SRC)
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name)
                 and n.func.value.id in ("subprocess", "os") and n.func.attr in
                 ("run", "Popen", "call", "check_call", "check_output", "system", "popen", "execv", "execvp", "spawnv")]
        self.assertEqual(len(calls), 1, "exactly one process launch, in run_cli")
        self.assertEqual([kw.value.value for kw in calls[0].keywords if kw.arg == "shell"], [False])

    def test_cli_subcommand_is_approve_only(self):
        self.assertEqual(serve.CLI_SUBCOMMAND, "approve")
        argv = serve.build_approve_argv(Path("/tmp/run-x"), "ACT-0123456789ab", "--reject", False, "")
        self.assertEqual(argv[1:4], ["-m", "triage", "approve"])
        self.assertNotIn("execute", argv)
        # a hostile approver name stays one argument value, it never becomes a flag
        self.assertIn("--approver=--reject", argv)
        self.assertNotIn("--reject", argv)
        # no string literal "execute" is ever handed to a process
        consts = [n.value for n in ast.walk(ast.parse(SERVE_SRC)) if isinstance(n, ast.Constant) and n.value == "execute"]
        self.assertEqual(len(consts), 1, "only the guard assertion mentions 'execute'")


class _ServerCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.fake = make_triage_root(base)
        self.copy_dir = base / "copies"
        serve.sync_copies(self.fake["root"] / "runs", self.copy_dir)
        self.cfg = serve.Config(self.fake["root"], base / "no-rag", base / "no-lab", self.copy_dir, real_runs=False)
        self.httpd = serve.make_server(self.cfg, port=0)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._quiet = redirect_stderr(io.StringIO())
        self._quiet.__enter__()
        self.thread.start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self._quiet.__exit__(None, None, None)
        self.tmp.cleanup()

    def req(self, method, path, body=None, host=None, origin="same", ctype="application/json"):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"Host": host or f"127.0.0.1:{self.port}"}
        if origin == "same":
            headers["Origin"] = f"http://127.0.0.1:{self.port}"
        elif origin:
            headers["Origin"] = origin
        data = None
        if body is not None:
            data = json.dumps(body).encode() if not isinstance(body, bytes) else body
            headers["Content-Type"] = ctype
        conn.request(method, path, body=data, headers=headers)
        r = conn.getresponse()
        raw = r.read()
        conn.close()
        try:
            return r.status, json.loads(raw)
        except ValueError:
            return r.status, raw

    def decision(self, **over):
        body = {"run": RUN, "action": self.fake["actions"][0]["action_id"], "decision": "approve",
                "approver": "Pat Reviewer", "note": "ok"}
        body.update(over)
        return body


class ServerSafetyTests(_ServerCase):
    def test_binds_loopback_only(self):
        self.assertEqual(self.httpd.server_address[0], "127.0.0.1")

    def test_live_and_snapshot_endpoints(self):
        st, body = self.req("GET", "/api/live")
        self.assertEqual((st, body["mode"], body["real_runs"]), (200, "live", False))
        st, snap = self.req("GET", "/api/snapshot")
        self.assertEqual(st, 200)
        self.assertEqual(snap["mode"], "live")
        self.assertEqual(snap["triage"]["runs"][0]["run_id"], RUN)

    def test_snapshot_endpoint_starts_no_process(self):
        with mock.patch("subprocess.run") as run, mock.patch("subprocess.Popen") as popen:
            st, snap = self.req("GET", "/api/snapshot")
        self.assertEqual(st, 200)
        run.assert_not_called()
        popen.assert_not_called()

    def test_live_snapshot_reuses_the_bundled_rag_probe(self):
        bundled = serve.bundled_rag_probe()
        self.assertIsNotNone(bundled)
        self.assertIn("examples", bundled)
        self.assertIn("attack", bundled)

    def test_foreign_host_header_refused(self):
        for host in ("evil.example", f"evil.example:{self.port}", "127.0.0.1:1"):
            st, _ = self.req("GET", "/api/live", host=host)
            self.assertEqual(st, 421, host)
        st, _ = self.req("POST", "/api/decision", self.decision(), host="attacker.example")
        self.assertEqual(st, 421)

    def test_cross_origin_and_wrong_content_type_refused(self):
        with mock.patch.object(serve, "run_cli") as run:
            for origin in (None, "https://attacker.example", f"http://127.0.0.1:{self.port + 1}", "null"):
                st, _ = self.req("POST", "/api/decision", self.decision(), origin=origin)
                self.assertEqual(st, 403, origin)
            st, _ = self.req("POST", "/api/decision", self.decision(), ctype="text/plain")
            self.assertEqual(st, 415)
            st, _ = self.req("OPTIONS", "/api/decision")
            self.assertEqual(st, 405)
            run.assert_not_called()

    def test_no_execute_route(self):
        with mock.patch.object(serve, "run_cli") as run:
            for method in ("GET", "POST"):
                for path in ("/api/execute", "/api/decision/execute", "/api/run"):
                    st, _ = self.req(method, path, self.decision() if method == "POST" else None)
                    self.assertEqual(st, 404, (method, path))
            st, _ = self.req("POST", "/api/decision", self.decision(decision="execute"))
            self.assertEqual(st, 400)
            run.assert_not_called()

    def test_input_validation(self):
        bad = [dict(run="../runs"), dict(run="run-../../x"), dict(run="run-does-not-exist"), dict(action="ACT-xyz"),
               dict(action="ACT-0123456789ab; rm -rf /"), dict(approver=""), dict(approver="   "),
               dict(approver="a" * 65), dict(approver="line\nbreak"), dict(note="n" * 201)]
        with mock.patch.object(serve, "run_cli") as run:
            for over in bad:
                st, body = self.req("POST", "/api/decision", self.decision(**over))
                self.assertIn(st, (400, 404), (over, body))
            st, _ = self.req("POST", "/api/decision", b"{not json")
            self.assertEqual(st, 400)
            run.assert_not_called()

    def test_valid_decision_calls_only_the_approve_cli(self):
        done = subprocess.CompletedProcess([], 0, stdout="recorded: approved by Pat Reviewer\n", stderr="")
        with mock.patch.object(serve, "run_cli", return_value=done) as run:
            st, body = self.req("POST", "/api/decision", self.decision(decision="reject"))
        self.assertEqual(st, 200)
        self.assertTrue(body["ok"])
        argv, cwd = run.call_args.args
        self.assertEqual(argv[1:4], ["-m", "triage", "approve"])
        self.assertEqual(argv[argv.index("--run") + 1], str((self.copy_dir / RUN).resolve()))
        self.assertIn("--reject", argv)
        self.assertNotIn("execute", argv)
        self.assertEqual(cwd, self.fake["root"].resolve())

    def test_copies_are_not_overwritten_and_source_untouched(self):
        before = tree_state(self.fake["root"])
        (self.copy_dir / RUN / "approval_ledger.jsonl").write_text("")
        self.assertEqual(serve.sync_copies(self.fake["root"] / "runs", self.copy_dir), [])
        self.assertEqual((self.copy_dir / RUN / "approval_ledger.jsonl").read_text(), "")
        self.assertEqual(before, tree_state(self.fake["root"]))


@unittest.skipUnless((snapshot.DEFAULT_ROOTS["triage"] / "triage" / "cli.py").is_file(), "triage-agents not present")
class RealCliTests(unittest.TestCase):
    """End to end against triage-agents' real CLI, on a temporary copy of one real run folder."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.triage = snapshot.DEFAULT_ROOTS["triage"]
        runs = snapshot.list_run_dirs(self.triage / "runs")
        if not runs:
            self.skipTest("no run folders in triage-agents/runs")
        self.src = runs[0]
        self.copy_dir = Path(self.tmp.name) / "copies"
        self.copy_dir.mkdir()
        shutil.copytree(self.src, self.copy_dir / self.src.name)
        self.cfg = serve.Config(self.triage, Path(self.tmp.name), Path(self.tmp.name), self.copy_dir, False)
        queue = snapshot.read_jsonl(self.copy_dir / self.src.name / "approval_queue.jsonl")
        if not queue:
            self.skipTest("run has no proposed actions")
        self.action = queue[0]["action_id"]

    def tearDown(self):
        self.tmp.cleanup()

    def _decide(self, approver, reject=False):
        run_path, action, who, rej, note = serve.validate_decision(
            {"run": self.src.name, "action": self.action, "decision": "reject" if reject else "approve",
             "approver": approver, "note": "console test"}, self.cfg)
        return serve.run_cli(serve.build_approve_argv(run_path, action, who, rej, note), self.cfg.triage_root)

    def test_real_cli_records_decision_in_the_copy_only(self):
        src_before = tree_state(self.triage)
        proc = self._decide("Console Test")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ledger = snapshot.read_jsonl(self.copy_dir / self.src.name / "approval_ledger.jsonl")
        self.assertEqual((ledger[-1]["approver"], ledger[-1]["decision"]), ("Console Test", "approved"))
        self.assertEqual(src_before, tree_state(self.triage), "nothing written in triage-agents")
        self.assertFalse((self.copy_dir / self.src.name / "executed.jsonl").exists()
                         and "Console Test" in (self.copy_dir / self.src.name / "executed.jsonl").read_text())

    def test_real_cli_refusal_is_passed_through(self):
        proc = self._decide("judge")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("agent identity", proc.stderr)


if __name__ == "__main__":
    unittest.main()
