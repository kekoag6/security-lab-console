"""The in-browser KQL engine and the Hunt exercises, checked with Node against the bundled tables."""
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from console import build, snapshot

REPO = Path(__file__).resolve().parent.parent


@unittest.skipUnless(shutil.which("node"), "node is not installed; the engine runs in the browser")
class KqlEngineTests(unittest.TestCase):
    def test_every_exercise_solution_and_error_message(self):
        r = subprocess.run(["node", str(REPO / "tests" / "js" / "kql_check.mjs")], capture_output=True, text=True, timeout=120)
        out = json.loads(r.stdout or "{}")
        self.assertEqual(out.get("failures"), [], r.stdout + r.stderr)
        self.assertGreaterEqual(out.get("hunts", 0), 10)


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class MentorContentTests(unittest.TestCase):
    def test_sops_days_and_quizzes_match_the_data(self):
        r = subprocess.run(["node", str(REPO / "tests" / "js" / "mentor_check.mjs")], capture_output=True, text=True, timeout=120)
        out = json.loads(r.stdout or "{}")
        self.assertEqual(out.get("failures"), [], r.stdout + r.stderr)
        self.assertEqual(out.get("sops"), 10)
        self.assertEqual(out.get("days"), 10)


class TablesBundleTests(unittest.TestCase):
    def test_committed_tables_bundle_parses_and_is_clean(self):
        js = (REPO / "site" / "data" / "tables.js").read_text(encoding="utf-8")
        self.assertTrue(js.startswith(build.TABLES_PREFIX))
        data = json.loads(js[len(build.TABLES_PREFIX):].rstrip().rstrip(";"))
        snapshot.check_privacy(data)
        self.assertIn("data", data["datasets"])
        self.assertIn("SigninLogs", data["datasets"]["data"])
        self.assertNotIn("</script", js.lower())

    def test_collect_tables_reads_only_fixture_files_and_refuses_private_strings(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "triage-agents"
            (root / "data" / "fixture").mkdir(parents=True)
            (root / "data" / "fixture" / "SigninLogs.jsonl").write_text(json.dumps({"RowId": "SI-1", "IPAddress": "203.0.113.1"}) + "\n")
            (root / "data" / "secret.jsonl").write_text(json.dumps({"x": "should not be read"}) + "\n")
            t = snapshot.collect_tables(root)
            self.assertEqual(list(t["datasets"]["data"]), ["SigninLogs"])
            self.assertNotIn("should not be read", json.dumps(t))
            (root / "data" / "fixture" / "Notes.jsonl").write_text(json.dumps({"RowId": "N-1", "n": "copied from /Users/someone/private/notes.txt"}) + "\n")
            with self.assertRaises(snapshot.PrivacyViolation):
                snapshot.collect_tables(root)


if __name__ == "__main__":
    unittest.main()
