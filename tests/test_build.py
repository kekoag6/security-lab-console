import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from console import build, snapshot
from tests._fake import make_triage_root, tree_state

REPO = Path(__file__).resolve().parent.parent


class SnapshotBuildTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.fake = make_triage_root(self.base)
        self.roots = {"triage": self.fake["root"], "rag": self.base / "missing-rag", "homelab": self.base / "missing-lab"}

    def tearDown(self):
        self.tmp.cleanup()

    def snap(self):
        return snapshot.build_snapshot(self.roots)

    def test_collects_run_alerts_and_only_cited_rows(self):
        s = self.snap()
        t = s["triage"]
        self.assertEqual(len(t["runs"]), 1)
        self.assertEqual(list(t["alerts"]), ["A01"])
        self.assertEqual(t["labels"]["A01"]["label"], "true_positive")
        # SI-1 is labelled evidence, SI-2 is cited by a worker, SI-999 is cited by nothing
        self.assertEqual(sorted(t["rows"]), ["SI-1", "SI-2"])
        self.assertEqual(t["rows"]["SI-2"]["table"], "SigninLogs")
        self.assertEqual(s["mode"], "static")

    def test_execute_gate_mirrors_dry_run_executor(self):
        acts = {a["kind"]: a for a in self.snap()["triage"]["runs"][0]["actions"]}
        self.assertTrue(acts["revoke_sessions"]["gate"]["ok"])
        self.assertEqual(acts["block_ip"]["gate"]["reason"], "latest decision is 'rejected'")
        self.assertFalse(acts["disable_account"]["gate"]["ok"])  # approved by "Judge", an agent identity
        self.assertIn("not a human identity", acts["disable_account"]["gate"]["reason"])
        self.assertIn("changed after it was proposed", acts["isolate_device"]["gate"]["reason"])

    def test_agent_identities_are_parsed_not_imported(self):
        # The fake approval.py raises if imported; parsing it must still work.
        self.assertEqual(snapshot.agent_identities(self.fake["root"]), ["judge", "planner", "system"])
        self.assertNotIn("triage", sys.modules)

    def test_build_never_writes_into_source_projects(self):
        before = tree_state(self.fake["root"])
        out = self.base / "out" / "snapshot.js"
        with redirect_stdout(io.StringIO()):
            rc = build.main(["--triage-root", str(self.fake["root"]), "--rag-root", str(self.roots["rag"]),
                             "--homelab-root", str(self.roots["homelab"]), "--out", str(out)])
        self.assertEqual(rc, 0)
        self.assertEqual(before, tree_state(self.fake["root"]))
        self.assertTrue(out.is_file())

    def test_env_files_are_never_read(self):
        with self.assertRaises(PermissionError):
            snapshot.read_json(self.fake["root"] / ".env")
        self.assertNotIn("SECRET_SHOULD_NEVER_BE_READ", json.dumps(self.snap()))

    def test_privacy_denylist_refuses_build(self):
        bad = make_triage_root(self.base / "bad", description="Note from the LOG(N) Pacific internship")
        out = self.base / "bad-out.js"
        err = io.StringIO()
        with redirect_stderr(err):
            rc = build.main(["--triage-root", str(bad["root"]), "--rag-root", str(self.roots["rag"]),
                             "--homelab-root", str(self.roots["homelab"]), "--out", str(out)])
        self.assertEqual(rc, 3)
        self.assertFalse(out.exists())
        self.assertIn("build refused", err.getvalue())

    def test_render_cannot_break_out_of_script_tag_and_round_trips(self):
        s = self.snap()
        s["triage"]["alerts"]["A01"]["Description"] = "</script><script>alert(1)</script>"
        js = build.render(s)
        self.assertNotIn("</script>", js)
        self.assertEqual(build.parse(js)["triage"]["alerts"]["A01"]["Description"], "</script><script>alert(1)</script>")

    def test_missing_projects_degrade_to_empty_sections(self):
        s = self.snap()
        self.assertEqual(s["rag"]["eval_sets"], {})
        self.assertEqual(s["homelab"]["exercises"], [])


class CommittedSnapshotTests(unittest.TestCase):
    """The bundled snapshot that ships with the static site."""

    def test_committed_snapshot_parses_and_passes_privacy(self):
        js = (REPO / "site" / "data" / "snapshot.js").read_text(encoding="utf-8")
        s = build.parse(js)
        snapshot.check_privacy(s)
        self.assertEqual(s["mode"], "static")
        self.assertTrue(s["triage"]["runs"], "static demo needs at least one triage run")
        self.assertNotIn("</script", js.lower())
        for run in s["triage"]["runs"]:
            for a in run["alerts"]:
                self.assertIn(a["alert_id"], s["triage"]["labels"])


@unittest.skipUnless(snapshot.DEFAULT_ROOTS["triage"].is_dir(), "triage-agents not present on this machine")
class RealProjectTests(unittest.TestCase):
    def test_real_projects_build_cleanly(self):
        s = snapshot.build_snapshot()
        self.assertEqual(len(s["triage"]["alerts"]), 31)
        for run in s["triage"]["runs"]:
            self.assertEqual(len(run["alerts"]), 31)
            cited = {r for a in run["alerts"] for r in a["cited_rows"]}
            self.assertFalse(cited - set(s["triage"]["rows"]), "every cited row is in the snapshot")


if __name__ == "__main__":
    unittest.main()
