import io
import json
import sys
import tempfile
import unittest
from unittest import mock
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
        d = t["datasets"]["data"]
        self.assertEqual(t["runs"][0]["dataset"], "data")
        self.assertEqual(list(d["alerts"]), ["A01"])
        self.assertEqual(d["labels"]["A01"]["label"], "true_positive")
        # SI-1 is labelled evidence, SI-2 is cited by a worker, SI-999 is cited by nothing
        self.assertEqual(sorted(d["rows"]), ["SI-1", "SI-2"])
        self.assertEqual(d["rows"]["SI-2"]["table"], "SigninLogs")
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

    def test_local_denylist_file_adds_patterns_and_rejects_bad_ones(self):
        f = self.base / "privacy.local.txt"
        f.write_text("# comment\n\nproject[- ]bluebird\n", encoding="utf-8")
        self.assertEqual(snapshot.load_local_denylist(f), ["project[- ]bluebird"])
        self.assertEqual(snapshot.load_local_denylist(self.base / "missing.txt"), [])
        f.write_text("broken(\n", encoding="utf-8")
        with self.assertRaises(Exception):
            snapshot.load_local_denylist(f)
        with mock.patch.object(snapshot, "DENYLIST", snapshot.BASE_DENYLIST + ["project[- ]bluebird"]):
            with self.assertRaises(snapshot.PrivacyViolation):
                snapshot.check_privacy({"note": "Project Bluebird roadmap"})

    def test_static_builds_replace_approver_names_with_neutral_labels(self):
        shared = {"action_id": "ACT-1", "approver": "Jordan Example", "decision": "approved"}
        snap = {"triage": {"agent_identities": ["judge"], "runs": [
            {"ledger": [shared, {"action_id": "ACT-2", "approver": "judge", "decision": "rejected"}],
             "actions": [{"decisions": [shared], "executed": [{"approved_by": "Jordan Example"}]}],
             "executed": [{"approved_by": "jordan example"}]},
            {"ledger": [{"action_id": "ACT-3", "approver": "Sam Other"}], "actions": [], "executed": []}]}}
        snapshot.neutral_approvers(snap)
        r1, r2 = snap["triage"]["runs"]
        self.assertEqual(shared["approver"], "Analyst 1")  # shared row relabelled once, not twice
        self.assertEqual(r1["ledger"][1]["approver"], "judge")  # agent identities stay visible
        self.assertEqual(r1["actions"][0]["executed"][0]["approved_by"], "Analyst 1")
        self.assertEqual(r1["executed"][0]["approved_by"], "Analyst 1")  # same person, any case
        self.assertEqual(r2["ledger"][0]["approver"], "Analyst 2")
        self.assertNotIn("Example", json.dumps(snap))

    def test_privacy_denylist_refuses_build(self):
        bad = make_triage_root(self.base / "bad", description="Copied from /Users/someone/private/notes.txt")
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
        s["triage"]["datasets"]["data"]["alerts"]["A01"]["Description"] = "</script><script>alert(1)</script>"
        js = build.render(s)
        self.assertNotIn("</script>", js)
        self.assertEqual(build.parse(js)["triage"]["datasets"]["data"]["alerts"]["A01"]["Description"],
                         "</script><script>alert(1)</script>")

    def test_missing_projects_degrade_to_empty_sections(self):
        s = self.snap()
        self.assertEqual(s["rag"]["eval_sets"], {})
        self.assertEqual(s["homelab"]["exercises"], [])


class DatasetAndMetaTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.fake = make_triage_root(self.base)
        root = self.fake["root"]
        # a second data set and a run that points at it with an ABSOLUTE path (as a real run did)
        (root / "data" / "heldout" / "fixture").mkdir(parents=True)
        (root / "data" / "heldout" / "alerts.json").write_text(json.dumps([{"AlertId": "H01", "AlertType": "c2_beacon"}]))
        (root / "data" / "heldout" / "labels.json").write_text(json.dumps({"H01": {"label": "benign", "evidence": []}}))
        run2 = root / "runs" / "run-20261202T000001000000Z-heldout"
        run2.mkdir()
        (run2 / "results.jsonl").write_text(json.dumps({"alert_id": "H01", "workers": [], "cited_rows": [],
                                                        "model": "ollama:some-model:7b"}) + "\n")
        (run2 / "metrics.json").write_text(json.dumps({"meta": {"run_id": run2.name, "model": "ollama:some-model:7b",
                                                                "faults": {}, "data": str(root / "data" / "heldout")}}))
        self.roots = {"triage": root, "rag": self.base / "none", "homelab": self.base / "none"}

    def tearDown(self):
        self.tmp.cleanup()

    def test_each_run_uses_its_own_dataset_and_absolute_paths_are_dropped(self):
        s = snapshot.build_snapshot(self.roots)
        t = s["triage"]
        self.assertEqual(sorted(t["datasets"]), ["data", "data/heldout"])
        run = next(r for r in t["runs"] if r["run_id"].endswith("heldout"))
        self.assertEqual(run["dataset"], "data/heldout")
        self.assertEqual(run["kind"], "model")
        self.assertIn("Local model some-model:7b", run["label"])
        self.assertNotIn(str(self.base), json.dumps(s))
        self.assertEqual(set(run["meta"]), {"run_id", "model", "faults", "dataset"})

    def test_run_without_metrics_is_marked_in_progress(self):
        run3 = self.fake["root"] / "runs" / "run-20261202T000002000000Z-partial"
        run3.mkdir()
        (run3 / "results.jsonl").write_text(json.dumps({"alert_id": "A01", "workers": [], "cited_rows": [], "model": "stub-rules-v1"}) + "\n")
        run = next(r for r in snapshot.build_snapshot(self.roots)["triage"]["runs"] if r["run_id"].endswith("partial"))
        self.assertTrue(run["in_progress"])
        self.assertIn("(in progress)", run["label"])

    def test_bare_set_name_resolves_under_data(self):
        root = self.fake["root"]
        (root / "data" / "heldout").mkdir(parents=True, exist_ok=True)
        (root / "data" / "heldout" / "alerts.json").write_text("[]")
        self.assertEqual(snapshot._dataset_name(root, {"data": "heldout"}), "data/heldout")
        self.assertEqual(snapshot._dataset_name(root, {"data": "data/heldout"}), "data/heldout")
        self.assertEqual(snapshot._dataset_name(root, {"data": "nosuchset"}), "nosuchset")

    def test_dataset_path_outside_the_project_is_not_followed(self):
        self.assertEqual(snapshot._dataset_name(self.fake["root"], {"data": "/etc"}), "unknown")
        self.assertEqual(snapshot._dataset_name(self.fake["root"], {"data": "../../etc"}), "unknown")


class AttackCollectorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.rag = Path(self.tmp.name) / "detection-rag"
        (self.rag / "data" / "raw").mkdir(parents=True)
        bundle = {"objects": [
            {"type": "x-mitre-matrix", "id": "m1", "tactic_refs": ["ta1", "ta2"]},
            {"type": "x-mitre-tactic", "id": "ta1", "name": "Credential Access", "x_mitre_shortname": "credential-access",
             "external_references": [{"source_name": "mitre-attack", "external_id": "TA0006"}]},
            {"type": "x-mitre-tactic", "id": "ta2", "name": "Stealth", "x_mitre_shortname": "stealth",
             "external_references": [{"source_name": "mitre-attack", "external_id": "TA0005"}]},
            {"type": "attack-pattern", "name": "Brute Force", "external_references": [{"source_name": "mitre-attack", "external_id": "T1110"}],
             "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "credential-access"}]},
            {"type": "attack-pattern", "name": "Password Spraying", "x_mitre_is_subtechnique": True,
             "external_references": [{"source_name": "mitre-attack", "external_id": "T1110.003"}],
             "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "credential-access"}]},
            {"type": "attack-pattern", "name": "Old thing", "revoked": True,
             "external_references": [{"source_name": "mitre-attack", "external_id": "T9999"}], "kill_chain_phases": []}]}
        raw = json.dumps(bundle).encode()
        (self.rag / "data" / "raw" / snapshot.ATTACK_FILE).write_bytes(raw)
        import hashlib
        self.good = hashlib.sha256(raw).hexdigest()

    def tearDown(self):
        self.tmp.cleanup()

    def _manifest(self, digest):
        (self.rag / "corpus_manifest.json").write_text(json.dumps({"sha256": {snapshot.ATTACK_FILE: digest}}))

    def test_reads_tactics_in_matrix_order_and_wanted_techniques(self):
        self._manifest(self.good)
        a = snapshot.collect_attack(self.rag, {"T1110.003"})
        self.assertNotIn("error", a)
        self.assertEqual([t["id"] for t in a["tactics"]], ["TA0006", "TA0005"])
        self.assertEqual(a["tactics"][0]["techniques_total"], 1)  # sub-techniques and revoked entries not counted
        self.assertEqual(a["techniques"]["T1110.003"], {"name": "Password Spraying", "tactics": ["credential-access"]})
        self.assertIn("T1110", a["techniques"])  # parent added for context
        self.assertIn("MITRE", a["attribution"])

    def test_refuses_a_bundle_whose_hash_does_not_match_the_manifest(self):
        self._manifest("0" * 64)
        self.assertIn("error", snapshot.collect_attack(self.rag, {"T1110.003"}))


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
                self.assertIn(a["alert_id"], s["triage"]["datasets"][run["dataset"]]["labels"])


@unittest.skipUnless(snapshot.DEFAULT_ROOTS["triage"].is_dir(), "triage-agents not present on this machine")
class RealProjectTests(unittest.TestCase):
    def test_real_projects_build_cleanly(self):
        s = snapshot.build_snapshot()
        t = s["triage"]
        self.assertEqual(len(t["datasets"]["data"]["alerts"]), 31)
        for run in t["runs"]:
            ds = t["datasets"][run["dataset"]]
            self.assertLessEqual(len(run["alerts"]), len(ds["alerts"]))
            cited = {r for a in run["alerts"] for r in a["cited_rows"]}
            self.assertFalse(cited - set(ds["rows"]), "every cited row is in the snapshot")
            self.assertNotIn("data", run["meta"], "raw data paths are never copied")


if __name__ == "__main__":
    unittest.main()
