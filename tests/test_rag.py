import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from console import snapshot
from tests._fake import tree_state


def make_rag_root(base: Path) -> Path:
    root = base / "detection-rag"
    (root / "eval" / "results" / "heldout").mkdir(parents=True)
    (root / "eval" / "questions_heldout.jsonl").write_text(
        json.dumps({"id": "h01", "question": "kerberoasting detection", "relevant": ["doc-a"], "tags": ["lexical"]}) + "\n" +
        json.dumps({"id": "h99", "question": "what is the weather", "relevant": [], "tags": []}) + "\n")
    (root / "eval" / "results" / "heldout" / "bm25.json").write_text(json.dumps({
        "overall": {"recall@5": 0.5, "mrr@10": 0.5, "n": 1}, "slices": {"lexical": {"recall@5": 0.5, "n": 1}},
        "refusal": {"min_confidence": 0.12, "out_of_scope_refused": 1, "out_of_scope_total": 1},
        "per_question": [{"id": "h01", "confidence": 0.4, "rr": 0.5, "recall@5": 1.0, "tags": ["lexical"], "top5": ["doc-b", "doc-a"]},
                         {"id": "h99", "confidence": 0.05, "tags": []}]}))
    (root / "tests").mkdir()
    (root / "tests" / "test_x.py").write_text("def test_a():\n    pass\ndef test_b():\n    pass\n")
    return root


class RagCollectorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.rag = make_rag_root(Path(self.tmp.name))

    def tearDown(self):
        self.tmp.cleanup()

    def test_eval_results_carry_question_text_and_answerability(self):
        r = snapshot.collect_rag(self.rag, check_dirty=False)
        v = r["eval_sets"]["heldout"]["bm25"]
        self.assertEqual(v["overall"]["recall@5"], 0.5)
        q = {x["id"]: x for x in v["per_question"]}
        self.assertEqual(q["h01"]["question"], "kerberoasting detection")
        self.assertTrue(q["h01"]["answerable"])
        self.assertFalse(q["h99"]["answerable"])
        self.assertEqual(r["tests_defined"], 2)

    def test_live_mode_starts_no_process_even_when_projects_exist(self):
        roots = {"triage": Path(self.tmp.name) / "none", "rag": self.rag, "homelab": Path(self.tmp.name) / "none"}
        with mock.patch.object(snapshot.subprocess, "run") as run, mock.patch.object(snapshot.subprocess, "Popen") as popen:
            s = snapshot.build_snapshot(roots, mode="live", rag_probe={"examples": [{"id": "x"}], "attack": {"tactics": []}})
        run.assert_not_called()
        popen.assert_not_called()
        self.assertEqual(s["rag"]["examples"], [{"id": "x"}])
        self.assertEqual(s["attack"], {"tactics": []})

    def test_probe_gets_numpy_but_not_the_user_site(self):
        with mock.patch.object(snapshot.subprocess, "run") as run:
            run.return_value = mock.Mock(returncode=0, stdout="{}", stderr="")
            snapshot.run_rag_probe(self.rag, "tests")
        args, env = run.call_args.args[0], run.call_args.kwargs["env"]
        self.assertIn("-s", args)
        self.assertEqual(env["PYTHONNOUSERSITE"], "1")
        self.assertEqual(env.get("PYTHONPATH"), snapshot.numpy_path())
        if snapshot.numpy_path():
            self.assertTrue((Path(snapshot.numpy_path()) / "numpy" / "__init__.py").is_file())

    def test_probe_failure_is_reported_not_raised(self):
        out = snapshot.run_rag_probe(Path(self.tmp.name) / "not-a-repo", "examples")
        self.assertIn("error", out)


@unittest.skipUnless((snapshot.DEFAULT_ROOTS["rag"] / "detection_rag").is_dir(), "detection-rag not present")
class RealRagProbeTests(unittest.TestCase):
    def test_probe_and_security_tests_leave_detection_rag_unchanged(self):
        root = snapshot.DEFAULT_ROOTS["rag"]
        watched = [root / "detection_rag", root / "tests", root / "eval", root / "corpus"]
        before = {str(d): tree_state(d) for d in watched}
        ex = snapshot.run_rag_probe(root, "examples")
        tests = snapshot.run_rag_probe(root, "tests")
        self.assertNotIn("error", ex, ex.get("error"))
        self.assertNotIn("error", tests, tests.get("error"))
        self.assertEqual({e["id"] for e in ex["examples"]}, {"acl", "injection", "poisoning"})
        acl = next(e for e in ex["examples"] if e["id"] == "acl")
        public = next(r for r in acl["runs"] if r["clearance"] == "public")
        self.assertFalse([h for h in public["hits"] if h["classification"] == "restricted"],
                         "a public caller never sees a restricted chunk")
        self.assertTrue(tests["groups"])
        broken = [f"{t['class']}.{t['name']}: {t.get('detail', '')}" for g in tests["groups"] for t in g["tests"]
                  if t["outcome"] in ("error", "fail")]
        self.assertFalse(broken, "every security test runs in the probe (an environment error is not a result)")
        self.assertEqual(before, {str(d): tree_state(d) for d in watched}, "nothing written into detection-rag")


if __name__ == "__main__":
    unittest.main()
