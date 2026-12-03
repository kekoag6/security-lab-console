"""Career content, the homelab guide bundle and the detection-rag walkthrough bundle."""
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from console import snapshot

REPO = Path(__file__).resolve().parent.parent


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class CareerContentTests(unittest.TestCase):
    def test_projects_drills_and_guide_refer_to_real_things(self):
        r = subprocess.run(["node", str(REPO / "tests" / "js" / "career_check.mjs")], capture_output=True, text=True, timeout=120)
        out = json.loads(r.stdout or "{}")
        self.assertEqual(out.get("failures"), [], r.stdout + r.stderr)
        self.assertGreaterEqual(out.get("projects", 0), 12)
        self.assertGreaterEqual(out.get("guideSteps", 0), 1)


class GuideCollectorTests(unittest.TestCase):
    def write_guide(self, root, guide):
        (root / "guide").mkdir(parents=True)
        (root / "guide" / "lab-guide.json").write_text(json.dumps(guide), encoding="utf-8")

    def test_guide_is_whitelisted_and_coerced_to_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write_guide(root, {"title": "Lab", "caveat": "c", "secret_field": "x", "places": {"mac": {"name": "Mac", "what": "w", "extra": 1}},
                                    "skills": {"bash": {"name": "Bash", "why": "y"}},
                                    "parts": [{"id": "p0", "title": "P", "goal": "g", "steps": [
                                        {"id": "s1", "title": "T", "where": "mac", "status": "weird", "owner_only": 1,
                                         "do": ["a", {"html": "<b>"}, 3], "cmd": {"shell": "bash", "text": "ls"}, "skills": ["bash"], "junk": "z"},
                                        {"title": "no id, dropped"}]}]})
            g = snapshot.collect_guide(root)
        self.assertNotIn("secret_field", g)
        self.assertEqual(g["places"], {"mac": {"name": "Mac", "what": "w"}})
        st = g["parts"][0]["steps"]
        self.assertEqual(len(st), 1)
        self.assertEqual(st[0]["status"], "todo")
        self.assertIs(st[0]["owner_only"], True)
        self.assertEqual(st[0]["do"], ["a", "3"])
        self.assertEqual(st[0]["cmd"], {"shell": "bash", "text": "ls"})
        self.assertNotIn("junk", st[0])

    def test_guide_failing_the_privacy_check_is_left_out_without_echoing_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write_guide(root, {"title": "Lab", "parts": [{"id": "p0", "title": "P", "steps": [
                {"id": "s1", "title": "T", "where": "mac", "do": ["open /Users/someone/private"]}]}]})
            g = snapshot.collect_guide(root)
        self.assertIn("error", g)
        self.assertNotIn("/Users/", json.dumps(g))

    def test_missing_guide_is_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(snapshot.collect_guide(Path(tmp)))


class RagWalkthroughCollectorTests(unittest.TestCase):
    """detection-rag's guide/walkthrough.json goes through the same collector and checks as the lab guide."""
    def write_walkthrough(self, root, guide):
        (root / "guide").mkdir(parents=True)
        (root / "guide" / "walkthrough.json").write_text(json.dumps(guide), encoding="utf-8")

    def test_missing_walkthrough_is_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(snapshot.collect_rag_walkthrough(Path(tmp)))
            self.assertIsNone(snapshot.collect_rag(Path(tmp), check_dirty=False)["walkthrough"])

    def test_malformed_steps_are_dropped_and_fields_whitelisted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write_walkthrough(root, {"title": "Walk", "extra": "x", "parts": [
                {"id": "p1", "title": "P", "steps": [
                    "not a step", {"title": "no id"}, {"id": "p1-ok", "status": "done", "do": ["a", None, ["n"]], "html": "<b>"}]},
                "not a part"]})
            g = snapshot.collect_rag_walkthrough(root)
        self.assertNotIn("extra", g)
        self.assertEqual(len(g["parts"]), 1)
        st = g["parts"][0]["steps"]
        self.assertEqual([s["id"] for s in st], ["p1-ok"])
        self.assertEqual(st[0]["status"], "done")
        self.assertEqual(st[0]["do"], ["a"])
        self.assertNotIn("html", st[0])

    def test_unparseable_walkthrough_is_a_notice_not_a_failed_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "guide").mkdir()
            (root / "guide" / "walkthrough.json").write_text("{not json", encoding="utf-8")
            g = snapshot.collect_rag_walkthrough(root)
        self.assertEqual(set(g), {"error"})
        self.assertIn("not valid JSON", g["error"])

    def test_walkthrough_failing_the_privacy_check_is_left_out_without_echoing_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write_walkthrough(root, {"title": "Walk", "parts": [{"id": "p0", "title": "P", "steps": [
                {"id": "s1", "title": "T", "where": "editor", "do": ["open /Users/someone/private"]}]}]})
            g = snapshot.collect_rag_walkthrough(root)
            rag = snapshot.collect_rag(root, check_dirty=False)
        self.assertIn("error", g)
        self.assertIn("walkthrough.json in detection-rag", g["error"])
        self.assertNotIn("/Users/", json.dumps(g))
        self.assertEqual(rag["walkthrough"], g)  # the rest of the RAG section still builds


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class GuidePageRenderTests(unittest.TestCase):
    """tests/js/guide_check.mjs loads assets/homelab.js and renders the index and every step of each guide."""
    def run_check(self, snap_path=None):
        cmd = ["node", str(REPO / "tests" / "js" / "guide_check.mjs")] + ([str(snap_path)] if snap_path else [])
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        out = json.loads(r.stdout or "{}")
        self.assertEqual(out.get("failures"), [], r.stdout + r.stderr)
        return out["guides"]

    def test_bundled_snapshot_renders_every_guide_step(self):
        guides = self.run_check()
        self.assertGreaterEqual(guides["homelab"]["steps"], 1)
        for g in guides.values():
            self.assertEqual(g["rendered"], g["steps"])

    def test_walkthrough_page_renders_every_step(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "guide").mkdir()
            steps = lambda pid, n: [{"id": f"{pid}-s{i}", "title": f"Step {pid} {i}", "where": "practice", "do": ["d"],
                                     "cmd": {"shell": "bash", "text": "python3 -m unittest"} if i == 0 else None,
                                     "owner_only": i == 1, "skills": ["rag-retrieval"]} for i in range(n)]
            (root / "guide" / "walkthrough.json").write_text(json.dumps({
                "title": "Walk", "intro": "i", "caveat": "c", "places": {"practice": {"name": "Practice copy", "what": "w"}},
                "skills": {"rag-retrieval": {"name": "Retrieval", "why": "y"}}, "legend": {"do": "Do"},
                "parts": [{"id": "p0", "title": "A", "goal": "g", "steps": steps("p0", 2)},
                          {"id": "p1", "title": "B", "goal": "g", "steps": steps("p1", 3)}]}), encoding="utf-8")
            snap = {"homelab": {"guide": None, "exercises": []}, "rag": {"walkthrough": snapshot.collect_rag_walkthrough(root)}}
            (root / "snap.json").write_text(json.dumps(snap), encoding="utf-8")
            guides = self.run_check(root / "snap.json")
        self.assertEqual(guides["ragwalk"], {"steps": 5, "rendered": 5})
        self.assertEqual(guides["homelab"]["error"], "absent")


if __name__ == "__main__":
    unittest.main()
