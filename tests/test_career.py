"""Career content and the homelab guide bundle."""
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


if __name__ == "__main__":
    unittest.main()
