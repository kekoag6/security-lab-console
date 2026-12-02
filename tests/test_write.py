"""The "write it" exercises: every reference solution, run for real, prints the answer the page checks against."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def norm(line):
    # same rule as norm() in site/assets/write.js
    import re
    return re.sub(r"[\s,]+", " ", line.strip()).lower()


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class WriteExerciseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        r = subprocess.run(["node", str(REPO / "tests" / "js" / "write_check.mjs")], capture_output=True, text=True, timeout=120)
        cls.out = json.loads(r.stdout or "{}")
        cls.raw = r.stdout + r.stderr

    def run_script(self, ex, code):
        with tempfile.TemporaryDirectory() as tmp:
            for name, text in ex["files"].items():
                Path(tmp, name).write_text(text, encoding="utf-8")
            script = Path(tmp, "solve.py" if ex["lang"] == "Python" else "solve.sh")
            script.write_text(code, encoding="utf-8")
            argv = [sys.executable, "-I", "-B", script.name] if ex["lang"] == "Python" else ["bash", script.name]
            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C", "TZ": "America/Los_Angeles"}
            return subprocess.run(argv, cwd=tmp, capture_output=True, text=True, timeout=60, env=env)

    def test_content_and_checker(self):
        self.assertEqual(self.out.get("failures"), [], self.raw[:4000])
        self.assertEqual(len(self.out["exercises"]), 11)

    def test_every_reference_solution_prints_the_expected_answer(self):
        for ex in self.out["exercises"]:
            if ex["lang"] == "Bash" and not shutil.which("bash"):
                continue
            with self.subTest(exercise=ex["id"]):
                r = self.run_script(ex, ex["solution"])
                self.assertEqual(r.returncode, 0, r.stderr)
                got = [norm(l) for l in r.stdout.splitlines() if l.strip()]
                self.assertEqual(got, [norm(l) for l in ex["expected"]])

    def test_every_starter_runs_cleanly_and_is_not_already_the_answer(self):
        for ex in self.out["exercises"]:
            if ex["lang"] == "Bash" and not shutil.which("bash"):
                continue
            with self.subTest(exercise=ex["id"]):
                r = self.run_script(ex, ex["starter"])
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertNotEqual([norm(l) for l in r.stdout.splitlines() if l.strip()], [norm(l) for l in ex["expected"]])
                self.assertIn("TODO", ex["starter"])


if __name__ == "__main__":
    unittest.main()
