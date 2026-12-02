"""The Packets page: synthetic captures, the display-filter subset, the lessons, and write-it exercise pk01.

tests/js/packets_check.mjs checks the captures (lengths, sequence numbers, synthetic addresses), the filter
engine (results and error messages), every task and question, and agreement with the lab's logs. This file
runs that check, then runs pk01's reference solution and starter for real in Python against the same CSV
export the page offers, the same way tests/test_write.py runs the other exercises.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SITE = REPO / "site"


def norm(line):
    # same rule as norm() in site/assets/write.js
    return re.sub(r"[\s,]+", " ", line.strip()).lower()


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class PacketsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        r = subprocess.run(["node", str(REPO / "tests" / "js" / "packets_check.mjs")], capture_output=True, text=True, timeout=120)
        cls.raw = r.stdout + r.stderr
        cls.out = json.loads(r.stdout or "{}")

    def run_script(self, ex, code):
        with tempfile.TemporaryDirectory() as tmp:
            for name, text in ex["files"].items():
                Path(tmp, name).write_text(text, encoding="utf-8")
            Path(tmp, "solve.py").write_text(code, encoding="utf-8")
            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C", "TZ": "America/Los_Angeles"}
            return subprocess.run([sys.executable, "-I", "-B", "solve.py"], cwd=tmp, capture_output=True, text=True, timeout=60, env=env)

    def test_captures_filters_and_lessons(self):
        self.assertEqual(self.out.get("failures"), [], self.raw[:4000])
        self.assertEqual(self.out["counts"], {"handshake": 10, "dns": 6, "tls": 12, "download": 14, "beacon": 72, "scan": 43})

    def test_reference_solution_prints_the_expected_answer(self):
        ex = self.out["exercise"]
        r = self.run_script(ex, ex["solution"])
        self.assertEqual(r.returncode, 0, r.stderr)
        got = [norm(l) for l in r.stdout.splitlines() if l.strip()]
        self.assertEqual(got, [norm(l) for l in ex["expected"]])

    def test_starter_runs_cleanly_and_is_not_already_the_answer(self):
        ex = self.out["exercise"]
        r = self.run_script(ex, ex["starter"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotEqual([norm(l) for l in r.stdout.splitlines() if l.strip()], [norm(l) for l in ex["expected"]])
        self.assertIn("TODO", ex["starter"])

    def test_export_parses_as_csv_in_python(self):
        import csv
        import io
        text = self.out["exercise"]["files"]["scan.csv"]
        rows = list(csv.DictReader(io.StringIO(text)))
        self.assertEqual(len(rows), 43)
        self.assertEqual(list(rows[0]), ["No.", "Time", "Source", "Destination", "Protocol", "Length", "Info"])
        self.assertTrue(any("[SYN, ACK]" in r["Info"] for r in rows))
        # splitting on commas, the mistake the exercise warns about, really does break these rows
        self.assertTrue(any(len(line.split(",")) != 7 for line in text.splitlines()))


class PacketsPageSafetyTests(unittest.TestCase):
    def setUp(self):
        self.js = (SITE / "assets" / "packets.js").read_text(encoding="utf-8")
        self.html = (SITE / "index.html").read_text(encoding="utf-8")

    def test_renders_text_only_and_runs_nothing(self):
        for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "setTimeout(\"", "fetch(", "XMLHttpRequest", "import("):
            self.assertNotIn(bad, self.js, bad)

    def test_no_links_to_outside_sites(self):
        # sample-capture sources are named, never linked; the only URLs are the synthetic ones inside packets
        for url in re.findall(r"https?://[^\s\"'`)]+", self.js):
            self.assertTrue(url.startswith("http://${") or re.match(r"http://(203\.0\.113|10\.20\.0)\.", url), url)
        self.assertNotRegex(self.js, r'href: "https?:')

    def test_loaded_after_write_js_and_before_app_js_under_the_same_csp(self):
        scripts = re.findall(r'<script src="([^"]+)"', self.html)
        self.assertLess(scripts.index("assets/write.js"), scripts.index("assets/packets.js"))
        self.assertLess(scripts.index("assets/packets.js"), scripts.index("assets/app.js"))
        self.assertIn('<link rel="stylesheet" href="assets/packets.css">', self.html)
        csp = re.search(r'Content-Security-Policy" content="([^"]+)"', self.html).group(1)
        self.assertIn("script-src 'self'", csp)
        self.assertNotIn("unsafe", csp)
        self.assertNotIn("style=", (SITE / "assets" / "packets.js").read_text(encoding="utf-8").replace('"style-src', ""))


if __name__ == "__main__":
    unittest.main()
