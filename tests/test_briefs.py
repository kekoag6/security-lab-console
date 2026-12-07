"""The Daily brief: console/briefs.py bundles briefs/*.md; tests/js/brief_check.mjs renders the page."""
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from console import briefs

REPO = Path(__file__).resolve().parent.parent
SAMPLE = """# Security podcast brief: Monday

Sources: paraphrased.

## Do one thing today
**Write a hunt** for *device-code* sign-ins.

---

## Show one: "Episode" (Dec 4)
*Source: show notes.*

1. **First story.** Detail with <img src=x onerror=alert(1)> in it.
2. Second story
   continues here.

- bullet one
- bullet **two**

### Small heading
Closing line.
"""


class BriefCollectorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name) / "briefs"
        self.dir.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, text):
        (self.dir / name).write_text(text, encoding="utf-8")

    def test_missing_folder_is_empty(self):
        self.assertEqual(briefs.collect_briefs(self.dir / "nope")["briefs"], [])

    def test_only_dated_markdown_newest_first_capped(self):
        for i in range(1, 17):
            self.write(f"2026-11-{i:02d}.md", f"# Brief {i}\n")
        self.write("notes.md", "# not a brief\n")
        self.write("2026-13-40.md", "# bad date\n")
        self.write("2026-11-30.txt", "# wrong extension\n")
        out = briefs.collect_briefs(self.dir)
        dates = [b["date"] for b in out["briefs"]]
        self.assertEqual(len(dates), 14)
        self.assertEqual(dates[0], "2026-11-16")
        self.assertEqual(dates, sorted(dates, reverse=True))
        self.assertEqual(out["total_files"], 16)
        self.assertEqual(out["briefs"][0]["title"], "Brief 16")

    def test_privacy_failure_leaves_one_brief_out_without_echoing_it(self):
        self.write("2026-12-06.md", "# Fine\n")
        self.write("2026-12-07.md", "# Bad\nsee /Users/someone/private\n")
        out = briefs.collect_briefs(self.dir)
        bad, ok = out["briefs"]
        self.assertEqual(set(bad), {"date", "error"})
        self.assertNotIn("/Users/", json.dumps(out))
        self.assertEqual(ok["title"], "Fine")

    def test_unreadable_brief_is_a_notice(self):
        (self.dir / "2026-12-07.md").write_bytes(b"\xff\xfe\x00bad")
        self.assertIn("UTF-8", briefs.collect_briefs(self.dir)["briefs"][0]["error"])

    def test_output_cannot_close_the_script_element(self):
        self.write("2026-12-07.md", "# T\n</script><script>alert(1)</script>\n")
        js = briefs.render(briefs.collect_briefs(self.dir))
        self.assertTrue(js.startswith(briefs.PREFIX))
        self.assertNotIn("<", js)

    def test_main_writes_the_file(self):
        self.write("2026-12-07.md", "# T\n")
        out = Path(self.tmp.name) / "site" / "briefs.js"
        self.assertEqual(briefs.main(["--briefs-dir", str(self.dir), "--out", str(out)]), 0)
        self.assertIn('"date":"2026-12-07"', out.read_text(encoding="utf-8"))

    def test_brief_files_are_git_ignored(self):
        for path in ("briefs/2026-12-07.md", "site/data/briefs.js"):
            r = subprocess.run(["git", "check-ignore", "-q", path], cwd=REPO)
            self.assertEqual(r.returncode, 0, path + " is not git-ignored")


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class BriefPageTests(unittest.TestCase):
    def test_page_renders_the_markdown_subset_as_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "briefs"
            d.mkdir()
            (d / "2026-12-07.md").write_text(SAMPLE, encoding="utf-8")
            (d / "2026-12-06.md").write_text("# Older\nsee /Users/x\n", encoding="utf-8")
            (Path(tmp) / "b.json").write_text(json.dumps(briefs.collect_briefs(d)), encoding="utf-8")
            r = subprocess.run(["node", str(REPO / "tests" / "js" / "brief_check.mjs"), str(Path(tmp) / "b.json")],
                               capture_output=True, text=True, timeout=120)
        out = json.loads(r.stdout or "{}")
        self.assertEqual(out.get("failures"), [], r.stdout + r.stderr)
        new, old = out["rendered"]["2026-12-07"], out["rendered"]["2026-12-06"]
        for tag in ("h1", "h2", "h3", "ol", "ul", "li", "strong", "em", "p", "section"):
            self.assertIn(tag, new["tags"])
        self.assertEqual(new["sections"], 3, "intro, then each ## heading (a --- rule closes a section)")
        self.assertNotIn("img", new["tags"])
        self.assertIn("<img src=x onerror=alert(1)>", new["text"])  # literal text, not an element
        self.assertIn("Second story continues here.", new["text"])
        self.assertNotIn("**", new["text"])
        self.assertTrue(old["error"])
        self.assertIn("left out", old["text"])


if __name__ == "__main__":
    unittest.main()
