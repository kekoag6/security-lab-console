"""The synthetic Windows Security and Sysmon events: well-formed, consistent, synthetic, and rendered safely."""
import json
import re
import shutil
import subprocess
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class WindowsEventTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        r = subprocess.run(["node", str(REPO / "tests" / "js" / "winlog_check.mjs")], capture_output=True, text=True, timeout=120)
        cls.raw = r.stdout + r.stderr
        cls.out = json.loads(r.stdout or "{}")

    def test_coverage_consistency_and_agreement_with_the_lab_tables(self):
        self.assertEqual(self.out.get("failures"), [], self.raw[-4000:])
        self.assertGreaterEqual(self.out["security"], 40)
        self.assertGreaterEqual(self.out["sysmon"], 25)

    def test_every_event_is_well_formed_xml_that_round_trips(self):
        for ev in self.out["xml"]:
            with self.subTest(event=ev["rid"]):
                root = ET.fromstring(ev["xml"])
                self.assertEqual(root.tag, "{%s}Event" % NS["e"])
                self.assertEqual(root.findtext("e:System/e:EventID", namespaces=NS), str(ev["id"]))
                if ev["id"] == 1102:
                    fields = {c.tag.split("}")[1]: c.text or "" for c in root.find("e:UserData", NS)[0]}
                else:
                    fields = {d.get("Name"): d.text or "" for d in root.findall("e:EventData/e:Data", NS)}
                self.assertEqual(fields, ev["data"])  # escaping (&quot;, &amp;) round-trips exactly

    def test_the_sysmon_export_parses_and_holds_only_sysmon_events(self):
        root = ET.fromstring(self.out["sysmonXml"])
        events = root.findall("e:Event", NS)
        self.assertEqual(len(events), self.out["sysmon"])
        self.assertEqual({e.findtext("e:System/e:Channel", namespaces=NS) for e in events}, {"Microsoft-Windows-Sysmon/Operational"})

    def test_the_page_renders_text_only(self):
        src = (REPO / "site" / "assets" / "winevents.js").read_text(encoding="utf-8")
        for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "fetch(", "XMLHttpRequest"):
            self.assertNotIn(bad, src)
        self.assertIsNone(re.search(r"https?://(?!schemas\.microsoft\.com/win/2004/08/events/event|manifests\.microsoft\.com/win/2004/08/windows/eventlog|203\.0\.113\.)", src))


if __name__ == "__main__":
    unittest.main()
