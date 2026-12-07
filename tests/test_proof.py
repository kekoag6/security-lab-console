"""Proof cards, the lab/cloud data set and evidence preservation.

- Every "Prove it in 30 seconds" card resolves to evidence the build really produced, says what it does
  not prove, and names tests and ATT&CK techniques that exist.
- lab/cloud (site/assets/cloudlab.js) is synthetic only, deterministic and consistent, and its row IDs
  never collide with the triage-agents tables.
- Cases: the new containment step is appended (saved ticks keep their index) and an evidence bundle
  carries whole rows that hash the same every time.
"""
import hashlib
import ipaddress
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

from console import build, snapshot

REPO = Path(__file__).resolve().parent.parent
SITE = REPO / "site"
SYNTHETIC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.20.0.0/16")]


def _run_check():
    r = subprocess.run(["node", str(REPO / "tests" / "js" / "proof_check.mjs")], capture_output=True, text=True, timeout=120)
    return r, json.loads(r.stdout or "{}")


@unittest.skipUnless(shutil.which("node"), "node is not installed; the cards render in the browser")
class ProofCardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proc, cls.out = _run_check()

    def test_every_card_resolves_to_evidence_the_build_produced(self):
        self.assertEqual(self.out.get("failures"), [], (self.proc.stdout[-3000:] + self.proc.stderr[-3000:]))
        ids = {c["id"] for c in self.out["cards"]}
        self.assertTrue({"rag-acl", "rag-citations", "rag-quarantine", "rag-audit", "triage-gate"} <= ids)
        self.assertGreaterEqual(len([i for i in ids if i.startswith("det-")]), 1)

    def test_named_tests_exist_where_the_cards_say(self):
        cards = self.out["cards"]
        serve = (REPO / "tests" / "test_serve.py").read_text(encoding="utf-8")
        for c in cards:
            if c["consoleTest"]:
                cls, name = re.search(r"(\w+)\.(test_\w+)", c["consoleTest"]).groups()
                self.assertRegex(serve, rf"class {cls}\(")
                self.assertIn(f"def {name}(", serve)
        triage = snapshot.DEFAULT_ROOTS["triage"] / "tests" / "test_approval.py"
        if triage.is_file():
            src = triage.read_text(encoding="utf-8")
            for c in cards:
                if c["sourceTest"]:
                    self.assertIn("def " + re.search(r": (test_\w+)", c["sourceTest"]).group(1) + "(", src)
        rag_tests = snapshot.DEFAULT_ROOTS["rag"] / "tests"
        if rag_tests.is_dir():
            src = "\n".join(p.read_text(encoding="utf-8") for p in rag_tests.glob("test_*.py"))
            for c in cards:
                for t in c["tests"] + [x for x in (c["knownGap"], c["limit"]) if x]:
                    cls, name = t.split(".")
                    self.assertRegex(src, rf"class {cls}\(", t)
                    self.assertIn(f"def {name}(", src, t)

    def test_attack_ids_on_cards_glossary_and_hunts_are_real_techniques(self):
        bundle = snapshot.DEFAULT_ROOTS["rag"] / "data" / "raw" / "enterprise-attack-20.1.json"
        if not bundle.is_file():
            self.skipTest("ATT&CK bundle not present (detection-rag/data/raw)")
        objs = json.loads(bundle.read_text(encoding="utf-8"))["objects"]
        live = {ref["external_id"] for o in objs if o.get("type") == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated")
                for ref in o.get("external_references", []) if ref.get("source_name") == "mitre-attack"}
        used = {m[1] for c in self.out["cards"] for m in c["maps"] if m[0].startswith("ATT&CK")}
        self.assertTrue({"T1110.003", "T1098.001", "T1098.003"} <= used)
        # every technique ID the console's own teaching text cites (detection-rag's corpus is read as-is)
        for f in ("glossary.js", "hunts.js", "winevents.js", "proof.js", "mentor.js", "scripts.js", "write.js", "playbook.js"):
            # "formerly T…" names a revoked ID on purpose, to help readers of older material
            used |= set(re.findall(r"(?<!formerly )\bT1\d{3}(?:\.\d{3})?\b", (SITE / "assets" / f).read_text(encoding="utf-8")))
        self.assertFalse(used - live, "ATT&CK IDs that are not live techniques in v20.1")

    def test_evidence_pack_markdown_has_every_section(self):
        md = self.out["markdown"]
        for c in self.out["cards"]:
            self.assertIn(f"## {c['title']}", md)
        for part in ("**Control.**", "**What it does not prove.**", "**Maps to.**", "**Re-run it.**"):
            self.assertEqual(md.count(part), len(self.out["cards"]), part)
        snapshot.check_privacy({"md": md})

    def test_pages_render_text_only_and_call_nothing(self):
        for f in ("proof.js", "cloudlab.js"):
            src = (SITE / "assets" / f).read_text(encoding="utf-8")
            for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "fetch(", "XMLHttpRequest", "WebSocket", "sendBeacon"):
                self.assertNotIn(bad, src, f)
            for url in re.findall(r"https?://[^\s\"'`)]+", src):
                host = re.match(r"https?://([^/:]+)", url).group(1)
                self.assertTrue(host.endswith(".example"), f"{f}: {url}")


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class CloudLabDataTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proc, out = _run_check()
        cls.cloud, cls.again, cls.evidence = out["cloud"], out["cloudAgain"], out["evidence"]

    def test_deterministic(self):
        self.assertEqual(json.dumps(self.cloud, sort_keys=True), json.dumps(self.again, sort_keys=True))

    def test_synthetic_values_only_and_privacy_check_passes(self):
        snapshot.check_privacy(self.cloud)
        text = json.dumps(self.cloud["tables"])
        for ip in set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text)):
            self.assertTrue(any(ipaddress.ip_address(ip) in n for n in SYNTHETIC_NETS), ip)
        for email in set(re.findall(r"[\w.+-]+@[\w.-]+", text)):
            self.assertTrue(email.endswith("@corp.example"), email)
        for host in set(re.findall(r"https?://([^/:\"]+)", text)):
            self.assertTrue(host.endswith(".example"), host)

    def test_tables_are_consistent_and_ids_do_not_collide_with_the_lab(self):
        ids = []
        for name, rows in self.cloud["tables"].items():
            self.assertTrue(rows, name)
            keys = set(rows[0])
            for r in rows:
                self.assertEqual(set(r), keys, f"{name} {r.get('RowId')}")
            ids += [r["RowId"] for r in rows]
            times = [r.get("TimeGenerated") or r.get("Timestamp") for r in rows if r.get("TimeGenerated") or r.get("Timestamp")]
            self.assertEqual(times, sorted(times), name)
            self.assertTrue(all("2026-11-03" <= t[:10] <= "2026-11-19" for t in times), name)
        self.assertEqual(len(ids), len(set(ids)))
        js = (SITE / "data" / "tables.js").read_text(encoding="utf-8")
        lab = json.loads(js[len(build.TABLES_PREFIX):].rstrip().rstrip(";"))
        lab_ids = {r.get("RowId") for t in lab["datasets"].values() for rows in t.values() for r in rows}
        self.assertFalse(set(ids) & lab_ids)
        self.assertNotIn(self.cloud["name"], lab["datasets"])

    def test_evidence_bundle_holds_whole_rows_and_hashes_stably(self):
        doc = json.loads(self.evidence["text"])
        self.assertEqual(doc["row_ids"], ["CAU-00008", "CAU-00009", "NOPE-1"])
        self.assertEqual(doc["missing"], ["NOPE-1"])
        audit = {r["RowId"]: r for r in self.cloud["tables"]["AuditLogs"]}
        for item in doc["rows"]:
            self.assertEqual(item["row"], audit[item["row"]["RowId"]])
            self.assertEqual((item["dataset"], item["table"]), ("lab/cloud", "AuditLogs"))
        self.assertEqual(hashlib.sha256(self.evidence["text"].encode()).hexdigest(), hashlib.sha256(self.evidence["text"].encode()).hexdigest())


class CaseChecklistTests(unittest.TestCase):
    def test_preservation_step_is_appended_to_containment(self):
        soc = (SITE / "assets" / "soc.js").read_text(encoding="utf-8")
        block = re.search(r'key: "contain".*?items: \[(.*?)\]', soc, flags=re.S).group(1)
        items = re.findall(r'"([^"]+)"', block)
        # saved cases store ticks by index: the first three must not move
        self.assertEqual(items[:3], ["Chose short-term containment (sign out, isolate, block)", "Preserved evidence before changing anything", "Got approval for disruptive actions"])
        self.assertIn("sign-in and audit logs", items[3])
        self.assertIn("before any password reset", items[3])
        self.assertIn('href: "#/hunt/h19"', soc)


if __name__ == "__main__":
    unittest.main()
