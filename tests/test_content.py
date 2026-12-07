"""The teaching content must cover the data it explains, and must not drift from triage-agents."""
import ast
import re
import unittest
from pathlib import Path

from console import build, snapshot

SITE = Path(__file__).resolve().parent.parent / "site"


def _block_keys(src: str, name: str) -> set[str]:
    """Top-level keys of `name: { ... }` inside playbook.js (two-space indented object members)."""
    start = src.index(f"  {name}: {{")
    depth, i = 0, src.index("{", start)
    for j in range(i, len(src)):
        depth += {"{": 1, "}": -1}.get(src[j], 0)
        if depth == 0:
            body = src[i + 1:j]
            break
    return set(re.findall(r"^    ([a-z0-9_]+): ", body, flags=re.M))


class PlaybookCoverageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pb = (SITE / "assets" / "playbook.js").read_text(encoding="utf-8")
        cls.snap = build.parse((SITE / "data" / "snapshot.js").read_text(encoding="utf-8"))
        cls.runs = cls.snap["triage"]["runs"]

    def test_every_signal_step_action_and_alert_type_is_explained(self):
        sigs = {s["name"] for r in self.runs for a in r["alerts"] for w in a["workers"] for s in w.get("signals", [])}
        steps = {w["step"] for r in self.runs for a in r["alerts"] for w in a["workers"]}
        kinds = {x["kind"] for r in self.runs for x in r["actions"]}
        types = {a["alert_type"] for r in self.runs for a in r["alerts"]}
        self.assertFalse(sigs - _block_keys(self.pb, "signals"), "signals without an explanation")
        self.assertFalse(steps - _block_keys(self.pb, "steps"), "steps without an explanation")
        self.assertFalse(kinds - _block_keys(self.pb, "actions"), "actions without an explanation")
        self.assertFalse(types - _block_keys(self.pb, "alertTypes"), "alert types without a briefing")

    def test_practice_alerts_exist(self):
        ids = re.findall(r'\{ id: "([A-Z]\d+)"', self.pb)
        self.assertTrue(ids)
        self.assertFalse(set(ids) - set(self.snap["triage"]["datasets"]["data"]["alerts"]))

    @unittest.skipUnless((snapshot.DEFAULT_ROOTS["triage"] / "triage" / "policy.py").is_file(), "triage-agents not present")
    def test_mandatory_steps_match_triage_agents_policy(self):
        tree = ast.parse((snapshot.DEFAULT_ROOTS["triage"] / "triage" / "policy.py").read_text(encoding="utf-8"))
        real = next(ast.literal_eval(n.value) for n in ast.walk(tree)
                    if isinstance(n, (ast.Assign, ast.AnnAssign)) and getattr(getattr(n, "target", None) or n.targets[0], "id", "") == "MANDATORY_STEPS")
        block = self.pb[self.pb.index("  mandatory: {"):]
        block = block[:block.index("\n  },")]
        mine = {k: re.findall(r'"([a-z_]+)"', v) for k, v in re.findall(r"^    ([a-z0-9_]+): \[([^\]]*)\]", block, flags=re.M)}
        self.assertEqual(mine, {k: list(v) for k, v in real.items()})


class GlossaryReferenceTests(unittest.TestCase):
    def test_every_tooltip_key_used_by_the_pages_exists(self):
        app = "\n".join((SITE / "assets" / f).read_text(encoding="utf-8") for f in ("app.js", "soc.js", "mentor.js", "scripts.js", "write.js", "packets.js", "winevents.js", "hunts.js", "proof.js"))
        gloss = (SITE / "assets" / "glossary.js").read_text(encoding="utf-8")
        keys = set(re.findall(r'^  "([a-z0-9-]+)": \{ t:', gloss, flags=re.M))
        used = set(re.findall(r'\b(?:term|info)\("([a-z0-9-]+)"', app))
        used |= set(re.findall(r'chip\("[a-z]+", [^,()]+, "([a-z0-9-]+)"\)', app))
        used |= {k for grp in re.findall(r"terms: \[([^\]]*)\]", app) for k in re.findall(r'"([a-z0-9-]+)"', grp)}
        self.assertGreater(len(keys), 100)
        self.assertFalse(used - keys, "tooltip keys with no glossary entry")
        sees = {k for grp in re.findall(r"see: \[([^\]]*)\]", gloss) for k in re.findall(r'"([a-z0-9-]+)"', grp)}
        self.assertFalse(sees - keys, "glossary 'see' links to missing terms")


if __name__ == "__main__":
    unittest.main()
