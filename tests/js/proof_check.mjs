// Checks the "Prove it in 30 seconds" cards against the committed snapshot, and dumps what the Python
// tests need: the cards, the evidence each resolves to, the Markdown evidence pack, the lab/cloud data
// set (built twice, to prove it is deterministic) and an evidence-preservation bundle.
// Usage: node tests/js/proof_check.mjs   (prints JSON; exit code 1 on any failure)
import { readFileSync } from "node:fs";
import vm from "node:vm";
const root = new URL("../../site/", import.meta.url);
const load = (files) => {
  const ctx = { window: {}, performance, console };
  vm.createContext(ctx);
  for (const f of files) vm.runInContext(readFileSync(new URL(f, root), "utf8"), ctx);
  return ctx.window;
};
const W = load(["data/snapshot.js", "assets/kql.js", "assets/hunts.js", "assets/cloudlab.js", "assets/soc.js", "assets/proof.js"]);
const again = load(["assets/cloudlab.js"]);
const failures = [];
const P = W.SLC_PROOF, snap = W.SNAPSHOT;
const PAGES = /const PAGES = \[([^\]]*)\]/.exec(readFileSync(new URL("assets/app.js", root), "utf8"))[1].match(/"([a-z]+)"/g).map((s) => s.slice(1, -1));

const cards = P.CARDS.map((c) => {
  const r = P.resolve(c, snap);
  for (const k of ["id", "project", "title", "control", "command"]) if (!c[k] || typeof c[k] !== "string") failures.push(`${c.id}: missing ${k}`);
  if (!c.notProven || c.notProven.length < 2) failures.push(`${c.id}: say at least two things the evidence does not prove`);
  if (!c.maps || !c.maps.length) failures.push(`${c.id}: no framework mapping`);
  if (!/^#\/[a-z]+(\/[a-z0-9]+)?$/.test(c.show.href) || !PAGES.includes(c.show.href.split("/")[1])) failures.push(`${c.id}: "show it" link ${c.show.href} is not a console page`);
  if (c.evidence.kind === "hunts") for (const id of c.evidence.hunts) if (!W.HUNTS.some((h) => h.id === id)) failures.push(`${c.id}: hunt ${id} does not exist`);
  // the build's evidence must hold today: a card that claims a passing test whose outcome is not pass fails here
  if (!["proven", "computed", "suite"].includes(r.status)) failures.push(`${c.id}: evidence status is ${r.status}: ${r.lines.join(" / ")}`);
  if (r.lines.some((l) => /undefined|NaN|\[object/.test(l))) failures.push(`${c.id}: evidence line renders badly`);
  return { id: c.id, title: c.title, status: r.status, lines: r.lines, maps: c.maps, tests: c.evidence.tests || [], knownGap: c.evidence.knownGap || null, limit: c.evidence.limit || null, consoleTest: c.evidence.consoleTest || null, sourceTest: c.evidence.sourceTest || null, hunts: c.evidence.hunts || [] };
});
// the known gap and the documented limit are reported with their real outcomes
const tests = new Map(snap.rag.security_tests.groups.flatMap((g) => g.tests.map((t) => [`${t.class}.${t.name}`, t.outcome])));
for (const c of P.CARDS) {
  if (c.evidence.knownGap && tests.get(c.evidence.knownGap) !== "expected failure") failures.push(`${c.id}: the known gap should be an expected failure, is ${tests.get(c.evidence.knownGap)}`);
  if (c.evidence.limit && tests.get(c.evidence.limit) !== "pass") failures.push(`${c.id}: the documented-limit test should pass, is ${tests.get(c.evidence.limit)}`);
}
// a test the build reports as failing turns its card red (the status is computed, never typed in)
const broken = JSON.parse(JSON.stringify(snap));
broken.rag.security_tests.groups.forEach((g) => g.tests.forEach((t) => { if (t.name === "test_tampering_is_detected") t.outcome = "fail"; }));
if (P.resolve(P.CARDS.find((c) => c.id === "rag-audit"), broken).status !== "failing") failures.push("a failing audit-log test does not turn its card to failing");
const noRag = { ...snap, rag: { ...snap.rag, security_tests: { error: "probe did not run" } } };
if (P.resolve(P.CARDS.find((c) => c.id === "rag-acl"), noRag).status !== "missing") failures.push("a missing probe does not show as missing");

const md = P.markdown(snap, { "det-spray": { at: "2026-12-07T00:00:00Z", results: [{ id: "h05", rows: 2, ok: true, missing: [] }] } }, "2026-12-07T00:00:00Z");
for (const c of P.CARDS) if (!md.includes(`## ${c.title} (${c.project})`)) failures.push(`markdown: no section for ${c.id}`);
if (/undefined|\[object|NaN/.test(md)) failures.push("markdown: renders undefined, NaN or an object");
if (!md.includes("Re-run in the browser")) failures.push("markdown: an in-browser re-run is not recorded");

// evidence preservation: rows come out whole, unknown IDs are listed, the text is stable for the same input
const ds = { "data": {}, [W.SLC_CLOUD.name]: W.SLC_CLOUD.tables };
const caseObj = { id: "CASE-0007", title: "PayrollSync-Prod takeover", timeline: [{ rowId: "CAU-00008" }, { rowId: "CAU-00009" }, { rowId: "CAU-00008" }, { rowId: "NOPE-1" }, { text: "note without a row" }] };
const b1 = W.SLC_EVIDENCE.evidenceBundle(caseObj, ds, "2026-12-07T00:00:00Z"), b2 = W.SLC_EVIDENCE.evidenceBundle(caseObj, ds, "2026-12-07T00:00:00Z");
if (b1.text !== b2.text) failures.push("evidence bundle is not deterministic");
if (b1.rows.length !== 2 || b1.missing.join() !== "NOPE-1") failures.push(`evidence bundle: ${b1.rows.length} rows, missing ${b1.missing}`);

console.log(JSON.stringify({ failures, cards, markdown: md, cloud: W.SLC_CLOUD, cloudAgain: again.SLC_CLOUD, labTables: null, evidence: { text: b1.text, rows: b1.rows } }));
process.exitCode = failures.length ? 1 : 0;
