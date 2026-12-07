// Checks the mentor content against the engine and the data. Prints JSON; exit 1 on failure.
import { readFileSync } from "node:fs";
import vm from "node:vm";
const root = new URL("../../site/", import.meta.url);
const ctx = { window: {}, performance, atob, TextDecoder, console };
vm.createContext(ctx);
for (const f of ["assets/kql.js", "assets/hunts.js", "assets/mentor.js", "assets/winevents.js", "assets/scripts.js", "assets/write.js", "data/tables.js", "data/snapshot.js"]) vm.runInContext(readFileSync(new URL(f, root), "utf8"), ctx);
const { KQL, HUNTS, SLC_MENTOR_DATA: M, LAB_TABLES, SNAPSHOT } = ctx.window;
const db = KQL.load(LAB_TABLES.datasets["data"]);
const fails = [];
const PAGES = ["overview", "shift", "triage", "investigate", "cases", "hunt", "rag", "coverage", "homelab", "ragwalk", "network", "packets", "toolbox", "sops", "scripts", "write", "winlogs", "learn", "career", "brief"];
const LESSONS = ctx.window.SLC_SCRIPT_LESSONS;
const alerts = SNAPSHOT.triage.datasets.data.alerts;
const runIds = new Set(SNAPSHOT.triage.runs.map((r) => r.run_id));
const sopIds = new Set(M.SOPS.map((s) => s.id));
const okHref = (href, where) => {
  const parts = href.replace(/^#\//, "").split("/");
  if (!PAGES.includes(parts[0])) fails.push(`${where}: unknown page in ${href}`);
  if (parts[0] === "investigate" && parts[1]) { if (!runIds.has(parts[1])) fails.push(`${where}: unknown run in ${href}`); if (!alerts[parts[2]]) fails.push(`${where}: unknown alert in ${href}`); }
  if (parts[0] === "hunt" && parts[1] && !HUNTS.some((h) => h.id === parts[1])) fails.push(`${where}: unknown hunt in ${href}`);
  if (parts[0] === "sops" && parts[1] && !sopIds.has(parts[1])) fails.push(`${where}: unknown SOP in ${href}`);
  if (parts[0] === "scripts" && parts[1] && !LESSONS.some((l) => l.id === parts[1])) fails.push(`${where}: unknown lesson in ${href}`);
  if (parts[0] === "write" && parts[1] && !ctx.window.SLC_WRITE.EXERCISES.some((x) => x.id === parts[1])) fails.push(`${where}: unknown exercise in ${href}`);
};
let queries = 0;
for (const s of M.SOPS) s.steps.forEach((st, i) => {
  const w = `${s.id} step ${i + 1}`;
  if (!st.do) return;
  if (st.do.href) okHref(st.do.href, w);
  if (st.do.sop && !sopIds.has(st.do.sop)) fails.push(`${w}: unknown SOP ${st.do.sop}`);
  if (st.do.hunt) { queries++; try { const r = KQL.run(st.do.hunt, db); if (!r.rows.length) fails.push(`${w}: query returns no rows`); } catch (e) { fails.push(`${w}: query error: ${e.message}`); } }
});
for (const d of M.DAYS) d.tasks.forEach((t) => {
  const w = `day ${d.n} ${t.id}`;
  if (t.href) okHref(t.href, w);
  if (t.sop && !sopIds.has(t.sop)) fails.push(`${w}: unknown SOP`);
  if (t.quiz && !M.QUIZ[t.quiz]) fails.push(`${w}: unknown quiz`);
  const c = t.check || {};
  if (c.hunt && !HUNTS.some((h) => h.id === c.hunt)) fails.push(`${w}: unknown hunt ${c.hunt}`);
  if (c.inv && !alerts[c.inv]) fails.push(`${w}: unknown alert ${c.inv}`);
  if (c.sop && !sopIds.has(c.sop)) fails.push(`${w}: unknown SOP ${c.sop}`);
  if (c.script && !LESSONS.some((l) => l.id === c.script)) fails.push(`${w}: unknown lesson ${c.script}`);
  if (c.write && !ctx.window.SLC_WRITE.EXERCISES.some((x) => x.id === c.write)) fails.push(`${w}: unknown exercise ${c.write}`);
  if (!t.quiz && !Object.keys(c).length) fails.push(`${w}: task has no completion check`);
});
// data-based quiz answers must be true in the data
const q = (src) => KQL.run(src, db).rows;
const ans = (id) => M.QUIZ[id].options[M.QUIZ[id].a];
const base = SNAPSHOT.triage.runs.find((r) => r.run_id.endsWith("190336279401Z-baseline"));
const a01 = base.alerts.find((a) => a.alert_id === "A01");
if (!a01.workers.some((w) => (w.signals || []).some((s) => s.name === ans("q2") && s.severity === "high"))) fails.push("q2: A01 lacks a high mfa_denied_burst signal");
if (!q('SigninLogs | where ResultType == "50126" | distinct ResultDescription').some((r) => /invalid username or password/i.test(r.ResultDescription))) fails.push("q3: 50126 is not invalid username or password");
if (!q('Watchlist | where Item == "192.0.2.10" and Category == "corp_vpn"').length) fails.push("q4: 192.0.2.10 is not the VPN");
if (!q('SigninLogs | where ResultType == "50126" | summarize Users = dcount(UserPrincipalName) by IPAddress | where Users >= 5').some((r) => r.IPAddress === "192.0.2.10")) fails.push("q4: 192.0.2.10 not in spray results");
const clickers = q('UrlClickEvents | where NetworkMessageId in (EmailEvents | where SenderFromDomain in (ThreatIntelIndicators | where IndicatorType == "domain" | project Indicator) | project NetworkMessageId) | distinct AccountUpn').map((r) => r.AccountUpn).sort();
if (JSON.stringify(clickers) !== JSON.stringify(["carol.silva@corp.example", "jack.moreau@corp.example"])) fails.push("q5: clickers are " + clickers);
const enc = q('DeviceProcessEvents | where ProcessCommandLine has "-EncodedCommand" | project DeviceName, InitiatingProcessFileName');
if (!enc.some((r) => r.DeviceName === "WS-ERIN01" && r.InitiatingProcessFileName === "agentexecutor.exe")) fails.push("q6: WS-ERIN01 parent is not agentexecutor.exe");
if (q('ThreatIntelIndicators | where Indicator == "203.0.113.153"').length) fails.push("q7: 203.0.113.153 is on threat intel");
if (!q('DeviceNetworkEvents | where RemoteIP == "203.0.113.153" | summarize n = count() by DeviceName').some((r) => r.DeviceName === "WS-JACK01" && r.n === 30)) fails.push("q7: WS-JACK01 does not make 30 connections");
// script lessons: every note attaches to a line (homelab files read from the bundled snapshot), queries run
let lessonNotes = 0;
for (const L of LESSONS) {
  let text = L.code;
  if (!text) { const f = (SNAPSHOT.homelab.files || {})[L.source.file]; if (!f) { fails.push(`lesson ${L.id}: homelab file ${L.source.file} missing`); continue; }
    let lines = f.text.split("\n"); if (L.source.section) { const [a, b] = L.source.section.map((x) => new RegExp(x)); const i = lines.findIndex((l) => a.test(l)); const j = lines.findIndex((l, k) => k > i && b.test(l)); if (i >= 0) lines = lines.slice(i, j > i ? j : undefined); } text = lines.join("\n"); }
  const lines = text.split("\n"); const at = {};
  L.notes.forEach((n) => { const re = new RegExp(n.m); const i = lines.findIndex((l, k) => !at[k] && re.test(l)); if (i < 0) fails.push(`lesson ${L.id}: note /${n.m}/ matches no line`); else { at[i] = 1; lessonNotes++; } });
  if (L.hunt) { try { if (!KQL.run(L.hunt.q, db).rows.length) fails.push(`lesson ${L.id}: hunt query returns no rows`); } catch (e) { fails.push(`lesson ${L.id}: hunt query error: ${e.message}`); } }
  L.quiz.forEach((q, i) => { if (!(q.a >= 0 && q.a < q.options.length)) fails.push(`lesson ${L.id} quiz ${i}: bad answer index`); });
}
// facts the lessons state
if (!q('DeviceNetworkEvents | where RemoteIP == "203.0.113.88" | distinct DeviceName').map((r) => r.DeviceName).sort().join() === "WS-BOB01,WS-DAN01") fails.push("cradle: hosts contacting .88 changed");
if (q('DeviceNetworkEvents | where DeviceName == "WS-ALICE01" and RemoteIP == "203.0.113.88"').length) fails.push("cradle: WS-ALICE01 now has a .88 connection; update the note");
if (!q('DeviceNetworkEvents | where InitiatingProcessFileName =~ "rundll32.exe" and DeviceName == "WS-BOB01" | count')[0].Count === 40) fails.push("rundll32: WS-BOB01 count changed");
if (!q('DeviceNetworkEvents | where InitiatingProcessFileName =~ "certutil.exe" | project RemoteUrl').some((r) => r.RemoteUrl === "http://203.0.113.88/a.bin")) fails.push("certutil: download URL changed");
for (const [id, Q] of Object.entries(M.QUIZ)) if (!(Q.a >= 0 && Q.a < Q.options.length)) fails.push(`${id}: answer index out of range`);
console.log(JSON.stringify({ sops: M.SOPS.length, days: M.DAYS.length, queries, lessons: LESSONS.length, lessonNotes, failures: fails }, null, 1));
process.exit(fails.length ? 1 : 0);
