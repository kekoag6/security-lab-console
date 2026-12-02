// Checks the mentor content against the engine and the data. Prints JSON; exit 1 on failure.
import { readFileSync } from "node:fs";
import vm from "node:vm";
const root = new URL("../../site/", import.meta.url);
const ctx = { window: {}, performance, atob, TextDecoder, console };
vm.createContext(ctx);
for (const f of ["assets/kql.js", "assets/hunts.js", "assets/mentor.js", "data/tables.js", "data/snapshot.js"]) vm.runInContext(readFileSync(new URL(f, root), "utf8"), ctx);
const { KQL, HUNTS, SLC_MENTOR_DATA: M, LAB_TABLES, SNAPSHOT } = ctx.window;
const db = KQL.load(LAB_TABLES.datasets["data"]);
const fails = [];
const PAGES = ["overview", "shift", "triage", "investigate", "cases", "hunt", "rag", "coverage", "homelab", "network", "toolbox", "sops", "learn"];
const alerts = SNAPSHOT.triage.datasets.data.alerts;
const runIds = new Set(SNAPSHOT.triage.runs.map((r) => r.run_id));
const sopIds = new Set(M.SOPS.map((s) => s.id));
const okHref = (href, where) => {
  const parts = href.replace(/^#\//, "").split("/");
  if (!PAGES.includes(parts[0])) fails.push(`${where}: unknown page in ${href}`);
  if (parts[0] === "investigate" && parts[1]) { if (!runIds.has(parts[1])) fails.push(`${where}: unknown run in ${href}`); if (!alerts[parts[2]]) fails.push(`${where}: unknown alert in ${href}`); }
  if (parts[0] === "hunt" && parts[1] && !HUNTS.some((h) => h.id === parts[1])) fails.push(`${where}: unknown hunt in ${href}`);
  if (parts[0] === "sops" && parts[1] && !sopIds.has(parts[1])) fails.push(`${where}: unknown SOP in ${href}`);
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
for (const [id, Q] of Object.entries(M.QUIZ)) if (!(Q.a >= 0 && Q.a < Q.options.length)) fails.push(`${id}: answer index out of range`);
console.log(JSON.stringify({ sops: M.SOPS.length, days: M.DAYS.length, queries, failures: fails }, null, 1));
process.exit(fails.length ? 1 : 0);
