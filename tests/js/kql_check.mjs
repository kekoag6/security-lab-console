// Runs every Hunt exercise solution and a set of engine checks against the bundled synthetic tables.
// Usage: node tests/js/kql_check.mjs   (prints JSON; exit code 1 on any failure)
import { readFileSync } from "node:fs";
import vm from "node:vm";
const root = new URL("../../site/", import.meta.url);
const ctx = { window: {}, performance, atob, TextDecoder, console };
vm.createContext(ctx);
for (const f of ["assets/kql.js", "assets/hunts.js", "assets/cloudlab.js", "data/tables.js"]) vm.runInContext(readFileSync(new URL(f, root), "utf8"), ctx);
const { KQL, HUNTS, LAB_TABLES, SLC_CLOUD } = ctx.window;
LAB_TABLES.datasets[SLC_CLOUD.name] = SLC_CLOUD.tables; // as app.js does when the tables load
const dbs = {};
const dbOf = (ds) => dbs[ds] || (dbs[ds] = KQL.load(LAB_TABLES.datasets[ds]));
const cloud = dbOf(SLC_CLOUD.name);
const db = KQL.load(LAB_TABLES.datasets["data"]); // loaded last: the lab clock follows the "data" set, as before
const failures = [];
const cellsOf = (res) => res.rows.flatMap((r) => res.columns.map((c) => { const v = r[c]; return Array.isArray(v) ? v.map(String) : [KQL.str(v)]; }).flat());
for (const h of HUNTS) {
  if (h.ds && !LAB_TABLES.datasets[h.ds]) { failures.push(`${h.id}: unknown data set ${h.ds}`); continue; }
  try {
    const res = KQL.run(h.solution, h.ds ? dbOf(h.ds) : db);
    const cells = new Set(cellsOf(res));
    const missing = h.expect.filter((e) => !cells.has(e));
    if (missing.length) failures.push(`${h.id}: missing ${missing.join(", ")}`);
    if (res.rows.length > h.maxRows) failures.push(`${h.id}: ${res.rows.length} rows > ${h.maxRows}`);
    if (!res.rows.length) failures.push(`${h.id}: empty result`);
  } catch (e) { failures.push(`${h.id}: ${e.message}`); }
}
for (const [, q] of ctx.window.HUNT_EXAMPLES) { try { KQL.run(q, db); } catch (e) { failures.push(`example "${q.split("\n")[0]}": ${e.message}`); } }
// errors that teach: each must raise a KQLError whose message contains the hint
const mustFail = [
  ["SigninLogs | where ResultType == 0", "quotes"],
  ["signinlogs | take 1", "case-sensitive"],
  ["SigninLogs | where Resulttype == \"0\"", "case-sensitive"],
  ["SigninLogs | where ResultType = \"0\"", "=="],
  ["SigninLogs | take 5 |", "ends with a pipe"],
  ["SigninLogs | join (EmailEvents) on X", "not support"],
  ["Nope | take 1", "no table"],
  ["SigninLogs | where UserPrincipalName contains \"alice", "never closed"],
  ["SigninLogs | summarize by", "Expected"],
  ["SigninLogs | project count()", "aggregation"],
];
for (const [q, hint] of mustFail) {
  try { KQL.run(q, db); failures.push(`should fail: ${q}`); }
  catch (e) { if (!(e instanceof KQL.KQLError)) failures.push(`non-KQL error for ${q}: ${e.message}`); else if (!e.message.toLowerCase().includes(hint.toLowerCase())) failures.push(`unhelpful error for ${q}: ${e.message}`); }
}
// semantics spot checks
const one = (q) => KQL.run(q, db);
const eq = (a, b, what) => { if (JSON.stringify(a) !== JSON.stringify(b)) failures.push(`${what}: got ${JSON.stringify(a)} want ${JSON.stringify(b)}`); };
eq(one("SigninLogs | where UserPrincipalName has \"alice\" | count").rows[0].Count > 0, true, "has on a token");
eq(one("SigninLogs | where UserPrincipalName has \"lic\" | count").rows[0].Count, 0, "has is whole-term");
eq(one("SigninLogs | where UserPrincipalName contains \"LIC\" | count").rows[0].Count > 0, true, "contains is case-insensitive");
eq(one("SigninLogs | where UserPrincipalName contains_cs \"LIC\" | count").rows[0].Count, 0, "contains_cs is case-sensitive");
eq(one("SigninLogs | summarize n = count() by bin(TimeGenerated, 1d) | count").rows[0].Count, 19, "bin by day over 2026-11-02..20");
eq(one("SigninLogs | where TimeGenerated between (datetime(2026-11-16T00:00:00Z) .. datetime(2026-11-16T23:59:59Z)) | where UserPrincipalName == \"alice.nguyen@corp.example\" | count").rows[0].Count > 0, true, "between datetimes");
eq(KQL.run("SigninLogs | take 3", db).rows.length, 3, "take");
eq(one("DeviceNetworkEvents | where ipv4_is_in_range(RemoteIP, \"192.0.2.0/24\") | summarize dcount(RemoteIP)").columns, ["dcount_RemoteIP"], "default aggregate name");
// lab/cloud: each new hunt needs its look-alike to be real, or it teaches nothing
const rows = (q, d) => KQL.run(q, d || cloud).rows;
const perIp = rows("SigninLogs | where ResultType == \"50126\" | summarize Users = dcount(UserPrincipalName) by IPAddress | where Users >= 5");
eq(perIp.map((r) => r.IPAddress), ["192.0.2.11"], "h15: the per-address spray query finds only the VPN in lab/cloud");
eq(rows("SigninLogs | where IPAddress in (\"203.0.113.201\", \"203.0.113.202\", \"203.0.113.203\", \"203.0.113.204\") and ResultType == \"0\" | distinct UserPrincipalName").map((r) => r.UserPrincipalName), ["quinn.harper@corp.example"], "h15 follow-up: one sprayed account signed in");
eq(rows("AzureActivity | summarize n = count() by Caller, CallerIpAddress, bin(TimeGenerated, 1h) | where n >= 10 | distinct Caller").map((r) => r.Caller).sort(), ["PayrollSync-Prod", "deploy-pipeline"], "h17: without the new-source filter the pipeline's bursts show up too");
eq(rows("AzureActivity | where CallerIpAddress !in (AzureActivity | where TimeGenerated < datetime(2026-11-18) | project CallerIpAddress) | distinct Caller").map((r) => r.Caller).sort(), ["PayrollSync-Prod", "tom.walsh@corp.example"], "h17: two new sources, only one bursts");
eq(rows("AADServicePrincipalSignInLogs | where IPAddress == \"203.0.113.45\" | summarize First = min(TimeGenerated)").map((r) => KQL.str(r.First)), ["2026-11-18T02:19:40Z"], "h17: the service principal's first sign-in from the new source");
eq(rows("AADServicePrincipalSignInLogs | where TimeGenerated < datetime(2026-11-18) | distinct IPAddress").map((r) => r.IPAddress), ["10.20.6.21"], "h17: before the 18th it only ever signed in from its server");
eq(rows("DeviceNetworkEvents | where RemoteUrl has \"hooks.chat.example\" | distinct DeviceName").map((r) => r.DeviceName), ["BLD-RUNNER01"], "h18: the approved webhook comes from BLD-RUNNER01 only");
const cred = rows("AuditLogs | where OperationName == \"Add service principal credentials\" and TargetResource == \"PayrollSync-Prod\"")[0];
const role = rows("AuditLogs | where OperationName == \"Add member to role\" and TargetResource == \"PayrollSync-Prod\"")[0];
eq(Boolean(cred && role && cred.TimeGenerated.ms < role.TimeGenerated.ms && (role.TimeGenerated.ms - cred.TimeGenerated.ms) === 13 * 60000), true, "h16: the secret came 13 minutes before the role");
eq(KQL.str(rows("SigninLogs | where UserPrincipalName == \"quinn.harper@corp.example\" and IPAddress == \"203.0.113.203\" | summarize First = min(TimeGenerated)")[0].First) < KQL.str(cred.TimeGenerated), true, "h16: the account signed in from the spray address before adding the secret");
console.log(JSON.stringify({ hunts: HUNTS.length, failures }, null, 1));
process.exit(failures.length ? 1 : 0);
