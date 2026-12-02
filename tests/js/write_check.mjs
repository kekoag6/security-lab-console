// Exports each "write it" exercise with its input files and expected answer, and checks the
// answer checker itself. tests/test_write.py runs the reference solutions against these files.
import { readFileSync } from "node:fs";
import vm from "node:vm";
const root = new URL("../../site/", import.meta.url);
const ctx = { window: {}, atob, TextDecoder, console };
vm.createContext(ctx);
for (const f of ["data/tables.js", "assets/winevents.js", "assets/write.js"]) vm.runInContext(readFileSync(new URL(f, root), "utf8"), ctx);
const W = ctx.window.SLC_WRITE;
const R = W.rowsOf(ctx.window.LAB_TABLES.datasets["data"]);
const fails = [];
const out = [];
const ids = new Set();
for (const ex of W.EXERCISES) {
  if (ids.has(ex.id)) fails.push(`${ex.id}: duplicate id`); ids.add(ex.id);
  for (const k of ["title", "ticket", "why", "starter", "solution", "stretch", "after"]) if (!ex[k]) fails.push(`${ex.id}: missing ${k}`);
  if (!ex.hints.length || !ex.review.length || !ex.terms.length) fails.push(`${ex.id}: needs hints, review points and terms`);
  const files = {};
  for (const n of ex.files) { if (!W.FILES[n]) { fails.push(`${ex.id}: unknown file ${n}`); continue; } files[n] = W.buildFile(n, R); }
  const expected = ex.expected(R);
  if (!expected.length) fails.push(`${ex.id}: empty answer`);
  if (new Set(expected.map(W.norm)).size !== expected.length) fails.push(`${ex.id}: answer has duplicate lines`);
  // the checker passes the answer, fails nothing, fails a partial answer, and enforces order when asked
  if (W.check(ex, expected.join("\n"), expected).state !== "pass") fails.push(`${ex.id}: checker rejects the answer`);
  if (W.check(ex, "", expected).state !== "empty") fails.push(`${ex.id}: checker accepts nothing`);
  if (expected.length > 1 && W.check(ex, expected.slice(1).join("\n"), expected).state !== "fail") fails.push(`${ex.id}: checker accepts a partial answer`);
  if (ex.output.ordered && expected.length > 1 && W.check(ex, [...expected].reverse().join("\n"), expected).state !== "fail") fails.push(`${ex.id}: checker ignores order`);
  if (W.check(ex, expected.map((l) => l.toUpperCase().replace(/,/g, " , ")).join("\n"), expected).state !== "pass") fails.push(`${ex.id}: checker is too strict about case or spacing`);
  // files read with awk or cut must have no commas inside fields
  if (ex.lang === "Bash") for (const [n, t] of Object.entries(files)) if (n.endsWith(".csv") && t.includes('"')) fails.push(`${ex.id}: ${n} has quoted fields`);
  out.push({ id: ex.id, lang: ex.lang, files, starter: ex.starter, solution: ex.solution, expected });
}
// facts the "after" notes state
const ans = Object.fromEntries(out.map((e) => [e.id, e.expected]));
const has = (id, s) => ans[id].some((l) => l.includes(s));
if (!(ans.w01[0] || "").startsWith("henry.adams@")) fails.push("w01: henry.adams is not first");
if (!(ans.w02.length === 3 && has("w02", "192.0.2.10,5,corp_vpn"))) fails.push("w02: expected two sprayers and the VPN");
if (!(ans.w03.length === 1 && ans.w03[0].startsWith("alice.nguyen@corp.example,4,") && ans.w03[0].endsWith("2026-11-16T09:00:00Z"))) fails.push("w03: alice's burst and success");
if (!(has("w04", "WS-BOB01,203.0.113.88,MalwareDownload") && has("w04", "WS-GRACE01,203.0.113.77,C2"))) fails.push("w04: BOB and GRACE");
if (!(ans.w05.length === 3 && ans.w05.filter((l) => /DownloadString/.test(l)).length === 2 && !ans.w05.some((l) => /NOTE TO AI/i.test(l)))) fails.push("w05: two downloads, one baseline, no trailing text");
if (ans.w06.length !== 3) fails.push("w06: three Office-to-shell starts");
if (!(ans.w07.length === 3 && has("w07", "WS-JACK01,203.0.113.153,30,120"))) fails.push("w07: three beacons incl. JACK every 120s");
if (!(ans.w08.length === 8 && !ans.w08.some((l) => /19045|10\[\.\]20|powershell|3f786850/.test(l)))) fails.push("w08: eight indicators, no decoys");
if (!(has("w09", "excel.exe started cmd.exe") && has("w09", "certutil.exe connected to 203.0.113.88"))) fails.push("w09: the excel-cmd-certutil chain");
if (!/203\.0\.113\.88$/.test(ans.b01[0] || "")) fails.push("b01: the MalwareDownload server is the top talker");
if (!(ans.b02.length === 1 && ans.b02[0].includes("frank.mensah@corp.example"))) fails.push("b02: frank.mensah");
// Windows event exercises: the facts their "after" notes state
if (JSON.stringify(ans.win01) !== JSON.stringify(["2,Interactive,3", "3,Network,3", "5,Service,2", "7,Unlock,1", "10,RemoteInteractive,3"])) fails.push("win01: logon type counts changed: " + ans.win01);
if (!(ans.win02.length === 1 && ans.win02[0] === "bob.okafor,10.20.1.12,4,svc-backup;svc-print;svc-sql;svc-web")) fails.push("win02: expected only bob.okafor's burst: " + ans.win02);
if (!(ans.win03.length === 5 && has("win03", "WS-DAN01,explorer.exe > excel.exe > cmd.exe > certutil.exe") && has("win03", "DC01,explorer.exe > cmd.exe > ntdsutil.exe")
  && has("win03", "WS-GRACE01,explorer.exe > updater.exe > rundll32.exe") && has("win03", "WS-ERIN01,explorer.exe > control.exe > rundll32.exe"))) fails.push("win03: chains changed: " + ans.win03);
if (JSON.stringify(ans.win04) !== JSON.stringify(["SRV-APP01,wmiprvse.exe,0x1410,1", "WS-GRACE01,rundll32.exe,0x1FFFFF,1"])) fails.push("win04: LSASS readers changed: " + ans.win04);
// the trap the win04 ticket warns about: a text search for "10" would also catch Defender's 0x1000
if (!W.buildFile("sysmon.jsonl", R).includes('"GrantedAccess":"0x1000"')) fails.push("win04: no 0x1000 decoy in sysmon.jsonl");
console.log(JSON.stringify({ exercises: out, failures: fails }));
process.exitCode = fails.length ? 1 : 0;
