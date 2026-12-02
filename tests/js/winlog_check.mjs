// Checks the synthetic Windows events in winevents.js: coverage, synthetic-only values, internal
// consistency, agreement with the lab tables, and the facts the lessons state. Prints JSON (the
// rendered XML is included so tests/test_winlog.py can parse it); exit 1 on failure.
import { readFileSync } from "node:fs";
import vm from "node:vm";
const root = new URL("../../site/", import.meta.url);
const ctx = { window: {}, console };
vm.createContext(ctx);
for (const f of ["data/tables.js", "assets/winevents.js", "assets/scripts.js"]) vm.runInContext(readFileSync(new URL(f, root), "utf8"), ctx);
const W = ctx.window.SLC_WINLOG;
const D = ctx.window.LAB_TABLES.datasets.data;
const E = W.EVENTS;
const fails = [];
const sec = E.filter((e) => e.prov !== "Sysmon"), sys = E.filter((e) => e.prov === "Sysmon");

// 1. coverage: every event ID the lessons teach, and the logon types they compare
const want = { sec: [4624, 4625, 4672, 4688, 4720, 4732, 4768, 4769, 1102], sys: [1, 3, 10, 11, 13] };
for (const id of want.sec) if (!sec.some((e) => e.id === id)) fails.push(`no Security event ${id}`);
for (const id of want.sys) if (!sys.some((e) => e.id === id)) fails.push(`no Sysmon event ${id}`);
for (const t of ["2", "3", "5", "7", "10"]) if (!E.some((e) => e.id === 4624 && e.data.LogonType === t)) fails.push(`no 4624 with logon type ${t}`);
if (!E.some((e) => e.id === 4769 && e.data.TicketEncryptionType === "0x17") || !E.some((e) => e.id === 4769 && e.data.TicketEncryptionType === "0x12")) fails.push("4769 needs both RC4 and AES tickets");
if (!E.some((e) => e.id === 10 && /lsass\.exe$/i.test(e.data.TargetImage) && e.data.GrantedAccess === "0x1000")) fails.push("no benign 0x1000 LSASS access for contrast");
for (const k of Object.keys(W.files)) if (!W.files[k]().trim()) fails.push(`file ${k} is empty`);
if (new Set(E.map((e) => e.rid)).size !== E.length) fails.push("duplicate event ids");
if (E.some((e, i) => i && E[i - 1].t > e.t)) fails.push("events are not in time order");

// 2. synthetic values only: lab hosts and accounts, private 10.20.x.x or documentation IPs, .example names
const hosts = new Set(D.DeviceInfo.map((r) => r.DeviceName));
const users = new Set(D.IdentityInfo.map((r) => r.AccountUPN.split("@")[0]));
const extraAccounts = new Set(["svc-sql", "svc-web", "svc-backup", "svc-print", "adm-tmp", "SYSTEM"]);
const okUser = (u) => users.has(u) || extraAccounts.has(u) || (u.endsWith("$") && hosts.has(u.slice(0, -1)));
const okIp = (ip) => /^10\.20\.\d+\.\d+$/.test(ip) || /^(192\.0\.2|198\.51\.100|203\.0\.113)\.\d+$/.test(ip) || ip === "127.0.0.1";
for (const e of E) {
  if (!hosts.has(e.host)) fails.push(`${e.rid}: host ${e.host} is not a lab host`);
  const text = JSON.stringify(e.data);
  for (const ip of text.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) || []) if (!okIp(ip) && !/^\d+\.0\.\d+\.\d+$/.test(ip)) fails.push(`${e.rid}: address ${ip} is not private 10.20.x.x or documentation`);
  for (const dom of text.match(/\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|io|local|example)\b/gi) || []) if (!/\.example$/i.test(dom)) fails.push(`${e.rid}: name ${dom} is not .example`);
  for (const k of ["TargetUserName", "SubjectUserName"]) { const u = (e.data[k] || "").split("@")[0];
    if (u && u !== "-" && !okUser(u) && !["Administrators"].includes(u) && !hosts.has(u.replace(/\$$/, ""))) fails.push(`${e.rid}: account ${u} is not a lab account`); }
}
for (const ip of Object.values(W.IP)) if (!/^10\.20\./.test(ip)) fails.push(`host address ${ip} is not 10.20.x.x`);

// 3. internal consistency: logon IDs and process GUIDs join the way the lessons say
for (const e of E.filter((x) => x.id === 4672)) {
  const lo = E.find((x) => x.id === 4624 && x.host === e.host && x.data.TargetLogonId === e.data.SubjectLogonId && x.data.TargetUserName === e.data.SubjectUserName);
  if (!lo) fails.push(`${e.rid}: 4672 without a matching 4624`); else if (lo.data.ElevatedToken !== "%%1842") fails.push(`${e.rid}: admin logon without an elevated token`);
}
for (const e of E.filter((x) => [4688, 4720, 4732, 1102].includes(x.id) && x.host === "DC01")) {
  if (!E.some((x) => x.id === 4624 && x.host === "DC01" && x.data.TargetLogonId === e.data.SubjectLogonId && x.t < e.t)) fails.push(`${e.rid}: no earlier DC01 logon with ${e.data.SubjectLogonId}`);
}
const starts = Object.fromEntries(E.filter((x) => x.id === 1).map((x) => [x.data.ProcessGuid, x]));
for (const e of E.filter((x) => x.id === 1)) {
  const parent = E.find((x) => x.id === 1 && x.host === e.host && x.data.ProcessId === e.data.ParentProcessId && x.t < e.t);
  if (parent && parent.data.ProcessGuid !== e.data.ParentProcessGuid) fails.push(`${e.rid}: parent GUID does not match the parent's event 1`);
  if (parent && parent.data.Image !== e.data.ParentImage) fails.push(`${e.rid}: ParentImage differs from the parent's Image`);
}
for (const e of E.filter((x) => [3, 11, 13].includes(x.id))) { const p = starts[e.data.ProcessGuid]; if (p && p.data.Image !== e.data.Image) fails.push(`${e.rid}: Image differs from its process's event 1`); }
for (const e of E.filter((x) => x.id === 10)) { const p = starts[e.data.SourceProcessGUID]; if (p && p.data.Image !== e.data.SourceImage) fails.push(`${e.rid}: SourceImage differs from its process's event 1`); }

// 4. agreement with the lab tables where both describe the same moment
const sec2 = (t) => t.slice(0, 19);
const pr = Object.fromEntries(D.DeviceProcessEvents.map((r) => [r.RowId, r]));
for (const id of ["PR-00591", "PR-00594", "PR-00595", "PR-00597", "PR-00599", "PR-00601"]) {
  const r = pr[id]; const name = r.FileName.toLowerCase();
  const s1 = E.find((e) => e.id === 1 && e.host === r.DeviceName && sec2(e.t) === r.Timestamp.slice(0, 19) && W.base(e.data.Image).toLowerCase() === name);
  if (!s1) { fails.push(`${id}: no Sysmon 1 at the same moment`); continue; }
  if (s1.data.CommandLine !== r.ProcessCommandLine) fails.push(`${id}: command line differs`);
  if (!s1.data.Hashes.startsWith("SHA256=" + r.SHA256.toUpperCase())) fails.push(`${id}: SHA256 differs`);
  if (s1.data.User !== "CORP\\" + r.AccountName) fails.push(`${id}: user differs`);
  if (W.base(s1.data.ParentImage).toLowerCase() !== r.InitiatingProcessFileName.toLowerCase()) fails.push(`${id}: parent differs`);
  const p4688 = E.find((e) => e.id === 4688 && e.host === r.DeviceName && sec2(e.t) === r.Timestamp.slice(0, 19));
  if (p4688 && p4688.data.CommandLine !== r.ProcessCommandLine) fails.push(`${id}: 4688 command line differs`);
}
for (const e of E.filter((x) => x.id === 3)) {
  const r = D.DeviceNetworkEvents.find((n) => n.DeviceName === e.host && n.RemoteIP === e.data.DestinationIp && String(n.RemotePort) === e.data.DestinationPort && n.Timestamp.slice(0, 19) === sec2(e.t));
  if (!r) fails.push(`${e.rid}: no matching DeviceNetworkEvents row`);
  else if (r.InitiatingProcessFileName.toLowerCase() !== W.base(e.data.Image).toLowerCase()) fails.push(`${e.rid}: process differs from ${r.RowId}`);
}
if (!D.DeviceNetworkEvents.some((n) => n.DeviceName === "WS-ALICE01" && n.RemoteIP === "203.0.113.88") && E.some((e) => e.id === 3 && e.host === "WS-ALICE01" && e.data.DestinationIp === "203.0.113.88")) fails.push("a Sysmon 3 from WS-ALICE01 to .88 contradicts the cradle lesson");

// 5. facts the lessons and exercises state
const at = (p) => { const e = E.find(p); return e ? Date.parse(e.t) : NaN; };
const secs = (a, b) => (b - a) / 1000;
const kerb = E.filter((e) => e.id === 4769 && e.data.TicketEncryptionType === "0x17" && e.data.TargetUserName.startsWith("bob.okafor@"));
if (kerb.length !== 4 || secs(Date.parse(kerb[0].t), Date.parse(kerb[3].t)) >= 3) fails.push("Kerberoasting: four RC4 tickets in under three seconds");
const fail = at((e) => e.id === 4625 && e.host === "DC01"), bk = at((e) => e.id === 4624 && e.data.TargetUserName === "svc-backup");
const made = at((e) => e.id === 4720), added = at((e) => e.id === 4732), rdp = at((e) => e.id === 4624 && e.data.TargetUserName === "adm-tmp");
const ntds = at((e) => e.id === 4688 && /ntdsutil/.test(e.data.NewProcessName)), clr = at((e) => e.id === 1102);
if (Math.round(secs(fail, bk)) !== 35) fails.push("4625 to svc-backup's logon is not 35 seconds");
if (Math.round(secs(bk, made)) !== 30) fails.push("svc-backup's logon to 4720 is not 30 seconds");
if (Math.round(secs(made, rdp) / 60) !== 6) fails.push("adm-tmp's RDP logon is not six minutes after its creation");
if (Math.round(secs(added, rdp) / 60) !== 5) fails.push("adm-tmp's RDP logon is not five minutes after the group change");
if (Math.round(secs(made, ntds) / 60) !== 8) fails.push("ntdsutil is not 8 minutes after the account was created");
if (Math.round(secs(ntds, clr) / 60) !== 6) fails.push("the log clear is not six minutes after ntdsutil");
const s06 = ctx.window.SLC_WINLOG && Date.parse("2026-11-18T01:35:00Z");
if (Math.round(secs(s06, clr) / 60) !== 1) fails.push("the log clear is not one minute after alert S06");
const dll = at((e) => e.id === 1 && /msupd/.test(e.data.CommandLine)), runkey = at((e) => e.id === 13 && e.host === "WS-BOB01");
if (Math.round(secs(dll, runkey)) !== 31) fails.push("the Run key is not 31 seconds after msupd.dll loaded");
if (D.DeviceNetworkEvents.filter((n) => n.DeviceName === "WS-BOB01" && n.RemoteIP === "203.0.113.88").length !== 40) fails.push("WS-BOB01 no longer has 40 connections to .88");
const cleared = E.find((e) => e.id === 1102);
if (!cleared || cleared.data.SubjectLogonId !== E.find((e) => e.id === 4624 && e.data.TargetUserName === "adm-tmp").data.TargetLogonId) fails.push("1102 is not in adm-tmp's session");
// every lesson built from these events found its event
for (const L of ctx.window.SLC_SCRIPT_LESSONS.filter((l) => l.group === "Windows event logs")) if (!L.code || /undefined/.test(L.code)) fails.push(`lesson ${L.id}: code did not render`);

console.log(JSON.stringify({ events: E.length, security: sec.length, sysmon: sys.length,
  xml: E.map((e) => ({ rid: e.rid, id: e.id, data: e.data, xml: W.xml(e) })), sysmonXml: W.files.sysmonXml(), failures: fails }));
process.exitCode = fails.length ? 1 : 0;
