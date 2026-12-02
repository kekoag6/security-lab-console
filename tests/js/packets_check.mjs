// Checks the Packets page's synthetic captures, its display-filter subset and its teaching content,
// and exports the "write it" exercise pk01 so tests/test_packets.py can run its reference solution.
import { readFileSync } from "node:fs";
import vm from "node:vm";
const root = new URL("../../site/", import.meta.url);
const ctx = { window: {}, atob, TextDecoder, console };
vm.createContext(ctx);
for (const f of ["data/tables.js", "assets/write.js", "assets/packets.js"]) vm.runInContext(readFileSync(new URL(f, root), "utf8"), ctx);
const P = ctx.window.SLC_PACKETS, W = ctx.window.SLC_WRITE;
const D = ctx.window.LAB_TABLES.datasets.data;
const fails = [];
const fail = (m) => fails.push(m);
const counts = {};

// ---------------------------------------------------------------- structure and arithmetic
const ipNum = (s) => s.split(".").reduce((a, o) => a * 256 + +o, 0);
const inNet = (ip, net, bits) => (ipNum(ip) >>> (32 - bits)) === (ipNum(net) >>> (32 - bits));
const allowedIp = (ip) => inNet(ip, "10.20.0.0", 24) || inNet(ip, "192.0.2.0", 24) || inNet(ip, "198.51.100.0", 24) || inNet(ip, "203.0.113.0", 24);
const allowedName = (n) => /\.example$/.test(n) || /\.example\.(com|net|org)$/.test(n);
for (const c of P.CAPTURES) {
  counts[c.id] = c.packets.length;
  for (const k of ["id", "file", "start", "title", "story"]) if (!c[k]) fail(`${c.id}: missing ${k}`);
  if (!(c.look && c.look.length >= 3)) fail(`${c.id}: needs what-to-look-for notes`);
  if (!c.terms || !c.terms.length) fail(`${c.id}: needs terms`);
  c.packets.forEach((p, i) => {
    const where = `${c.id} #${p.no}`;
    if (p.no !== i + 1) fail(`${where}: frame numbers are not 1..n`);
    if (i === 0 && p.t !== 0) fail(`${where}: the first packet is not at time 0`);
    if (i > 0 && p.t < c.packets[i - 1].t) fail(`${where}: time goes backwards`);
    const names = p.layers.map((L) => L.proto);
    if (names.slice(0, 3).join() !== "frame,eth,ip") fail(`${where}: layers must start frame, eth, ip`);
    const ipLen = P.val(p, "ip.len"), l4 = p.protos.has("tcp") ? 20 + P.val(p, "tcp.hdr_len") - 20 + P.val(p, "tcp.len") : P.val(p, "udp.length");
    if (P.val(p, "frame.len") !== p.len || p.len !== 14 + ipLen) fail(`${where}: frame length is not Ethernet + IP`);
    if (ipLen !== 20 + l4) fail(`${where}: IP length does not add up`);
    if (!allowedIp(p.src) || !allowedIp(p.dst)) fail(`${where}: address outside RFC 1918 lab range / RFC 5737`);
    for (const m of P.vals(p, "eth.addr")) if (!m.startsWith("00:00:5e:00:53:")) fail(`${where}: MAC outside the RFC 7042 documentation range`);
    for (const k of ["dns.qry.name", "dns.resp.name", "tls.handshake.extensions_server_name"]) for (const n of P.vals(p, k)) if (!allowedName(n)) fail(`${where}: ${n} is not a .example name`);
    for (const n of P.vals(p, "http.host")) if (!allowedIp(n) && !allowedName(n)) fail(`${where}: host ${n} is not synthetic`);
    for (const L of p.layers) for (const x of L.fields) {
      for (const m of x.label.matchAll(/CN=([^\s,]+)/g)) if (!allowedName(m[1])) fail(`${where}: certificate name ${m[1]} is not .example`);
      if (x.key && !(x.key in P.FIELDS)) fail(`${where}: field ${x.key} is not in the filter's field list`);
      // clicking a field must write a filter that parses and keeps this packet
      if (x.key) { try { if (!P.run(c, P.fieldFilter(x.key, x.raw)).includes(p.no)) fail(`${where}: Apply as Filter on ${x.key} loses the packet`); } catch (e) { fail(`${where}: Apply as Filter on ${x.key} does not parse: ${e.message}`); } }
    }
  });
  // TCP: relative sequence and acknowledgement numbers follow from the bytes sent
  const next = {};
  for (const p of c.packets.filter((x) => x.protos.has("tcp"))) {
    const s = P.val(p, "tcp.stream"), me = `${s}|${p.src}`, them = `${s}|${p.dst}`, fl = P.flagsOf(p);
    const retrans = !!p.f["tcp.analysis.retransmission"];
    if (fl === "RST, ACK" && next[me] === undefined) continue; // reply to a probe on a closed port: Wireshark shows Seq=1 Ack=1
    if (next[me] === undefined) { if (P.val(p, "tcp.seq") !== 0 || !fl.startsWith("SYN")) fail(`${c.id} #${p.no}: a stream must open with SYN at Seq=0`); }
    else if (retrans) { if (P.val(p, "tcp.seq") !== next[me] - 1) fail(`${c.id} #${p.no}: retransmitted SYN should repeat Seq=0`); }
    else if (P.val(p, "tcp.seq") !== next[me]) fail(`${c.id} #${p.no}: Seq ${P.val(p, "tcp.seq")} but ${next[me]} expected`);
    if (fl.includes("ACK") && P.val(p, "tcp.ack") !== next[them]) fail(`${c.id} #${p.no}: Ack ${P.val(p, "tcp.ack")} but ${next[them]} expected`);
    if (!retrans) next[me] = P.val(p, "tcp.nxtseq");
  }
}
if (P.CAPTURES.map((c) => c.id).join() !== "handshake,dns,tls,download,beacon,scan") fail("the six captures, in teaching order");

// ---------------------------------------------------------------- the filter subset
const n = (id, f) => P.run(id, f).length;
const nos = (id, f) => P.run(id, f).join(",");
const expectN = [
  ["handshake", "", 10], ["handshake", "tcp", 10], ["handshake", "http", 2], ["handshake", "tcp.flags.reset", 10], ["handshake", "tcp.flags.reset == 1", 0],
  ["handshake", "tcp.flags.syn == 1 && tcp.flags.ack == 1", 1], ["handshake", "tcp.flags.syn == 1 || tcp.flags.fin == 1", 4], ["handshake", "tcp.flags.syn eq true", 2],
  ["handshake", "!tcp.flags.ack == 1", 1], ["handshake", "not http", 8], ["handshake", "tcp.len > 0 and ip.src == 10.20.0.31", 1],
  ["dns", "dns", 6], ["dns", "udp.port == 53", 6], ["dns", "dns.a == 203.0.113.70", 1], ["dns", "dns.a == 203.0.113.0/24", 1], ["dns", "dns.qry.type == 28", 2],
  ["dns", 'dns.qry.name contains "example"', 6], ['dns', 'dns.qry.name contains "EXAMPLE"', 0], ["dns", "dns.id == 0x3a1f", 2], ["dns", "dns.flags.rcode != 0", 4], ["dns", "dns.flags.response == 1 && dns.flags.rcode != 0", 1],
  ["dns", "dns.time > 1", 0], ["dns", "dns.response_in", 3], ["dns", "ip.addr == 10.20.0.5", 6], ["dns", "ip.addr != 10.20.0.5", 0], ["dns", "ip.src != 10.20.0.5", 3],
  ["tls", "tls", 6], ["tls", "tls.handshake.extensions.supported_version == 0x0304", 2], ["tls", "tls.handshake.ciphersuite in {0x1301 0x1302}", 2],
  ["tls", "tls.record.opaque_type == 23", 5], ["tls", 'tls.handshake.extensions_alpn_str == "h2"', 1],
  ["download", "tcp.port in {80, 443}", 14], ["download", "tcp.port in {443}", 0], ["download", "http.request", 1], ["download", "http.response.code == 200", 1],
  ["download", "http.content_length >= 5120", 1], ["download", "tcp.analysis.retransmission", 0], ["download", "ip.ttl < 64", 7],
  ["download", "frame.len > 1000", 3], ["download", "(ip.src == 203.0.113.88 || ip.dst == 203.0.113.88) && tcp.len == 0", 9],
  ["beacon", "tcp.stream == 3", 12], ["beacon", "frame.time_delta > 30", 5], ["beacon", "tls.handshake.type == 11", 6], ["beacon", "tls.handshake.extensions_server_name", 0],
  ["scan", "ip.src == 198.51.100.77", 26], ["scan", "tcp.dstport < 1024 && tcp.flags.syn == 1 && tcp.flags.ack == 0", 15], ["scan", "eth.src == 00:00:5e:00:53:a0", 17],
  ["scan", "ip.flags.df == 0", 26], ["scan", "tcp.window_size == 1024", 23],
];
for (const [id, f, want] of expectN) { try { const got = n(id, f); if (got !== want) fail(`filter ${id} "${f}": ${got} packets, expected ${want}`); } catch (e) { fail(`filter ${id} "${f}" threw: ${e.message}`); } }
if (nos("handshake", "tcp.flags.fin == 1") !== "7,9") fail("FIN packets should be 7 and 9");
// precedence: not > and > or, and brackets override it
if (n("handshake", "tcp.flags.syn == 1 || tcp.flags.fin == 1 && ip.src == 10.20.0.13") !== 3) fail("&& binds tighter than ||");
if (n("handshake", "(tcp.flags.syn == 1 || tcp.flags.fin == 1) && ip.src == 10.20.0.13") !== 2) fail("brackets group ||");
const expectErr = [
  ["ip.addr = 10.20.0.14", "=="], ["ip.source == 10.20.0.14", "ip.src"], ["tcp.flags.rst == 1", "tcp.flags.reset"], ['dns.qry.name == secure-docs.example.net', "double quotes"],
  ["dns.qry.name == 'x'", "double quotes"], ['ip.addr == "10.20.0.14"', "not quoted"], ["ip.addr == 10.20.0.300", "0 to 255"], ["ip.addr > 10.20.0.1", "== or !="],
  ["tcp.port ==", "Expected a value"], ["(tcp.port == 80", "add )"], ["tcp.port == 80)", "no ("], ["tcp.port == 80 udp", "&&"], ["tcp == 80", "protocol"],
  ["tcp.port contains \"80\"", "contains works on text"], ["http.request == 1", "present or absent"], ['http.host matches "x"', "not in this subset"],
  ["tcp.flags.syn == 2", "1 (set) or 0"], ["10.20.0.14", "field name"], ["tcp.port === 80", "not in this subset"], ['dns.qry.name == "x', "closing double quote"],
  ["tcp.port in 80", "braces"], ["ssl.handshake.extensions_server_name", "tls.handshake.extensions_server_name"], ["tcp.len > 0.5", "whole number"], ["tcp.port & 80", "&&"],
  ["and tcp", "field name before it"], ["", null],
];
for (const [f, frag] of expectErr) {
  try { P.compile(f); if (frag !== null) fail(`filter "${f}" should be refused`); }
  catch (e) {
    if (frag === null) fail(`filter "${f}" should be accepted: ${e.message}`);
    else if (!(e instanceof P.FilterError)) fail(`filter "${f}" threw a non-filter error: ${e.message}`);
    else if (!e.message.includes(frag)) fail(`filter "${f}": message "${e.message}" should mention ${frag}`);
  }
}

// ---------------------------------------------------------------- tasks and questions
for (const c of P.CAPTURES) {
  const ids = new Set();
  for (const t of c.tasks) {
    if (ids.has(t.id)) fail(`${c.id}/${t.id}: duplicate task id`); ids.add(t.id);
    if (!t.ask || !t.hint || !t.filter) fail(`${c.id}/${t.id}: needs ask, hint and filter`);
    try { const k = n(c.id, t.filter); if (!(k > 0 && k < c.packets.length)) fail(`${c.id}/${t.id}: reference filter keeps ${k} of ${c.packets.length}`); }
    catch (e) { fail(`${c.id}/${t.id}: reference filter does not parse: ${e.message}`); }
  }
  c.questions.forEach((q, i) => {
    if (!(q.q && q.why && q.options.length >= 2 && q.answer >= 0 && q.answer < q.options.length)) fail(`${c.id} q${i}: malformed`);
    if (new Set(q.options).size !== q.options.length) fail(`${c.id} q${i}: duplicate options`);
    if (!q.check(c)) fail(`${c.id} q${i}: the stated answer is not true in the capture`);
  });
}
const tasksFor = (id) => Object.fromEntries(P.get(id).tasks.map((t) => [t.id, n(id, t.filter)]));
const exp = { handshake: { syn: 2, data: 2, fin: 2 }, dns: { resp: 3, nx: 1, name: 4 }, tls: { ch: 1, sni: 1, notls: 6 }, download: { http: 2, server: 4, ua: 1 }, beacon: { syn: 6, hello: 6, up: 18 }, scan: { open: 3, closed: 14, retry: 3 } };
for (const [id, m] of Object.entries(exp)) if (JSON.stringify(tasksFor(id)) !== JSON.stringify(m)) fail(`${id}: task answer sizes ${JSON.stringify(tasksFor(id))}`);

// ---------------------------------------------------------------- agreement with the lab's logs
const iso = (c, p) => new Date(Date.parse(c.start) + Math.round(p.t * 1000)).toISOString().replace(/\.\d{3}Z$/, "Z");
const beacon = P.get("beacon");
const syns = beacon.packets.filter((p) => P.flagsOf(p) === "SYN");
const logRows = D.DeviceNetworkEvents.filter((r) => r.DeviceName === "WS-BOB01" && r.RemoteIP === "203.0.113.88").sort((a, b) => (a.Timestamp < b.Timestamp ? -1 : 1));
if (syns.map((p) => iso(beacon, p)).join() !== logRows.slice(0, 6).map((r) => r.Timestamp).join()) fail("beacon: check-in times do not match NE-00954..959");
if (!logRows.slice(0, 6).every((r) => r.RemotePort === 443 && r.InitiatingProcessFileName === "rundll32.exe")) fail("beacon: the log rows are not rundll32 on 443");
if (!syns.every((p) => p.src === P.HOST.bob && p.dst === "203.0.113.88" && P.val(p, "tcp.dstport") === 443)) fail("beacon: SYNs are not WS-BOB01 to 203.0.113.88:443");
const dl = P.get("download"), ne = D.DeviceNetworkEvents.find((r) => r.RowId === "NE-00953");
if (!(ne && ne.DeviceName === "WS-DAN01" && ne.InitiatingProcessFileName === "certutil.exe" && ne.Timestamp === iso(dl, dl.packets[0]))) fail("download: start time does not match NE-00953");
const req = dl.packets.find((p) => p.f["http.request"]);
if (!(ne && P.val(req, "http.request.full_uri") === ne.RemoteUrl && P.val(req, "tcp.dstport") === ne.RemotePort)) fail("download: URL or port does not match NE-00953");
if (!D.DeviceProcessEvents.some((r) => r.DeviceName === "WS-DAN01" && r.FileName === "certutil.exe" && r.ProcessCommandLine.includes(ne.RemoteUrl))) fail("download: no certutil process with that URL");
const ti = (ind) => D.ThreatIntelIndicators.find((t) => t.Indicator === ind);
if (!(ti("203.0.113.88") && ti("203.0.113.88").ThreatType === "MalwareDownload")) fail("203.0.113.88 should be MalwareDownload in threat intel");
if (!(ti("secure-docs.example.net") && ti("secure-docs.example.net").ThreatType === "Phishing")) fail("secure-docs.example.net should be a phishing domain in threat intel");
const labText = JSON.stringify(D);
for (const ip of ["198.51.100.77", "203.0.113.10", "203.0.113.70"]) if (labText.includes(`"${ip}"`)) fail(`${ip} is already used in the lab tables; pick another`);
if (ti("198.51.100.77")) fail("the scanner is said to be absent from threat intel");

// ---------------------------------------------------------------- the CSV export and the write-it exercise
const text = P.csv("scan"), lines = text.trimEnd().split("\n");
if (lines[0] !== '"No.","Time","Source","Destination","Protocol","Length","Info"') fail("csv: header is not Wireshark's");
if (lines.length !== P.get("scan").packets.length + 1) fail("csv: one row per packet");
if (!lines.every((l) => /^"(?:[^"]|"")*"(?:,"(?:[^"]|"")*")*$/.test(l))) fail("csv: every field must be quoted");
if (!lines.some((l) => l.includes("[SYN, ACK]")) || !lines.some((l) => l.includes("→"))) fail("csv: Info should hold commas inside quotes and the arrow");
const ex = W.EXERCISES.find((x) => x.id === "pk01");
if (!ex) fail("pk01 is not registered with the Write scripts page");
else {
  if (W.EXERCISES.filter((x) => x.id === "pk01").length !== 1) fail("pk01 registered twice");
  for (const k of ["title", "ticket", "why", "starter", "solution", "stretch", "after"]) if (!ex[k]) fail(`pk01: missing ${k}`);
  if (!W.FILES["scan.csv"] || W.buildFile("scan.csv", null) !== text) fail("pk01: scan.csv is not the capture's export");
  const want = ex.expected(null);
  if (W.check(ex, want.join("\n"), want).state !== "pass") fail("pk01: checker rejects the answer");
  if (W.check(ex, "", want).state !== "empty") fail("pk01: checker accepts nothing");
  if (W.check(ex, want.slice(1).join("\n"), want).state !== "fail") fail("pk01: checker accepts a partial answer");
  if (W.check(ex, [...want].reverse().join("\n"), want).state !== "fail") fail("pk01: checker ignores order");
  if (W.check(ex, want.map((l) => l.toUpperCase().replace(/,/g, " , ")).join("\n"), want).state !== "pass") fail("pk01: checker too strict about case or spacing");
  const st = Object.fromEntries(want.map((l) => l.split(",")));
  const by = (s) => Object.keys(st).filter((k) => st[k] === s).map(Number);
  if (want.length !== 20 || by("open").join() !== "22,80,443" || by("filtered").join() !== "445,1433,3389" || by("closed").length !== 14) fail(`pk01: the 'after' note's facts: ${want.join(" ")}`);
  if (want.map((l) => +l.split(",")[0]).some((v, i, a) => i && v < a[i - 1])) fail("pk01: ports must be in numeric order");
  console.log(JSON.stringify({ failures: fails, counts, exercise: { id: ex.id, lang: ex.lang, files: { "scan.csv": text }, starter: ex.starter, solution: ex.solution, expected: want } }));
}
if (!ex) console.log(JSON.stringify({ failures: fails, counts }));
process.exitCode = fails.length ? 1 : 0;
