/* Packets: Wireshark-style reading of small synthetic captures.
   Each capture is a decoded packet list written for this console (not a binary pcap): every packet
   carries its layers and fields the way Wireshark's detail pane shows them, built by the helpers below
   so lengths, sequence numbers and timings stay consistent. A small display-filter subset runs over
   those fields. Addresses come from RFC 1918 (inside), RFC 5737 (outside) and RFC 7042 (MACs);
   domains are .example. Several captures replay events in the lab's logs (the certutil download and
   the rundll32 beacon), and the tests check that they agree. Everything renders with textContent. */
(function () {
  "use strict";

  /* ================================================================ addresses */
  const HOST = { gw: "10.20.0.1", dc: "10.20.0.5", alice: "10.20.0.11", bob: "10.20.0.12", carol: "10.20.0.13", dan: "10.20.0.14", app: "10.20.0.31" };
  const PHISH = "203.0.113.70", PAYLOAD = "203.0.113.88", SCANNER = "198.51.100.77", WEB = "203.0.113.10";
  const WHO = {
    "10.20.0.5": "DC01, the internal DNS server", "10.20.0.11": "WS-ALICE01", "10.20.0.12": "WS-BOB01", "10.20.0.13": "WS-CAROL01",
    "10.20.0.14": "WS-DAN01", "10.20.0.31": "SRV-APP01, an internal app server",
    [PHISH]: "secure-docs.example.net, a phishing site in threat intel", [PAYLOAD]: "payload and C2 server, threat intel TI-00003 (MalwareDownload)",
    [SCANNER]: "an internet host, not in threat intel", [WEB]: "the company's public web server",
  };
  const hex = (n, w) => n.toString(16).padStart(w, "0");
  const lanMac = (ip) => (ip.startsWith("10.20.0.") ? "00:00:5e:00:53:" + hex(+ip.split(".")[3], 2) : "00:00:5e:00:53:01"); // off-LAN traffic goes to the gateway's card

  /* ================================================================ building packets */
  function layer(proto, title) { return { proto, title, fields: [] }; }
  function fld(L, label, key, raw, ind) { L.fields.push({ label, key: key || null, raw: raw === undefined ? null : raw, ind: ind || 0 }); return L; }
  const FLAG_BITS = [["FIN", 0x01], ["SYN", 0x02], ["RST", 0x04], ["PSH", 0x08], ["ACK", 0x10]];

  function newCapture(meta) { return Object.assign({ raw: [], tcpN: 0, udpN: 0, mac: lanMac }, meta); }

  /* One TCP conversation. send(t, "c"|"s", "SYN, ACK", {len, app, proto, info, retrans, seq}) adds a packet and
     keeps relative sequence and acknowledgement numbers the way Wireshark shows them. */
  function tcpConv(cap, cli, cport, srv, sport, o) {
    o = o || {};
    const stream = cap.tcpN++;
    const next = { c: 0, s: 0 }, last = { c: 0, s: 0 };
    const win = { c: o.cwin || 262656, s: o.swin || 64256 }, synWin = { c: o.csyn || 64240, s: o.ssyn || 65160 };
    const opts = { c: o.copts || ["MSS=1460", "WS=256", "SACK_PERM"], s: o.sopts || ["MSS=1460", "SACK_PERM", "WS=128"] };
    const ttl = { c: o.cttl || 128, s: o.sttl || 64 }, df = { c: o.cdf !== false, s: o.sdf !== false };
    return function send(t, dir, flags, x) {
      x = x || {};
      const other = dir === "c" ? "s" : "c";
      const src = dir === "c" ? cli : srv, dst = dir === "c" ? srv : cli;
      const sp = dir === "c" ? cport : sport, dp = dir === "c" ? sport : cport;
      const fl = flags.split(",").map((s) => s.trim());
      const has = (f) => fl.includes(f);
      const len = x.len || 0;
      const seq = x.seq !== undefined ? x.seq : x.retrans ? last[dir] : next[dir];
      const ack = has("ACK") ? (x.ack !== undefined ? x.ack : next[other]) : null;
      const nxt = seq + len + (has("SYN") ? 1 : 0) + (has("FIN") ? 1 : 0);
      if (!x.retrans && x.seq === undefined) { last[dir] = seq; next[dir] = nxt; }
      const w = x.win !== undefined ? x.win : has("SYN") ? synWin[dir] : win[dir];
      const op = has("SYN") ? opts[dir] : [];
      const optLen = op.length ? (op.length > 1 ? 12 : 4) : 0, hdr = 20 + optLen;
      const fval = FLAG_BITS.filter(([n]) => has(n)).reduce((a, [, b]) => a + b, 0);
      const fstr = FLAG_BITS.filter(([n]) => has(n)).map(([n]) => n).join(", ");
      const L = layer("tcp", `Transmission Control Protocol, Src Port: ${sp}, Dst Port: ${dp}, Seq: ${seq}${ack !== null ? `, Ack: ${ack}` : ""}, Len: ${len}`);
      fld(L, `Source Port: ${sp}`, "tcp.srcport", sp); fld(L, `Destination Port: ${dp}`, "tcp.dstport", dp);
      fld(L, `[Stream index: ${stream}]`, "tcp.stream", stream); fld(L, `[TCP Segment Len: ${len}]`, "tcp.len", len);
      fld(L, `Sequence Number: ${seq}    (relative sequence number)`, "tcp.seq", seq);
      fld(L, `[Next Sequence Number: ${nxt}    (relative sequence number)]`, "tcp.nxtseq", nxt);
      if (ack !== null) fld(L, `Acknowledgment Number: ${ack}    (relative ack number)`, "tcp.ack", ack);
      fld(L, `Header Length: ${hdr} bytes (${hdr / 4})`, "tcp.hdr_len", hdr);
      fld(L, `Flags: 0x${hex(fval, 3)} (${fstr})`, "tcp.flags", fval);
      const bit = (label, f, key) => fld(L, `${label}: ${has(f) ? "Set" : "Not set"}`, key, has(f) ? 1 : 0, 1);
      bit("Acknowledgment", "ACK", "tcp.flags.ack"); bit("Push", "PSH", "tcp.flags.push"); bit("Reset", "RST", "tcp.flags.reset");
      bit("Syn", "SYN", "tcp.flags.syn"); bit("Fin", "FIN", "tcp.flags.fin");
      fld(L, `[Calculated window size: ${w}]`, "tcp.window_size", w);
      if (op.length) {
        fld(L, `Options: (${optLen} bytes), ${op.map((x) => x.split("=")[0]).join(", ")}`);
        fld(L, `Maximum segment size: ${op[0].split("=")[1]} bytes`, "tcp.options.mss_val", +op[0].split("=")[1], 1);
      }
      if (x.retrans) fld(L, "[Expert Info: This frame is a (suspected) retransmission]", "tcp.analysis.retransmission", true);
      if (len) fld(L, `TCP payload (${len} bytes)`);
      const info = x.info || `${x.retrans ? "[TCP Retransmission] " : ""}${sp} → ${dp} [${fstr}] Seq=${seq}${ack !== null ? ` Ack=${ack}` : ""} Win=${w} Len=${len}${op.length ? " " + op.join(" ") : ""}`;
      cap.raw.push({ t, src, dst, ttl: ttl[dir], df: df[dir], ipProto: 6, l4: L, l4hdr: hdr, payload: len, app: x.app || [], proto: x.proto || "TCP", info, stream });
    };
  }
  function udpConv(cap, a, ap, b, bp, o) {
    o = o || {};
    const stream = cap.udpN++;
    return function send(t, dir, len, app, info) {
      const src = dir === "c" ? a : b, dst = dir === "c" ? b : a, sp = dir === "c" ? ap : bp, dp = dir === "c" ? bp : ap;
      const L = layer("udp", `User Datagram Protocol, Src Port: ${sp}, Dst Port: ${dp}`);
      fld(L, `Source Port: ${sp}`, "udp.srcport", sp); fld(L, `Destination Port: ${dp}`, "udp.dstport", dp);
      fld(L, `Length: ${8 + len}`, "udp.length", 8 + len); fld(L, `[Stream index: ${stream}]`, "udp.stream", stream);
      fld(L, `UDP payload (${len} bytes)`);
      cap.raw.push({ t, src, dst, ttl: o.ttl || 128, df: false, ipProto: 17, l4: L, l4hdr: 8, payload: len, app: app ? [app] : [], proto: "DNS", info, stream });
    };
  }

  /* ---------------- application layers ---------------- */
  const QTYPE = { A: 1, AAAA: 28 };
  function dns(o) { // {id, response, rcode, name, type, answers:[{addr, ttl}]}
    const nameLen = o.name.split(".").reduce((a, l) => a + l.length + 1, 1);
    const len = 12 + nameLen + 4 + (o.answers || []).length * (12 + (o.type === "AAAA" ? 16 : 4));
    const flags = o.response ? 0x8180 | (o.rcode || 0) : 0x0100;
    const L = layer("dns", `Domain Name System (${o.response ? "response" : "query"})`);
    L.meta = { id: o.id, response: !!o.response };
    fld(L, `Transaction ID: 0x${hex(o.id, 4)}`, "dns.id", o.id);
    fld(L, `Flags: 0x${hex(flags, 4)} Standard query${o.response ? " response, " + (o.rcode === 3 ? "No such name" : "No error") : ""}`, "dns.flags", flags);
    fld(L, `Response: Message is a ${o.response ? "response" : "query"}`, "dns.flags.response", o.response ? 1 : 0, 1);
    fld(L, "Recursion desired: Do query recursively", "dns.flags.recdesired", 1, 1);
    if (o.response) fld(L, `Reply code: ${o.rcode === 3 ? "No such name (3)" : "No error (0)"}`, "dns.flags.rcode", o.rcode || 0, 1);
    fld(L, "Questions: 1", "dns.count.queries", 1);
    fld(L, `Answer RRs: ${(o.answers || []).length}`, "dns.count.answers", (o.answers || []).length);
    fld(L, "Queries");
    fld(L, `${o.name}: type ${o.type}, class IN`, null, null, 1);
    fld(L, `Name: ${o.name}`, "dns.qry.name", o.name, 2);
    fld(L, `Type: ${o.type} (${QTYPE[o.type]})`, "dns.qry.type", QTYPE[o.type], 2);
    fld(L, "Class: IN (0x0001)", "dns.qry.class", 1, 2);
    if ((o.answers || []).length) {
      fld(L, "Answers");
      o.answers.forEach((a) => {
        fld(L, `${o.name}: type ${o.type}, class IN, addr ${a.addr}`, null, null, 1);
        fld(L, `Name: ${o.name}`, "dns.resp.name", o.name, 2);
        fld(L, `Type: ${o.type} (${QTYPE[o.type]})`, "dns.resp.type", QTYPE[o.type], 2);
        fld(L, `Time to live: ${a.ttl} (${a.ttl / 60} minutes)`, "dns.resp.ttl", a.ttl, 2);
        fld(L, `Address: ${a.addr}`, "dns.a", a.addr, 2);
      });
    }
    const info = o.response
      ? `Standard query response 0x${hex(o.id, 4)} ${o.rcode === 3 ? "No such name " : ""}${o.type} ${o.name}${(o.answers || []).map((a) => ` ${o.type} ${a.addr}`).join("")}`
      : `Standard query 0x${hex(o.id, 4)} ${o.type} ${o.name}`;
    return { layer: L, len, info };
  }

  const SUITE = { 0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xc02b: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 0xc02f: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 0xc02c: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xc030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", 0x009c: "TLS_RSA_WITH_AES_128_GCM_SHA256", 0x009d: "TLS_RSA_WITH_AES_256_GCM_SHA384" };
  const VER = { 0x0301: "TLS 1.0", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3" };
  const vstr = (v) => `${VER[v]} (0x${hex(v, 4)})`;
  const HS_NAME = { 1: "Client Hello", 2: "Server Hello", 11: "Certificate", 12: "Server Key Exchange", 14: "Server Hello Done", 16: "Client Key Exchange" };
  /* records: [{hs: 1|2|11|12|14|16, len, ...} | {ccs: true} | {ehm: len} | {app: len}]; v: "1.3" or "1.2" */
  function tls(v, records) {
    const L = layer("tls", "Transport Layer Security"), rl = `TLSv${v} Record Layer`;
    const names = [];
    let bytes = 0;
    for (const r of records) {
      const recLen = r.len || 1; bytes += 5 + recLen;
      if (r.ccs) {
        names.push("Change Cipher Spec");
        fld(L, `${rl}: Change Cipher Spec Protocol: Change Cipher Spec`);
        fld(L, "Content Type: Change Cipher Spec (20)", "tls.record.content_type", 20, 1);
        fld(L, `Version: ${vstr(0x0303)}`, "tls.record.version", 0x0303, 1);
        fld(L, `Length: ${recLen}`, "tls.record.length", recLen, 1);
      } else if (r.app) {
        names.push("Application Data");
        fld(L, `${rl}: Application Data Protocol: Application Data`);
        if (v === "1.3") fld(L, "Opaque Type: Application Data (23)", "tls.record.opaque_type", 23, 1);
        else fld(L, "Content Type: Application Data (23)", "tls.record.content_type", 23, 1);
        fld(L, `Version: ${vstr(0x0303)}`, "tls.record.version", 0x0303, 1);
        fld(L, `Length: ${recLen}`, "tls.record.length", recLen, 1);
        fld(L, `Encrypted Application Data: (${recLen} bytes, unreadable without the session keys)`, null, null, 1);
      } else if (r.ehm) {
        names.push("Encrypted Handshake Message");
        fld(L, `${rl}: Handshake Protocol: Encrypted Handshake Message`);
        fld(L, "Content Type: Handshake (22)", "tls.record.content_type", 22, 1);
        fld(L, `Version: ${vstr(0x0303)}`, "tls.record.version", 0x0303, 1);
        fld(L, `Length: ${recLen}`, "tls.record.length", recLen, 1);
      } else {
        const name = HS_NAME[r.hs];
        names.push(r.hs === 1 && r.sni ? `Client Hello (SNI=${r.sni})` : name);
        fld(L, `${rl}: Handshake Protocol: ${name}`);
        fld(L, "Content Type: Handshake (22)", "tls.record.content_type", 22, 1);
        fld(L, `Version: ${vstr(r.hs === 1 ? 0x0301 : 0x0303)}`, "tls.record.version", r.hs === 1 ? 0x0301 : 0x0303, 1);
        fld(L, `Length: ${recLen}`, "tls.record.length", recLen, 1);
        fld(L, `Handshake Protocol: ${name}`, null, null, 1);
        fld(L, `Handshake Type: ${name} (${r.hs})`, "tls.handshake.type", r.hs, 2);
        if (r.hs === 1 || r.hs === 2) fld(L, `Version: ${vstr(0x0303)}`, "tls.handshake.version", 0x0303, 2);
        if (r.hs === 1) {
          fld(L, `Cipher Suites (${r.suites.length} suites)`, null, null, 2);
          r.suites.forEach((s) => fld(L, `Cipher Suite: ${SUITE[s]} (0x${hex(s, 4)})`, "tls.handshake.ciphersuite", s, 3));
          if (r.sni) { fld(L, `Extension: server_name (len=${r.sni.length + 5})`, null, null, 2); fld(L, `Server Name: ${r.sni}`, "tls.handshake.extensions_server_name", r.sni, 3); }
          if (r.alpn) { fld(L, "Extension: application_layer_protocol_negotiation", null, null, 2); r.alpn.forEach((a) => fld(L, `ALPN Next Protocol: ${a}`, "tls.handshake.extensions_alpn_str", a, 3)); }
          if (r.versions) { fld(L, `Extension: supported_versions (len=${1 + 2 * r.versions.length})`, null, null, 2); r.versions.forEach((x) => fld(L, `Supported Version: ${vstr(x)}`, "tls.handshake.extensions.supported_version", x, 3)); }
          if (!r.sni) fld(L, "(no server_name extension: the client did not say which site it wants)", null, null, 2);
        }
        if (r.hs === 2) {
          fld(L, `Cipher Suite: ${SUITE[r.suite]} (0x${hex(r.suite, 4)})`, "tls.handshake.ciphersuite", r.suite, 2);
          if (v === "1.3") { fld(L, "Extension: supported_versions (len=2)", null, null, 2); fld(L, `Supported Version: ${vstr(0x0304)}`, "tls.handshake.extensions.supported_version", 0x0304, 3); }
        }
        if (r.hs === 11) {
          fld(L, `Certificate: subject ${r.subject}, issuer ${r.issuer}${r.subject === r.issuer ? " (self-signed)" : ""}`, null, null, 2);
          fld(L, `Validity: not before ${r.from}, not after ${r.to}`, null, null, 2);
        }
      }
    }
    return { layer: L, len: bytes, info: names.join(", ") };
  }

  const HDR_KEY = { Host: ["http.host", "s"], "User-Agent": ["http.user_agent", "s"], Accept: ["http.accept", "s"], Connection: ["http.connection", "s"],
    "Cache-Control": ["http.cache_control", "s"], "Content-Type": ["http.content_type", "s"], "Content-Length": ["http.content_length", "n"] };
  function httpHeaders(L, headers) {
    headers.forEach(([k, v]) => { const m = HDR_KEY[k]; fld(L, `${k}: ${v}\\r\\n`, m ? m[0] : null, m ? (m[1] === "n" ? +v : v) : null, 1); });
    fld(L, "\\r\\n", null, null, 1);
  }
  function httpReq(method, uri, headers) {
    const L = layer("http", "Hypertext Transfer Protocol");
    L.meta = { request: true, uri };
    fld(L, `${method} ${uri} HTTP/1.1\\r\\n`);
    fld(L, `Request Method: ${method}`, "http.request.method", method, 1);
    fld(L, `Request URI: ${uri}`, "http.request.uri", uri, 1);
    fld(L, "Request Version: HTTP/1.1", "http.request.version", "HTTP/1.1", 1);
    httpHeaders(L, headers);
    const host = headers.find(([k]) => k === "Host")[1];
    fld(L, `[Full request URI: http://${host}${uri}]`, "http.request.full_uri", `http://${host}${uri}`);
    const text = `${method} ${uri} HTTP/1.1\r\n` + headers.map(([k, v]) => `${k}: ${v}\r\n`).join("") + "\r\n";
    return { layer: L, len: text.length, info: `${method} ${uri} HTTP/1.1` };
  }
  function httpRes(code, phrase, headers, bodyLen) {
    const L = layer("http", "Hypertext Transfer Protocol");
    L.meta = { response: true };
    fld(L, `HTTP/1.1 ${code} ${phrase}\\r\\n`);
    fld(L, "Response Version: HTTP/1.1", null, null, 1);
    fld(L, `Status Code: ${code}`, "http.response.code", code, 1);
    fld(L, `Response Phrase: ${phrase}`, "http.response.phrase", phrase, 1);
    httpHeaders(L, headers);
    fld(L, `File Data: ${bodyLen} bytes`);
    const text = `HTTP/1.1 ${code} ${phrase}\r\n` + headers.map(([k, v]) => `${k}: ${v}\r\n`).join("") + "\r\n";
    const type = (headers.find(([k]) => k === "Content-Type") || [])[1];
    return { layer: L, hdrLen: text.length, len: text.length + bodyLen, info: `HTTP/1.1 ${code} ${phrase}  (${type})` };
  }

  /* ---------------- frame numbers, the lower layers and cross-references ---------------- */
  function arrival(startMs, t) {
    const us = Math.round(startMs * 1000 + t * 1e6), d = new Date(Math.floor(us / 1000));
    const mon = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][d.getUTCMonth()];
    const p2 = (n) => String(n).padStart(2, "0");
    return `${mon} ${d.getUTCDate()}, ${d.getUTCFullYear()} ${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())}.${String(us % 1e6).padStart(6, "0")}000 UTC`;
  }
  function utcClock(startMs, t) {
    const us = Math.round(startMs * 1000 + t * 1e6), d = new Date(Math.floor(us / 1000));
    return d.toISOString().slice(11, 19) + "." + String(us % 1e6).padStart(6, "0");
  }
  function finalize(cap) {
    const raw = cap.raw.map((r, i) => Object.assign({}, r, { i })).sort((a, b) => a.t - b.t || a.i - b.i);
    const startMs = Date.parse(cap.start), ipid = {};
    cap.packets = raw.map((r, k) => {
      const no = k + 1, delta = k ? r.t - raw[k - 1].t : 0;
      const ipLen = 20 + r.l4hdr + r.payload, len = 14 + ipLen;
      const smac = cap.mac(r.src, r.dst), dmac = cap.mac(r.dst, r.src);
      const E = layer("eth", `Ethernet II, Src: ${smac}, Dst: ${dmac}`);
      fld(E, `Destination: ${dmac}`, "eth.dst", dmac); fld(E, `Source: ${smac}`, "eth.src", smac); fld(E, "Type: IPv4 (0x0800)", "eth.type", 0x0800);
      const id = ipid[r.src] = ipid[r.src] === undefined ? (r.src.split(".").reduce((a, o) => a * 31 + +o, 7) & 0xffff) : (ipid[r.src] + 1) & 0xffff;
      const I = layer("ip", `Internet Protocol Version 4, Src: ${r.src}, Dst: ${r.dst}`);
      fld(I, "Version: 4", "ip.version", 4); fld(I, "Header Length: 20 bytes (5)", "ip.hdr_len", 20);
      fld(I, `Total Length: ${ipLen}`, "ip.len", ipLen); fld(I, `Identification: 0x${hex(id, 4)} (${id})`, "ip.id", id);
      fld(I, `Flags: 0x${r.df ? 2 : 0}${r.df ? ", Don't fragment" : ""}`, "ip.flags", r.df ? 2 : 0);
      fld(I, `Don't fragment: ${r.df ? "Set" : "Not set"}`, "ip.flags.df", r.df ? 1 : 0, 1);
      fld(I, `Time to Live: ${r.ttl}`, "ip.ttl", r.ttl);
      fld(I, `Protocol: ${r.ipProto === 6 ? "TCP" : "UDP"} (${r.ipProto})`, "ip.proto", r.ipProto);
      fld(I, `Source Address: ${r.src}`, "ip.src", r.src); fld(I, `Destination Address: ${r.dst}`, "ip.dst", r.dst);
      const protos = ["eth", "ethertype", "ip", r.l4.proto, ...r.app.map((a) => a.proto)].join(":");
      const F = layer("frame", `Frame ${no}: ${len} bytes on wire (${len * 8} bits), ${len} bytes captured (${len * 8} bits)`);
      fld(F, `Arrival Time: ${arrival(startMs, r.t)}`);
      fld(F, `[Time delta from previous captured frame: ${delta.toFixed(9)} seconds]`, "frame.time_delta", +delta.toFixed(9));
      fld(F, `[Time since reference or first frame: ${r.t.toFixed(9)} seconds]`, "frame.time_relative", +r.t.toFixed(9));
      fld(F, `Frame Number: ${no}`, "frame.number", no);
      fld(F, `Frame Length: ${len} bytes (${len * 8} bits)`, "frame.len", len);
      fld(F, `[Protocols in frame: ${protos}]`, "frame.protocols", protos);
      return { no, t: r.t, delta, clock: utcClock(startMs, r.t), src: r.src, dst: r.dst, proto: r.proto, len, info: r.info, stream: r.stream,
        layers: [F, E, I, r.l4, ...r.app] };
    });
    // DNS: link each response to its query (same transaction ID)
    const dnsOf = (p) => p.layers.find((l) => l.proto === "dns");
    cap.packets.forEach((p) => {
      const d = dnsOf(p); if (!d || !d.meta.response) return;
      const q = cap.packets.find((x) => x.no < p.no && dnsOf(x) && !dnsOf(x).meta.response && dnsOf(x).meta.id === d.meta.id);
      if (!q) return;
      fld(dnsOf(q), `[Response In: ${p.no}]`, "dns.response_in", p.no);
      fld(d, `[Request In: ${q.no}]`, "dns.response_to", q.no);
      fld(d, `[Time: ${(p.t - q.t).toFixed(9)} seconds]`, "dns.time", +(p.t - q.t).toFixed(9));
    });
    // HTTP: link each response to the request before it in the same TCP stream
    const httpOf = (p) => p.layers.find((l) => l.proto === "http");
    cap.packets.forEach((p) => {
      const r = httpOf(p); if (!r || !r.meta.response) return;
      const q = cap.packets.filter((x) => x.no < p.no && x.stream === p.stream && httpOf(x) && httpOf(x).meta.request).pop();
      if (!q) return;
      fld(httpOf(q), `[Response in frame: ${p.no}]`, "http.response_in", p.no);
      fld(r, `[Request in frame: ${q.no}]`, "http.request_in", q.no);
      fld(r, `[Time since request: ${(p.t - q.t).toFixed(9)} seconds]`, "http.time", +(p.t - q.t).toFixed(9));
      fld(r, `[Request URI: ${httpOf(q).meta.uri}]`, "http.response_for.uri", httpOf(q).meta.uri);
    });
    cap.packets.forEach(indexFields);
    delete cap.raw;
    return cap;
  }
  /* Every packet gets a field index for filtering: key -> list of values, including the hidden fields
     Wireshark adds (ip.addr and tcp.port match either side; http.request and http.response mark the message). */
  function indexFields(p) {
    const f = {}, put = (k, v) => (f[k] = f[k] || []).push(v);
    p.layers.forEach((L) => L.fields.forEach((x) => { if (x.key) put(x.key, x.raw); }));
    (f["ip.src"] || []).concat(f["ip.dst"] || []).forEach((v) => put("ip.addr", v));
    (f["eth.src"] || []).concat(f["eth.dst"] || []).forEach((v) => put("eth.addr", v));
    (f["tcp.srcport"] || []).concat(f["tcp.dstport"] || []).forEach((v) => put("tcp.port", v));
    (f["udp.srcport"] || []).concat(f["udp.dstport"] || []).forEach((v) => put("udp.port", v));
    p.layers.forEach((L) => { if (L.proto === "http") put(L.meta.request ? "http.request" : "http.response", true); });
    p.f = f;
    p.protos = new Set(p.layers.map((L) => L.proto));
  }

  /* ================================================================ the captures */
  function capHandshake() {
    const cap = newCapture({ id: "handshake", file: "handshake.pcapng", start: "2026-11-18T08:02:14Z", title: "A TCP conversation, start to finish",
      story: "WS-CAROL01's monitoring script asks the internal app server for its health page. One short HTTP request inside the plainest possible TCP conversation: a three-way handshake to open it, a little data, and a teardown to close it.",
      terms: ["tcp", "tcp-flags", "http"] });
    const s = tcpConv(cap, HOST.carol, 50112, HOST.app, 80);
    const req = httpReq("GET", "/health", [["Host", HOST.app], ["User-Agent", "health-check/1.2"], ["Accept", "*/*"], ["Connection", "close"]]);
    const res = httpRes(200, "OK", [["Content-Type", "text/plain"], ["Content-Length", "2"], ["Connection", "close"]], 2);
    s(0, "c", "SYN");
    s(0.000412, "s", "SYN, ACK");
    s(0.000455, "c", "ACK");
    s(0.000690, "c", "PSH, ACK", { len: req.len, app: [req.layer], proto: "HTTP", info: req.info });
    s(0.001102, "s", "ACK");
    s(0.003310, "s", "PSH, ACK", { len: res.len, app: [res.layer], proto: "HTTP", info: res.info });
    s(0.003341, "s", "FIN, ACK");
    s(0.003372, "c", "ACK");
    s(0.004120, "c", "FIN, ACK");
    s(0.004480, "s", "ACK");
    return finalize(cap);
  }

  function capDns() {
    const cap = newCapture({ id: "dns", file: "dns.pcapng", start: "2026-11-16T08:39:52Z", title: "A DNS lookup",
      story: "WS-ALICE01 asks the internal DNS server for secure-docs.example.net, the phishing site from the Network page's walkthrough. Windows asks for an IPv4 (A) and an IPv6 (AAAA) address at once. A second later it asks for an internal name that does not exist.",
      terms: ["dns", "udp"] });
    const q1 = udpConv(cap, HOST.alice, 53124, HOST.dc, 53), q2 = udpConv(cap, HOST.alice, 53125, HOST.dc, 53), q3 = udpConv(cap, HOST.alice, 60871, HOST.dc, 53);
    const a = dns({ id: 0x3a1f, name: "secure-docs.example.net", type: "A" });
    const aaaa = dns({ id: 0x3a20, name: "secure-docs.example.net", type: "AAAA" });
    const ra = dns({ id: 0x3a1f, response: true, rcode: 0, name: "secure-docs.example.net", type: "A", answers: [{ addr: PHISH, ttl: 300 }] });
    const raaaa = dns({ id: 0x3a20, response: true, rcode: 0, name: "secure-docs.example.net", type: "AAAA", answers: [] });
    const nx = dns({ id: 0x3a21, name: "files.corp.example", type: "A" });
    const rnx = dns({ id: 0x3a21, response: true, rcode: 3, name: "files.corp.example", type: "A", answers: [] });
    q1(0, "c", a.len, a.layer, a.info);
    q2(0.000210, "c", aaaa.len, aaaa.layer, aaaa.info);
    q1(0.012840, "s", ra.len, ra.layer, ra.info);
    q2(0.013106, "s", raaaa.len, raaaa.layer, raaaa.info);
    q3(1.402551, "c", nx.len, nx.layer, nx.info);
    q3(1.403920, "s", rnx.len, rnx.layer, rnx.info);
    return finalize(cap);
  }

  const BROWSER_SUITES = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030];
  function capTls() {
    const cap = newCapture({ id: "tls", file: "tls.pcapng", start: "2026-11-16T08:39:52.031Z", title: "A TLS handshake with SNI",
      story: "Right after the DNS answer, WS-ALICE01's browser connects to 203.0.113.70 on port 443 and starts TLS. Everything after the handshake is encrypted, but the first message still names the site.",
      terms: ["tls", "sni"] });
    const s = tcpConv(cap, HOST.alice, 50388, PHISH, 443, { sttl: 52 });
    const ch = tls("1.3", [{ hs: 1, len: 512, sni: "secure-docs.example.net", alpn: ["h2", "http/1.1"], versions: [0x0304, 0x0303], suites: BROWSER_SUITES }]);
    const sh = tls("1.3", [{ hs: 2, len: 118, suite: 0x1301 }, { ccs: true, len: 1 }, { app: true, len: 1247 }]);
    const cf = tls("1.3", [{ ccs: true, len: 1 }, { app: true, len: 69 }]);
    const d1 = tls("1.3", [{ app: true, len: 397 }]), d2 = tls("1.3", [{ app: true, len: 1455 }]), d3 = tls("1.3", [{ app: true, len: 912 }]);
    s(0, "c", "SYN");
    s(0.038217, "s", "SYN, ACK");
    s(0.038266, "c", "ACK");
    s(0.039104, "c", "PSH, ACK", { len: ch.len, app: [ch.layer], proto: "TLSv1.3", info: ch.info });
    s(0.077590, "s", "ACK");
    s(0.079822, "s", "PSH, ACK", { len: sh.len, app: [sh.layer], proto: "TLSv1.3", info: sh.info });
    s(0.079870, "c", "ACK");
    s(0.081236, "c", "PSH, ACK", { len: cf.len, app: [cf.layer], proto: "TLSv1.3", info: cf.info });
    s(0.081502, "c", "PSH, ACK", { len: d1.len, app: [d1.layer], proto: "TLSv1.3", info: d1.info });
    s(0.121935, "s", "ACK", { len: d2.len, app: [d2.layer], proto: "TLSv1.3", info: d2.info });
    s(0.122004, "s", "PSH, ACK", { len: d3.len, app: [d3.layer], proto: "TLSv1.3", info: d3.info });
    s(0.122051, "c", "ACK");
    return finalize(cap);
  }

  function capDownload() {
    const cap = newCapture({ id: "download", file: "certutil-download.pcapng", start: "2026-11-19T09:46:00Z", title: "An HTTP download from 203.0.113.88",
      story: "The lab's certutil story, on the wire. Excel on WS-DAN01 started cmd, which ran certutil -urlcache -split -f http://203.0.113.88/a.bin. The connection log has one row for it (NE-00953). Here are the packets behind that row.",
      terms: ["http", "lolbin", "threat-intel"] });
    const s = tcpConv(cap, HOST.dan, 49721, PAYLOAD, 80, { sttl: 49 });
    const req = httpReq("GET", "/a.bin", [["Cache-Control", "no-cache"], ["Connection", "Keep-Alive"], ["Pragma", "no-cache"], ["Accept", "*/*"], ["User-Agent", "Microsoft-CryptoAPI/10.0"], ["Host", PAYLOAD]]);
    const BODY = 5120;
    const res = httpRes(200, "OK", [["Content-Type", "application/octet-stream"], ["Content-Length", String(BODY)], ["Last-Modified", "Wed, 18 Nov 2026 22:10:41 GMT"], ["Accept-Ranges", "bytes"], ["Date", "Thu, 19 Nov 2026 09:46:00 GMT"]], BODY);
    const media = layer("media", "Media Type");
    fld(media, `Media type: application/octet-stream (${BODY} bytes)`);
    fld(media, "First bytes: 4d 5a 90 00 03 00 00 00 04 00 00 00 ff ff 00 00   MZ..............");
    fld(media, "[This teaching capture keeps only the first bytes of the file]");
    const segs = [1460, 1460, 1460, res.len - 3 * 1460];
    const reasm = (n) => ({ len: n, proto: "TCP", info: "[TCP segment of a reassembled PDU]" });
    s(0, "c", "SYN");
    s(0.031877, "s", "SYN, ACK");
    s(0.031925, "c", "ACK");
    s(0.032410, "c", "PSH, ACK", { len: req.len, app: [req.layer], proto: "HTTP", info: req.info });
    s(0.064022, "s", "ACK");
    s(0.065317, "s", "ACK", reasm(segs[0]));
    s(0.065329, "s", "ACK", reasm(segs[1]));
    s(0.065370, "c", "ACK");
    s(0.065381, "s", "ACK", reasm(segs[2]));
    s(0.065392, "s", "PSH, ACK", { len: segs[3], app: [res.layer, media], proto: "HTTP", info: res.info });
    s(0.065430, "c", "ACK");
    s(0.067118, "c", "FIN, ACK");
    s(0.098860, "s", "FIN, ACK");
    s(0.098902, "c", "ACK");
    return finalize(cap);
  }

  /* Check-in times copied from the lab's connection log: WS-BOB01, rundll32.exe -> 203.0.113.88:443 (NE-00954 to NE-00959). */
  const BEACON_OFFSETS = [0, 61, 120, 180, 240, 302];
  function capBeacon() {
    const cap = newCapture({ id: "beacon", file: "beacon.pcapng", start: "2026-11-17T01:00:00Z", title: "A beacon every 60 seconds",
      story: "WS-BOB01 at one in the morning, when nobody is at the keyboard. The connection log shows rundll32.exe reaching 203.0.113.88 on port 443 about once a minute. These are the first six check-ins: 72 packets, but only six conversations.",
      terms: ["beaconing", "c2", "tls"] });
    const IMPLANT_SUITES = [0xc030, 0xc02f, 0x009d, 0x009c];
    BEACON_OFFSETS.forEach((t0, i) => {
      const s = tcpConv(cap, HOST.bob, 50601 + i * 3, PAYLOAD, 443, { sttl: 49, copts: ["MSS=1460", "WS=256", "SACK_PERM"], sopts: ["MSS=1460", "SACK_PERM", "WS=128"] });
      const j = [0.0412, 0.0398, 0.0421, 0.0405, 0.0417, 0.0409][i];
      const ch = tls("1.2", [{ hs: 1, len: 151, suites: IMPLANT_SUITES }]);
      const sh = tls("1.2", [{ hs: 2, len: 77, suite: 0xc030 }, { hs: 11, len: 783, subject: "CN=update-check.example", issuer: "CN=update-check.example", from: "2026-10-30", to: "2027-10-30" }, { hs: 12, len: 329 }, { hs: 14, len: 4 }]);
      const ck = tls("1.2", [{ hs: 16, len: 70 }, { ccs: true, len: 1 }, { ehm: true, len: 40 }]);
      const sf = tls("1.2", [{ ccs: true, len: 1 }, { ehm: true, len: 40 }]);
      const up = tls("1.2", [{ app: true, len: 240 }]), down = tls("1.2", [{ app: true, len: 80 }]);
      s(t0, "c", "SYN");
      s(t0 + j, "s", "SYN, ACK");
      s(t0 + j + 0.000051, "c", "ACK");
      s(t0 + j + 0.000802, "c", "PSH, ACK", { len: ch.len, app: [ch.layer], proto: "TLSv1.2", info: ch.info });
      s(t0 + 2 * j + 0.001930, "s", "PSH, ACK", { len: sh.len, app: [sh.layer], proto: "TLSv1.2", info: sh.info });
      s(t0 + 2 * j + 0.003114, "c", "PSH, ACK", { len: ck.len, app: [ck.layer], proto: "TLSv1.2", info: ck.info });
      s(t0 + 3 * j + 0.003470, "s", "PSH, ACK", { len: sf.len, app: [sf.layer], proto: "TLSv1.2", info: sf.info });
      s(t0 + 3 * j + 0.003688, "c", "PSH, ACK", { len: up.len, app: [up.layer], proto: "TLSv1.2", info: up.info });
      s(t0 + 4 * j + 0.004015, "s", "PSH, ACK", { len: down.len, app: [down.layer], proto: "TLSv1.2", info: down.info });
      s(t0 + 4 * j + 0.004262, "c", "FIN, ACK");
      s(t0 + 5 * j + 0.004390, "s", "FIN, ACK");
      s(t0 + 5 * j + 0.004431, "c", "ACK");
    });
    return finalize(cap);
  }

  /* Ports probed, in the scanner's (shuffled) order. */
  const SCAN_ORDER = [3389, 80, 23, 445, 993, 22, 8080, 110, 1433, 443, 25, 139, 3306, 21, 5900, 143, 53, 995, 135, 8443];
  const SCAN_OPEN = [22, 80, 443], SCAN_FILTERED = [445, 1433, 3389];
  function capScan() {
    const cap = newCapture({ id: "scan", file: "scan.pcapng", start: "2026-11-18T03:12:07Z", title: "A port scan",
      story: "A sensor in front of the company's public web server (203.0.113.10) records an internet host sending SYNs to twenty ports in a fraction of a second. Every reply, and every missing reply, says something about that port.",
      terms: ["port-scan", "tcp-flags", "firewall"],
      mac: (ip) => (ip === WEB ? "00:00:5e:00:53:a0" : "00:00:5e:00:53:fe") });
    SCAN_ORDER.forEach((port, i) => {
      const s = tcpConv(cap, SCANNER, 41522, WEB, port, { cttl: 47, sttl: 64, cdf: false, csyn: 1024, copts: ["MSS=1460"], sopts: ["MSS=1460"], ssyn: 64240 });
      const t = i * 0.00213 + (i % 3) * 0.00011;
      s(t, "c", "SYN");
      if (SCAN_OPEN.includes(port)) {
        s(t + 0.000612, "s", "SYN, ACK");
        s(t + 0.031540, "c", "RST", { win: 0 });
      } else if (SCAN_FILTERED.includes(port)) {
        s(t + 1.01250, "c", "SYN", { retrans: true });
      } else {
        s(t + 0.000598, "s", "RST, ACK", { seq: 1, ack: 1, win: 0 });
      }
    });
    return finalize(cap);
  }

  const CAPTURES = [capHandshake(), capDns(), capTls(), capDownload(), capBeacon(), capScan()];
  const get = (id) => CAPTURES.find((c) => c.id === id) || null;
  const val = (p, k) => (p.f[k] || [])[0];
  const vals = (p, k) => p.f[k] || [];
  const flagsOf = (p) => ["FIN", "SYN", "RST", "PSH", "ACK"].filter((n) => val(p, "tcp.flags." + { FIN: "fin", SYN: "syn", RST: "reset", PSH: "push", ACK: "ack" }[n]) === 1).join(", ");

  /* ================================================================ display filters (a subset) */
  const FIELDS = {
    "frame.number": "uint", "frame.len": "uint", "frame.time_delta": "num", "frame.time_relative": "num", "frame.protocols": "string",
    "eth.src": "mac", "eth.dst": "mac", "eth.addr": "mac", "eth.type": "uint",
    "ip.version": "uint", "ip.hdr_len": "uint", "ip.len": "uint", "ip.id": "uint", "ip.flags": "uint", "ip.flags.df": "bool", "ip.ttl": "uint",
    "ip.proto": "uint", "ip.src": "ip", "ip.dst": "ip", "ip.addr": "ip",
    "tcp.srcport": "uint", "tcp.dstport": "uint", "tcp.port": "uint", "tcp.stream": "uint", "tcp.len": "uint", "tcp.seq": "uint", "tcp.nxtseq": "uint",
    "tcp.ack": "uint", "tcp.hdr_len": "uint", "tcp.flags": "uint", "tcp.flags.ack": "bool", "tcp.flags.push": "bool", "tcp.flags.reset": "bool",
    "tcp.flags.syn": "bool", "tcp.flags.fin": "bool", "tcp.window_size": "uint", "tcp.options.mss_val": "uint", "tcp.analysis.retransmission": "flag",
    "udp.srcport": "uint", "udp.dstport": "uint", "udp.port": "uint", "udp.length": "uint", "udp.stream": "uint",
    "dns.id": "uint", "dns.flags": "uint", "dns.flags.response": "bool", "dns.flags.recdesired": "bool", "dns.flags.rcode": "uint", "dns.count.queries": "uint",
    "dns.count.answers": "uint", "dns.qry.name": "string", "dns.qry.type": "uint", "dns.qry.class": "uint", "dns.resp.name": "string", "dns.resp.type": "uint",
    "dns.resp.ttl": "uint", "dns.a": "ip", "dns.response_in": "uint", "dns.response_to": "uint", "dns.time": "num",
    "tls.record.content_type": "uint", "tls.record.opaque_type": "uint", "tls.record.version": "uint", "tls.record.length": "uint", "tls.handshake.type": "uint",
    "tls.handshake.version": "uint", "tls.handshake.ciphersuite": "uint", "tls.handshake.extensions_server_name": "string",
    "tls.handshake.extensions_alpn_str": "string", "tls.handshake.extensions.supported_version": "uint",
    "http.request": "flag", "http.response": "flag", "http.request.method": "string", "http.request.uri": "string", "http.request.version": "string",
    "http.request.full_uri": "string", "http.host": "string", "http.user_agent": "string", "http.accept": "string", "http.connection": "string",
    "http.cache_control": "string", "http.response.code": "uint", "http.response.phrase": "string", "http.content_type": "string",
    "http.content_length": "uint", "http.request_in": "uint", "http.response_in": "uint", "http.time": "num", "http.response_for.uri": "string",
  };
  const PROTOS = ["frame", "eth", "ip", "tcp", "udp", "dns", "tls", "http", "media"];
  const ALIAS = {
    "ip.source": "ip.src", "ip.destination": "ip.dst", "ip.dest": "ip.dst", "src": "ip.src", "dst": "ip.dst", "host": "ip.addr (or http.host)",
    "port": "tcp.port (or udp.port)", "tcp.flags.rst": "tcp.flags.reset", "tcp.rst": "tcp.flags.reset", "tcp.syn": "tcp.flags.syn", "tcp.fin": "tcp.flags.fin",
    "dns.query": "dns.qry.name", "dns.name": "dns.qry.name", "dns.qname": "dns.qry.name", "http.method": "http.request.method", "http.uri": "http.request.uri",
    "http.url": "http.request.full_uri", "http.useragent": "http.user_agent", "http.status": "http.response.code", "http.code": "http.response.code",
    "tls.sni": "tls.handshake.extensions_server_name", "sni": "tls.handshake.extensions_server_name", "ssl": "tls",
    "ssl.handshake.extensions_server_name": "tls.handshake.extensions_server_name", "ssl.handshake.type": "tls.handshake.type",
  };
  const OPS = { "==": "==", eq: "==", "!=": "!=", ne: "!=", ">": ">", gt: ">", "<": "<", lt: "<", ">=": ">=", ge: ">=", "<=": "<=", le: "<=" };

  class FilterError extends Error { constructor(msg, pos) { super(msg); this.name = "FilterError"; this.pos = pos; } }

  function lex(src) {
    const toks = []; let i = 0;
    while (i < src.length) {
      const c = src[i];
      if (/\s/.test(c)) { i++; continue; }
      if (c === '"') {
        let j = i + 1, v = "";
        while (j < src.length && src[j] !== '"') { if (src[j] === "\\" && j + 1 < src.length) { v += src[j + 1]; j += 2; } else v += src[j++]; }
        if (j >= src.length) throw new FilterError("This text has no closing double quote.", i);
        toks.push({ t: "str", v, pos: i }); i = j + 1; continue;
      }
      if (c === "'") throw new FilterError('Put text in double quotes, "like this". Single quotes are not used in display filters.', i);
      const three = src.slice(i, i + 3);
      if (three === "===" || three === "!==") throw new FilterError(`${three} is not in this subset. Use == or !=.`, i);
      const two = src.slice(i, i + 2);
      if (["==", "!=", ">=", "<=", "&&", "||"].includes(two)) { toks.push({ t: "op", v: two, pos: i }); i += 2; continue; }
      if (c === "=") throw new FilterError("A single = is not an operator here. To test equality, use == (two equals signs).", i);
      if (c === "&") throw new FilterError("Use && (or the word and) to require both tests.", i);
      if (c === "|") throw new FilterError("Use || (or the word or) to accept either test.", i);
      if (c === "~") throw new FilterError("matches (~) and regular expressions are not in this subset. Try contains.", i);
      if ("!<>(){},".includes(c)) { toks.push({ t: "op", v: c, pos: i }); i++; continue; }
      const m = /^[A-Za-z0-9_.:/\-]+/.exec(src.slice(i));
      if (!m) throw new FilterError(`"${c}" is not part of the filter language.`, i);
      toks.push({ t: "word", v: m[0], pos: i }); i += m[0].length;
    }
    return toks;
  }

  const ipNum = (s) => s.split(".").reduce((a, o) => a * 256 + +o, 0);
  function parseIp(tok, field) {
    if (tok.t === "str") throw new FilterError(`Addresses are not quoted: ${field} == ${tok.v}`, tok.pos);
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/.exec(tok.v);
    if (!m) throw new FilterError(`"${tok.v}" is not an IPv4 address. ${field} needs an address like 10.20.0.14, or a range like 10.20.0.0/24.`, tok.pos);
    if ([1, 2, 3, 4].some((k) => +m[k] > 255)) throw new FilterError(`"${tok.v}" is not a valid address: each part is 0 to 255.`, tok.pos);
    const bits = m[5] === undefined ? 32 : +m[5];
    if (bits > 32) throw new FilterError(`/${m[5]} is not a valid prefix: use 0 to 32.`, tok.pos);
    const base = ipNum(m.slice(1, 5).join("."));
    const span = 2 ** (32 - bits), net = base - (base % span);
    return { test: (v) => { const n = ipNum(v); return n >= net && n < net + span; }, show: tok.v };
  }
  function parseValue(tok, field, type) {
    if (!tok || tok.t === "op") throw new FilterError(`Expected a value after the operator, for example ${example(field, type)}.`, tok ? tok.pos : null);
    if (type === "ip") return parseIp(tok, field);
    if (type === "string") {
      if (tok.t !== "str") throw new FilterError(`Put text in double quotes: ${field} == "${tok.v}"`, tok.pos);
      return tok.v;
    }
    if (tok.t === "str") throw new FilterError(`Numbers are not quoted: ${field} == ${tok.v}`, tok.pos);
    if (type === "bool") {
      const v = tok.v.toLowerCase();
      if (v === "1" || v === "true") return 1;
      if (v === "0" || v === "false") return 0;
      throw new FilterError(`${field} is a flag: compare it with 1 (set) or 0 (not set).`, tok.pos);
    }
    if (type === "mac") {
      if (!/^[0-9a-f]{2}([:-][0-9a-f]{2}){5}$/i.test(tok.v)) throw new FilterError(`"${tok.v}" is not a MAC address like 00:00:5e:00:53:01.`, tok.pos);
      return tok.v.toLowerCase().replace(/-/g, ":");
    }
    if (/^0x[0-9a-f]+$/i.test(tok.v)) return parseInt(tok.v, 16);
    if (/^\d+$/.test(tok.v)) return +tok.v;
    if (type === "num" && /^\d*\.\d+$/.test(tok.v)) return +tok.v;
    throw new FilterError(`"${tok.v}" is not a ${type === "num" ? "number" : "whole number"}. ${field} needs one, for example ${example(field, type)}.`, tok.pos);
  }
  function example(field, type) {
    return { ip: `${field} == 10.20.0.14`, string: `${field} == "text"`, bool: `${field} == 1`, mac: `${field} == 00:00:5e:00:53:01`, num: `${field} > 0.5` }[type] || `${field} == 443`;
  }
  function suggest(word) {
    const w = word.toLowerCase();
    if (ALIAS[w]) return ALIAS[w];
    const dist = (a, b) => { const d = Array.from({ length: a.length + 1 }, (_, i) => [i]); for (let j = 1; j <= b.length; j++) d[0][j] = j;
      for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++) d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      return d[a.length][b.length]; };
    let best = null, bd = 4;
    for (const k of [...Object.keys(FIELDS), ...PROTOS]) { const dd = dist(w, k); if (dd < bd) { bd = dd; best = k; } }
    return best;
  }
  const looksLikeValue = (w) => /^[\d.:/]+$/.test(w) || /^0x[0-9a-f]+$/i.test(w);

  function compile(src) {
    const toks = lex(src || "");
    if (!toks.length) return { test: () => true, empty: true };
    let p = 0;
    const peek = () => toks[p], take = () => toks[p++];
    const isWord = (tk, ...ws) => tk && tk.t === "word" && ws.includes(tk.v.toLowerCase());
    const isOp = (tk, ...os) => tk && tk.t === "op" && os.includes(tk.v);
    function or() {
      let a = and();
      while (isOp(peek(), "||") || isWord(peek(), "or")) { take(); const b = and(); const l = a; a = (x) => l(x) || b(x); }
      return a;
    }
    function and() {
      let a = not();
      while (isOp(peek(), "&&") || isWord(peek(), "and")) { take(); const b = not(); const l = a; a = (x) => l(x) && b(x); }
      return a;
    }
    function not() {
      if (isOp(peek(), "!") || isWord(peek(), "not")) { take(); const a = not(); return (x) => !a(x); }
      return primary();
    }
    function primary() {
      const tk = take();
      if (!tk) throw new FilterError("The filter ends too early: expected a field name such as ip.addr or a protocol such as dns.", src.length);
      if (isOp(tk, "(")) {
        const e = or();
        if (!isOp(peek(), ")")) throw new FilterError("A bracket is not closed: add ).", peek() ? peek().pos : src.length);
        take(); return e;
      }
      if (tk.t === "str") throw new FilterError("A test starts with a field name, then the operator, then the value in quotes.", tk.pos);
      if (tk.t === "op") throw new FilterError(`"${tk.v}" cannot start a test here. Start with a field name such as ip.addr or tcp.port.`, tk.pos);
      if (isWord(tk, "and", "or", "not", "contains", "in", "eq", "ne", "gt", "lt", "ge", "le", "matches")) throw new FilterError(`"${tk.v}" needs a field name before it.`, tk.pos);
      const name = tk.v.toLowerCase();
      if (PROTOS.includes(name)) {
        const nx = peek();
        if (nx && (nx.t === "op" && OPS[nx.v] || isWord(nx, ...Object.keys(OPS), "contains", "in", "matches")))
          throw new FilterError(`${name} is a protocol: use it on its own (${name}), or compare one of its fields, such as ${name === "ip" ? "ip.addr" : name === "tcp" ? "tcp.port" : name === "dns" ? "dns.qry.name" : name === "http" ? "http.host" : name === "tls" ? "tls.handshake.type" : name + "..."}.`, nx.pos);
        return (x) => x.protos.has(name);
      }
      const type = FIELDS[name];
      if (!type) {
        if (looksLikeValue(name)) throw new FilterError(`A test starts with a field name, for example ip.addr == ${tk.v}.`, tk.pos);
        const s = suggest(name);
        throw new FilterError(`"${tk.v}" is not a field in this subset.${s ? ` Did you mean ${s}?` : ""}`, tk.pos);
      }
      const nx = peek();
      if (isWord(nx, "matches")) throw new FilterError("matches (regular expressions) is not in this subset. Try contains.", nx.pos);
      if (isWord(nx, "contains")) {
        take();
        if (type !== "string") throw new FilterError(`contains works on text fields such as http.user_agent or dns.qry.name. ${name} is a ${type === "ip" ? "address" : "number"}: use == instead.`, nx.pos);
        const v = take();
        if (!v || v.t !== "str") throw new FilterError(`Put the text to look for in double quotes: ${name} contains "text"`, v ? v.pos : src.length);
        return (x) => (x.f[name] || []).some((s) => String(s).includes(v.v));
      }
      if (isWord(nx, "in")) {
        take();
        if (type === "flag") throw new FilterError(`${name} is present or absent: use it on its own.`, nx.pos);
        if (!isOp(peek(), "{")) throw new FilterError(`After in, list the values in braces: ${name} in {80 443}`, peek() ? peek().pos : src.length);
        take(); const set = [];
        while (peek() && !isOp(peek(), "}")) { if (isOp(peek(), ",")) { take(); continue; } set.push(parseValue(take(), name, type)); }
        if (!isOp(peek(), "}")) throw new FilterError("The set is not closed: add }.", src.length);
        take();
        if (!set.length) throw new FilterError("The set is empty: put at least one value between the braces.", nx.pos);
        return (x) => (x.f[name] || []).some((v) => set.some((s) => eq(type, v, s)));
      }
      const op = nx && (nx.t === "op" ? OPS[nx.v] : nx.t === "word" ? OPS[nx.v.toLowerCase()] : null);
      if (!op) return (x) => (x.f[name] || []).length > 0; // presence: the field exists in the packet
      if (type === "flag") throw new FilterError(`${name} is present or absent: use it on its own (${name}), or !${name}.`, nx.pos);
      take();
      if (["ip", "string", "bool", "mac"].includes(type) && !["==", "!="].includes(op))
        throw new FilterError(`${op} compares numbers. For ${type === "ip" ? "addresses" : type === "string" ? "text" : type === "bool" ? "flags" : "MAC addresses"} use == or !=${type === "ip" ? ", with a /prefix for a range" : ""}.`, nx.pos);
      const v = parseValue(take(), name, type);
      const any = (x) => (x.f[name] || []).some((a) => cmp(type, op === "!=" ? "==" : op, a, v));
      return op === "!=" ? (x) => !any(x) : any; // != means "no value equals", so ip.addr != X hides every packet to or from X
    }
    const fn = or();
    if (p < toks.length) {
      const tk = toks[p];
      if (isOp(tk, ")")) throw new FilterError("There is a ) with no ( before it.", tk.pos);
      throw new FilterError(`Unexpected "${tk.v}" here. Join two tests with && (and) or || (or).`, tk.pos);
    }
    return { test: fn, empty: false };
  }
  function eq(type, a, b) { return type === "ip" ? b.test(a) : a === b; }
  function cmp(type, op, a, b) {
    if (op === "==") return eq(type, a, b);
    if (op === ">") return a > b;
    if (op === "<") return a < b;
    if (op === ">=") return a >= b;
    return a <= b;
  }
  /* Frame numbers the filter keeps. Throws FilterError. */
  function run(capOrId, src) {
    const cap = typeof capOrId === "string" ? get(capOrId) : capOrId;
    const f = compile(src);
    return cap.packets.filter((p) => f.test(p)).map((p) => p.no);
  }
  /* The filter text Wireshark's "Apply as Filter" would write for a field. */
  const HEX_KEYS = new Set(["dns.id", "dns.flags", "tcp.flags", "ip.id", "eth.type", "tls.record.version", "tls.handshake.version", "tls.handshake.ciphersuite", "tls.handshake.extensions.supported_version"]);
  function fieldFilter(key, raw) {
    const type = FIELDS[key];
    if (type === "flag") return key;
    if (type === "string") return `${key} == ${JSON.stringify(raw)}`;
    if (HEX_KEYS.has(key)) return `${key} == 0x${hex(raw, key === "tcp.flags" ? 3 : 4)}`;
    return `${key} == ${raw}`;
  }

  /* Wireshark's File > Export Packet Dissections > As CSV: every field quoted, one row per packet. */
  function csv(id) {
    const q = (s) => '"' + String(s).replace(/"/g, '""') + '"';
    const cap = get(id);
    return [["No.", "Time", "Source", "Destination", "Protocol", "Length", "Info"].map(q).join(","),
      ...cap.packets.map((p) => [p.no, p.t.toFixed(6), p.src, p.dst, p.proto, p.len, p.info].map(q).join(","))].join("\n") + "\n";
  }

  /* ================================================================ teaching content */
  const sameSet = (a, b) => a.length === b.length && a.every((x) => b.includes(x));
  const synTimes = (cap) => cap.packets.filter((p) => val(p, "tcp.flags.syn") === 1 && val(p, "tcp.flags.ack") === 0 && !p.f["tcp.analysis.retransmission"]).map((p) => p.t);
  const LESSONS = {
    handshake: {
      look: ["The first three packets: SYN, SYN-ACK, ACK. Until the third one, there is no connection, only an attempt.",
        "Seq and Ack count bytes. Each side's Ack is the next byte it expects, so you can check that nothing went missing.",
        "Who sends the first FIN closed the conversation. FIN is polite; RST is a slammed door and is worth a second look.",
        "Ports: the client picked a high, temporary port (50112); the server listens on a well-known one (80)."],
      tasks: [
        { id: "syn", ask: "Show only the packets that have the SYN flag set.", filter: "tcp.flags.syn == 1", hint: "Click packet 1, open the TCP layer and click the Syn line under Flags." },
        { id: "data", ask: "Show only the packets that carry data (a payload of one byte or more).", filter: "tcp.len > 0", hint: "[TCP Segment Len] is the payload size. Compare it with > 0." },
        { id: "fin", ask: "Show the teardown: only the packets with FIN set.", filter: "tcp.flags.fin == 1", hint: "Same as the SYN task, with the Fin flag." },
      ],
      questions: [
        { q: "Which packet completes the three-way handshake?", options: ["Packet 1", "Packet 2", "Packet 3", "Packet 4"], answer: 2,
          why: "Packet 1 is the client's SYN, packet 2 the server's SYN-ACK, packet 3 the client's ACK. After packet 3 both sides have agreed on sequence numbers and data can flow.",
          check: (c) => flagsOf(c.packets[0]) === "SYN" && flagsOf(c.packets[1]) === "SYN, ACK" && flagsOf(c.packets[2]) === "ACK" && c.packets[2].src === HOST.carol },
        { q: "The SYN-ACK says Ack=1. Why 1, when the client has sent no data yet?", options: ["The server got one packet", "A SYN counts as one byte, so the next byte expected is 1", "It is a random number"], answer: 1,
          why: "SYN and FIN each use up one sequence number. Wireshark shows relative numbers starting at 0, so after the client's SYN the server expects byte 1.",
          check: (c) => val(c.packets[1], "tcp.ack") === 1 && val(c.packets[0], "tcp.seq") === 0 },
        { q: "Who closed the connection first, and why?", options: ["The client, because it was done", "The server, because the request said Connection: close", "Nobody: it was reset"], answer: 1,
          why: "Packet 7 is the server's FIN, right after its response. The client asked for Connection: close, so the server ends the conversation once it has answered. The client then sends its own FIN, and the server's last ACK closes it. No RST anywhere: a clean close.",
          check: (c) => { const fins = c.packets.filter((p) => val(p, "tcp.flags.fin") === 1); return fins[0].src === HOST.app && fins.length === 2 && !c.packets.some((p) => val(p, "tcp.flags.reset") === 1) && vals(c.packets[3], "http.connection").includes("close"); } },
      ],
    },
    dns: {
      look: ["DNS runs over UDP port 53: no handshake, just a question and an answer, matched by the Transaction ID.",
        "The answer section is the evidence: which address the name pointed to, and for how long (the TTL) the client may reuse it.",
        "A reply with no answers can still say No error. No such name (rcode 3) means the name does not exist.",
        "Look-ups of phishing or newly registered domains are often the first trace of a click, before any connection."],
      tasks: [
        { id: "resp", ask: "Show only the DNS responses.", filter: "dns.flags.response == 1", hint: "Open the DNS layer of a response and click the Response line under Flags." },
        { id: "nx", ask: "Show only the lookup that failed because the name does not exist.", filter: "dns.flags.rcode == 3", hint: "Reply code 3 is No such name. Click Reply code in a response." },
        { id: "name", ask: "Show every packet about secure-docs.example.net (questions and answers).", filter: 'dns.qry.name == "secure-docs.example.net"', hint: "The question section is copied into the answer, so the query name is in both. Text goes in double quotes." },
      ],
      questions: [
        { q: "What address did secure-docs.example.net resolve to?", options: ["10.20.0.5", "203.0.113.70", "It did not resolve"], answer: 1,
          why: "Packet 3 is the A answer: 203.0.113.70, valid for 300 seconds. 10.20.0.5 is the DNS server that gave the answer, not the site.",
          check: (c) => c.packets.some((p) => vals(p, "dns.a").includes(PHISH)) },
        { q: "The AAAA reply (packet 4) has no address. What does that mean?", options: ["The lookup failed", "The name has no IPv6 address; the reply is still No error", "The server is down"], answer: 1,
          why: "Reply code 0 with zero answers means the name exists but has no record of that type. Compare packet 6: No such name means the name itself does not exist.",
          check: (c) => { const p = c.packets[3]; return val(p, "dns.qry.type") === 28 && val(p, "dns.flags.rcode") === 0 && val(p, "dns.count.answers") === 0; } },
        { q: "Which name does not exist?", options: ["secure-docs.example.net", "files.corp.example", "Both"], answer: 1,
          why: "Packet 6 answers files.corp.example with No such name (rcode 3). Many NXDOMAIN replies from one machine can mean malware trying generated domain names until one works.",
          check: (c) => c.packets.filter((p) => val(p, "dns.flags.rcode") === 3).every((p) => val(p, "dns.qry.name") === "files.corp.example") },
      ],
    },
    tls: {
      look: ["The ClientHello is sent before encryption starts, so the server name (SNI) is readable. This is what proxies and network sensors log.",
        "The Version field says TLS 1.2 for compatibility; the real version is in the supported_versions extension of the ServerHello.",
        "In TLS 1.3 the certificate is encrypted, so you will not see it in the capture. In TLS 1.2 (the beacon capture) you will.",
        "The list of cipher suites and extensions is a fingerprint (JA3, JA4): the same malware sends the same list every time."],
      tasks: [
        { id: "ch", ask: "Find the ClientHello.", filter: "tls.handshake.type == 1", hint: "Open the TLS layer of packet 4 and click Handshake Type." },
        { id: "sni", ask: "Show the packet that names secure-docs.example.net in its SNI.", filter: 'tls.handshake.extensions_server_name == "secure-docs.example.net"', hint: "Click the Server Name line inside the server_name extension." },
        { id: "notls", ask: "Show the TCP packets that carry no TLS at all (handshake and plain ACKs).", filter: "tcp && !tls", hint: "Protocol names work on their own. ! means not." },
      ],
      questions: [
        { q: "The traffic is encrypted. Which site is the browser visiting?", options: ["You cannot tell", "secure-docs.example.net, from the SNI", "203.0.113.70 is all you can know"], answer: 1,
          why: "The server_name extension in the ClientHello is sent in the clear. Combined with the DNS answer, both point at the phishing site.",
          check: (c) => c.packets.some((p) => vals(p, "tls.handshake.extensions_server_name").includes("secure-docs.example.net")) },
        { q: "Which TLS version did the two sides agree on?", options: ["TLS 1.0, from the record layer", "TLS 1.2, from the Version field", "TLS 1.3, from supported_versions in the ServerHello"], answer: 2,
          why: "The older Version fields are frozen for compatibility (TLS 1.0 in the record layer, TLS 1.2 in the handshake). TLS 1.3 is negotiated in the supported_versions extension: the server picked 0x0304.",
          check: (c) => { const sh = c.packets.find((p) => vals(p, "tls.handshake.type").includes(2)); return sh && vals(sh, "tls.handshake.extensions.supported_version").includes(0x0304) && val(sh, "tls.handshake.version") === 0x0303; } },
        { q: "Can you read the server's certificate in this capture?", options: ["Yes, in the ServerHello", "No: in TLS 1.3 it is sent encrypted", "Only its expiry date"], answer: 1,
          why: "TLS 1.3 encrypts everything after the ServerHello, certificate included. To see certificates you need TLS 1.2 traffic, endpoint logs, or a proxy that inspects TLS.",
          check: (c) => !c.packets.some((p) => vals(p, "tls.handshake.type").includes(11)) },
      ],
    },
    download: {
      look: ["No DNS lookup before the connection: the URL used a bare IP address, which ordinary browsing almost never does.",
        "Plain HTTP on port 80: the request, headers and file are all readable, unlike HTTPS.",
        "The User-Agent says Microsoft-CryptoAPI, the Windows component that certutil uses for downloads, not a browser.",
        "The file is called a.bin, but its first bytes are MZ: the start of every Windows executable."],
      tasks: [
        { id: "http", ask: "Show only the HTTP request and response.", filter: "http", hint: "A protocol name on its own is a filter." },
        { id: "server", ask: "Show the packets in which the server sends data (payload) to WS-DAN01.", filter: "ip.src == 203.0.113.88 && tcp.len > 0", hint: "Two tests joined with &&: the source address, and a payload bigger than 0." },
        { id: "ua", ask: "Show the request by its User-Agent, using contains so that any CryptoAPI version matches.", filter: 'http.user_agent contains "CryptoAPI"', hint: "contains takes text in double quotes, and case matters." },
      ],
      questions: [
        { q: "Was there a DNS lookup before this download?", options: ["Yes, for 203.0.113.88", "No: the URL was a bare IP address", "Yes, but it failed"], answer: 1,
          why: "The Host header is 203.0.113.88. With no name, there is nothing to look up. Downloads straight from an IP address are a classic sign of a script or a dropper.",
          check: (c) => !c.packets.some((p) => p.protos.has("dns")) && c.packets.some((p) => val(p, "http.host") === PAYLOAD) },
        { q: "What does the User-Agent tell you?", options: ["A person downloaded it in a browser", "A Windows component made the request, as certutil does", "Nothing: User-Agents are random"], answer: 1,
          why: "Microsoft-CryptoAPI is the networking code inside Windows' crypto library; certutil downloads through it. Proxies log the User-Agent, so this string is worth hunting for across the fleet.",
          check: (c) => c.packets.some((p) => val(p, "http.user_agent") === "Microsoft-CryptoAPI/10.0") },
        { q: "The file is called a.bin. What is it really?", options: ["A data file", "A Windows executable: it starts with MZ", "An image"], answer: 1,
          why: "Content-Type application/octet-stream only says 'bytes'. The first two bytes, 4d 5a (MZ), are the signature of a Windows program. Names lie; file headers rarely do.",
          check: (c) => c.packets.some((p) => p.layers.some((L) => L.proto === "media" && L.fields.some((x) => x.label.includes("4d 5a")))) },
      ],
    },
    beacon: {
      look: ["Same destination, same port, about every 60 seconds, at one in the morning: a machine on a timer, not a person.",
        "Every check-in has the same shape and sizes: the same ClientHello, 240 bytes up, 80 bytes down.",
        "No SNI, no DNS lookup, and a self-signed certificate for a name that does not match the IP: browsers do not behave like this.",
        "Packets cannot tell you which program sent them. The EDR connection log can: rundll32.exe."],
      tasks: [
        { id: "syn", ask: "Show only the first packet of each check-in.", filter: "tcp.flags.syn == 1 && tcp.flags.ack == 0", hint: "The first packet of a connection has SYN set and ACK not set." },
        { id: "hello", ask: "Show the six ClientHellos.", filter: "tls.handshake.type == 1", hint: "Handshake Type 1 is Client Hello." },
        { id: "up", ask: "Show the packets in which WS-BOB01 sends data.", filter: "ip.src == 10.20.0.12 && tcp.len > 0", hint: "WS-BOB01 is 10.20.0.12. Combine its address with a payload test." },
      ],
      questions: [
        { q: "Filter on the first packet of each check-in and read the Time column. How far apart are they?", options: ["Random, from 5 to 500 seconds", "About 60 seconds, give or take 2", "Exactly 60.000 seconds"], answer: 1,
          why: "61, 59, 60, 60 and 62 seconds. Implants sleep on a timer with a little jitter so that the gaps are not perfectly equal; a low spread of gaps is the beaconing signal (write-it exercise w07 measures it).",
          check: (c) => { const t = synTimes(c), g = t.slice(1).map((x, i) => x - t[i]); return g.length === 5 && g.every((x) => x >= 58 && x <= 62) && g.some((x) => Math.abs(x - 60) > 0.5); } },
        { q: "What is missing from each ClientHello that a browser would send?", options: ["The cipher suites", "The server name (SNI)", "The handshake type"], answer: 1,
          why: "Browsers always send the site name. A ClientHello to a bare IP with no SNI, from the same small list of old cipher suites each time, points to a tool rather than a person.",
          check: (c) => { const hs = c.packets.filter((p) => vals(p, "tls.handshake.type").includes(1)); return hs.length === 6 && hs.every((p) => !p.f["tls.handshake.extensions_server_name"]); } },
        { q: "Which program on WS-BOB01 made these connections?", options: ["rundll32.exe: it is in the TCP layer", "The capture cannot say; the EDR connection log says rundll32.exe", "chrome.exe"], answer: 1,
          why: "Packets carry addresses and ports, never process names. That is why EDR network events (DeviceNetworkEvents) matter: they join the connection to the program. Hunt exercise h10 finds it from that side.",
          check: (c) => !c.packets.some((p) => p.layers.some((L) => L.fields.some((x) => /rundll32/i.test(x.label)))) },
        { q: "Each check-in sends 240 bytes of application data and gets 80 back. Why does that matter?", options: ["It does not", "Identical sizes every time mean an automated check-in with nothing new to say", "It proves data was stolen"], answer: 1,
          why: "A sleeping implant asks 'any work for me?' and gets 'no'. When the operator sends a command, the sizes change: that change is worth alerting on.",
          check: (c) => { const up = c.packets.filter((p) => p.src === HOST.bob && vals(p, "tls.record.content_type").includes(23)); return up.length === 6 && up.every((p) => val(p, "tls.record.length") === 240); } },
      ],
    },
    scan: {
      look: ["One source, one source port, twenty destination ports in a few hundredths of a second: a scan, not a user.",
        "SYN-ACK means open. RST-ACK means closed. No reply at all means filtered: a firewall dropped the probe.",
        "After a SYN-ACK the scanner sends RST instead of finishing the handshake: a half-open (SYN) scan.",
        "The probes are small and identical (no window scaling, window 1024): crafted by a tool, not by an operating system's normal connect."],
      tasks: [
        { id: "open", ask: "Show the answers from open ports.", filter: "tcp.flags.syn == 1 && tcp.flags.ack == 1", hint: "An open port answers SYN-ACK: both flags set." },
        { id: "closed", ask: "Show the answers from closed ports.", filter: "ip.src == 203.0.113.10 && tcp.flags.reset == 1", hint: "Closed ports answer with RST, from the server's address. The scanner also sends RSTs, so limit the source." },
        { id: "retry", ask: "Show the repeated probes: the SYNs the scanner had to send a second time.", filter: "tcp.analysis.retransmission", hint: "Wireshark marks repeated segments in its analysis fields. Click the Expert Info line in one of them." },
      ],
      questions: [
        { q: "Which ports are open?", options: ["22, 80 and 443", "80 and 443 only", "All twenty"], answer: 0,
          why: "Three SYN-ACKs, from 22, 80 and 443. Web ports are expected on a web server. SSH open to the whole internet is a finding of its own: who needs it, and from where?",
          check: (c) => sameSet(c.packets.filter((p) => flagsOf(p) === "SYN, ACK").map((p) => val(p, "tcp.srcport")), SCAN_OPEN) },
        { q: "Why does 198.51.100.77 send RST right after each SYN-ACK?", options: ["The server rejected it", "It learned the port is open and abandons the handshake: a half-open scan", "The network is broken"], answer: 1,
          why: "A SYN scan never completes the handshake, so no connection exists for the application to log. The web server's own access log shows nothing; only network data shows the scan.",
          check: (c) => c.packets.filter((p) => flagsOf(p) === "SYN, ACK").every((p) => c.packets.some((x) => x.no > p.no && x.src === SCANNER && flagsOf(x) === "RST" && val(x, "tcp.stream") === val(p, "tcp.stream"))) },
        { q: "445, 1433 and 3389 got no reply. What does that mean?", options: ["They are closed", "Filtered: something dropped the probe, so the scanner tried once more", "They are open but slow"], answer: 1,
          why: "A closed port answers RST. Silence means a firewall dropped the packet before it reached the server. Good: SMB, SQL Server and RDP should never face the internet.",
          check: (c) => sameSet(c.packets.filter((p) => p.f["tcp.analysis.retransmission"]).map((p) => val(p, "tcp.dstport")), SCAN_FILTERED) && !c.packets.some((p) => p.src === WEB && SCAN_FILTERED.includes(val(p, "tcp.srcport"))) },
      ],
    },
  };
  CAPTURES.forEach((c) => Object.assign(c, LESSONS[c.id]));

  window.SLC_PACKETS = { CAPTURES, FIELDS, PROTOS, WHO, HOST, BEACON_OFFSETS, SCAN_ORDER, SCAN_OPEN, SCAN_FILTERED, get, val, vals, flagsOf, compile, run, FilterError, fieldFilter, csv, scanStates: () => scanStates(), SCAN_EXERCISE: null };

  /* ================================================================ the "write it" exercise
     Registered with the Write scripts page (write.js loads before this file). The learner parses the scan
     capture's CSV export; tests/test_packets.py runs the reference solution for real against the same file. */
  function scanStates() {
    const cap = get("scan"), probed = new Set(), st = {};
    cap.packets.forEach((p) => {
      const fl = flagsOf(p);
      if (p.src === SCANNER && fl === "SYN") probed.add(val(p, "tcp.dstport"));
      else if (p.src === WEB && fl === "SYN, ACK") st[val(p, "tcp.srcport")] = "open";
      else if (p.src === WEB && fl === "RST, ACK") st[val(p, "tcp.srcport")] = "closed";
    });
    return [...probed].sort((a, b) => a - b).map((port) => `${port},${st[port] || "filtered"}`);
  }
  const PY_HEAD = "# Run this in the folder where you saved the input files:  python3 solve.py\n";
  const SCAN_EXERCISE = { id: "pk01", lang: "Python", group: "Packets", level: "core", title: "Read a port scan from a packet export",
    ticket: "The sensor caught 198.51.100.77 scanning our public web server, 203.0.113.10. I exported the capture from Wireshark as scan.csv. For every port it probed, tell me whether that port is open, closed or filtered.",
    why: "Exports from Wireshark, firewalls and flow tools land in CSV all the time. Turning the Info column back into ports and flags is a small parsing job, and the open, closed, filtered split is how you decide what is really exposed.",
    files: ["scan.csv"],
    output: { spec: "One line per probed port: port,state, where state is open, closed or filtered. Ports in numeric order (22 before 143).", example: "8080,closed", ordered: true },
    hints: ["Use csv.DictReader. The Info column holds commas inside quotes ([SYN, ACK]), so splitting each line on commas breaks it.",
      "re.search(r\"(\\d+) \\u2192 (\\d+) \\[([^\\]]+)\\]\", row[\"Info\"]) gives the source port, the destination port and the flags. The arrow is the Unicode character U+2192, not ->.",
      "A probe is a [SYN] from the scanner. Answers come from the server: [SYN, ACK] means open, [RST, ACK] means closed. A probed port with no answer is filtered.",
      "Keep the ports as numbers (int) so that sorted() puts 22 before 143."],
    starter: PY_HEAD + String.raw`import csv
import re

SCANNER = "198.51.100.77"
SERVER = "203.0.113.10"
# Info looks like: 41522 → 443 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
INFO = re.compile(r"(\d+) → (\d+) \[([^\]]+)\]")

probed = set()  # ports the scanner sent a SYN to
state = {}      # port -> "open" or "closed", from the server's answers

with open("scan.csv", newline="", encoding="utf-8") as f:
    for row in csv.DictReader(f):
        m = INFO.search(row["Info"])
        if not m:
            continue
        src_port, dst_port, flags = int(m.group(1)), int(m.group(2)), m.group(3)
        # TODO: a [SYN] from the scanner is a probe of dst_port
        # TODO: from the server, [SYN, ACK] means src_port is open; [RST, ACK] means closed

# TODO: print port,state for every probed port in numeric order (no answer means filtered)
`,
    solution: PY_HEAD + String.raw`import csv
import re

SCANNER = "198.51.100.77"
SERVER = "203.0.113.10"
# Info looks like: 41522 → 443 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
INFO = re.compile(r"(\d+) → (\d+) \[([^\]]+)\]")

probed = set()  # ports the scanner sent a SYN to
state = {}      # port -> "open" or "closed", from the server's answers

with open("scan.csv", newline="", encoding="utf-8") as f:
    for row in csv.DictReader(f):
        m = INFO.search(row["Info"])
        if not m:
            continue
        src_port, dst_port, flags = int(m.group(1)), int(m.group(2)), m.group(3)
        if row["Source"] == SCANNER and flags == "SYN":
            probed.add(dst_port)
        elif row["Source"] == SERVER and flags == "SYN, ACK":
            state[src_port] = "open"
        elif row["Source"] == SERVER and flags == "RST, ACK":
            state[src_port] = "closed"

for port in sorted(probed):
    print(f"{port},{state.get(port, 'filtered')}")
`,
    review: ["Parses the file with the csv module, because Info holds commas inside quotes.",
      "Reads answers from the server's side only: the scanner's own [RST] after a SYN-ACK does not make a port closed.",
      "Counts a repeated probe once (a set), and treats no answer as filtered, not closed.",
      "Sorts the ports as numbers, not text."],
    stretch: "Print how long the scan took and how many probes per second it sent, from the Time column. Fast scans in one burst are tools on default settings; slow ones spread over hours are trying not to be noticed.",
    after: "Three ports are open: 22, 80 and 443. Web ports belong on a web server; SSH open to the whole internet deserves its own ticket. 445, 1433 and 3389 never answered, so the firewall drops them (the scanner tried each twice). The other fourteen answered with a reset: closed.",
    terms: ["python", "csv", "port-scan"],
    expected: () => scanStates() };
  window.SLC_PACKETS.SCAN_EXERCISE = SCAN_EXERCISE;
  if (window.SLC_WRITE) {
    window.SLC_WRITE.FILES["scan.csv"] = { what: "The port-scan capture from the Packets page, exported the way Wireshark's File > Export Packet Dissections > As CSV writes it: every field in double quotes.", build: () => csv("scan") };
    if (!window.SLC_WRITE.EXERCISES.some((x) => x.id === SCAN_EXERCISE.id)) window.SLC_WRITE.EXERCISES.push(SCAN_EXERCISE);
  }

  /* ================================================================ the page */
  const FIELD_HELP = [
    ["frame.time_delta", "seconds since the previous packet"], ["ip.addr", "either address (source or destination)"], ["ip.src / ip.dst", "source / destination address"],
    ["ip.ttl", "hops left; hints at the sender's OS and distance"], ["tcp.port", "either port"], ["tcp.flags.syn, .ack, .fin, .reset", "TCP flags, 1 or 0"],
    ["tcp.len", "payload bytes in the segment"], ["tcp.stream", "which conversation (0, 1, 2...)"], ["udp.port", "either UDP port"],
    ["dns.qry.name", "the name asked about"], ["dns.a", "an IPv4 address in the answer"], ["dns.flags.rcode", "0 no error, 3 no such name"],
    ["tls.handshake.type", "1 ClientHello, 2 ServerHello, 11 Certificate"], ["tls.handshake.extensions_server_name", "the SNI: the site name"],
    ["http.request.method", "GET, POST..."], ["http.host", "the Host header"], ["http.user_agent", "the client's self-description"], ["http.response.code", "200, 404..."],
  ];
  const SYNTAX = [
    ["dns", "The protocol is in the packet.", "dns, tls, http, udp"],
    ["== or eq", "Equals. On a two-sided field such as ip.addr or tcp.port, either side.", "ip.addr == 10.20.0.14"],
    ["!= or ne", "Not equal: true when no value matches, so it also keeps packets without the field. On ip.addr: neither side is that address.", "ip.addr != 10.20.0.5"],
    ["> < >= <=", "Compare numbers.", "tcp.len > 0, frame.time_delta > 30"],
    ["contains", "Text contains (case matters).", 'http.user_agent contains "CryptoAPI"'],
    ["in { }", "Any of a set of values.", "tcp.port in {22 80 443}"],
    ["/prefix", "Address in a range.", "ip.src == 10.20.0.0/24"],
    ["&& || !", "and, or, not. Use brackets when you mix && and ||.", "dns && !(dns.flags.rcode == 0)"],
    ['"text"', "Text goes in double quotes; numbers, addresses and flags (1 or 0) do not.", 'dns.qry.name == "files.corp.example"'],
  ];

  window.SLC_EXTS = (window.SLC_EXTS || []).concat(function (api) {
    const { h, term, info, chip, state, render } = api;
    const store = {
      get(k, d) { try { const v = JSON.parse(localStorage.getItem(k)); return v === null ? d : v; } catch (e) { return d; } },
      set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) { /* storage full or blocked */ } },
    };
    const PS = { draft: {}, applied: {}, sel: {}, time: "rel", click: "replace", hint: {}, show: {}, msg: {}, picked: {}, open: new Set(["tcp", "udp", "dns", "tls", "http", "media"]) };
    const done = () => new Set(store.get("slc-packets-done", []));
    const markDone = (k) => { const d = done(); d.add(k); store.set("slc-packets-done", [...d]); api.logEvent("packets:" + k); };

    function renderPackets() {
      const cap = get(state.packetCap);
      return cap ? captureView(cap) : indexView();
    }

    function picker(current) {
      const d = done();
      return h("div", { class: "practice pf-picker" }, CAPTURES.map((c) => {
        const n = c.tasks.filter((t) => d.has(`${c.id}:${t.id}`)).length + c.questions.filter((q, i) => d.has(`${c.id}:q${i}`)).length;
        const total = c.tasks.length + c.questions.length;
        return h("a", { class: "panel pcard" + (c.id === current ? " current" : ""), href: "#/packets/" + c.id, "aria-current": c.id === current ? "page" : null },
          h("div", { class: "pc-top" }, h("span", { class: "mono faint" }, c.file), n === total ? chip("ok", "done") : n ? chip("neutral", `${n}/${total}`) : null),
          h("b", null, c.title), h("p", null, `${c.packets.length} packets. ${c.story.split(". ")[0]}.`));
      }));
    }

    function indexView() {
      return h("div", { class: "page" },
        h("div", { class: "pagehead" }, h("div", null, h("h1", null, "Packets"),
          h("p", null, "Logs tell you that two machines talked. Packets show how: the handshake, the question, the name, the file, the rhythm. Pick a capture, read it the way ", term("wireshark", "Wireshark"), " shows it, and practise ", term("display-filter", "display filters"), " until the packets you need are the only ones left."),
          h("p", { class: "faint" }, "Every capture here is synthetic: a decoded packet list written for this console, not a recording of a real network. Two of them replay events from the lab's logs (the certutil download and the rundll32 beacon). Nothing is downloaded and nothing runs."))),
        h("section", { class: "section" }, h("header", null, h("h2", null, "Six captures"), h("p", null, "Start at the top: each one adds one idea.")), picker(null)),
        h("section", { class: "section" }, h("header", null, h("h2", null, "Reading a packet, layer by layer")),
          h("div", { class: "panel scroll-x" }, h("table", { class: "data compact" },
            h("thead", null, h("tr", null, h("th", null, "Layer"), h("th", null, "Answers"), h("th", null, "Look at"))),
            h("tbody", null, [
              ["Frame", "When was it seen, and how big is it?", "Arrival time, length. Time gaps reveal timers."],
              ["Ethernet", "Which network card handed it to which, on this link?", "MAC addresses. Only the next hop: traffic to the internet is addressed to the gateway's card."],
              ["IP", "Which machine to which?", "Source and destination address, TTL (hops left)."],
              ["TCP or UDP", "Which program's port, and where in the conversation?", "Ports, flags (SYN, ACK, FIN, RST), sequence numbers, payload length."],
              ["Application", "What was actually said?", "DNS names and answers, the TLS ClientHello and SNI, HTTP requests, headers and files."],
            ].map((r) => h("tr", null, r.map((c, i) => h("td", { class: i === 0 ? "b" : "" }, c)))))))),
        h("section", { class: "section" }, h("header", null, h("h2", null, "Display filter syntax"), h("p", null, "The subset this page understands. It follows Wireshark's names and rules for what it supports, and its error messages say how to fix a filter.")), cheatSheet()),
        wiresharkGuide(),
        h("section", { class: "section" }, h("header", null, h("h2", null, "Script it")),
          h("a", { class: "panel pcard", href: "#/write/pk01" }, h("b", null, "Write it: read a port scan from a packet export"),
            h("p", null, "Wireshark exports the packet list as CSV. Write a short Python script that turns the scan capture's export back into open, closed and filtered ports."))));
    }

    function cheatSheet() {
      return h("div", { class: "cards" },
        h("section", { class: "panel card" }, h("h3", null, "Operators"),
          h("div", { class: "scroll-x" }, h("table", { class: "data compact pf-syntax" },
            h("thead", null, h("tr", null, h("th", null, "Write"), h("th", null, "Means"), h("th", null, "Example"))),
            h("tbody", null, SYNTAX.map(([a, b, c]) => h("tr", null, h("td", { class: "mono b" }, a), h("td", null, b), h("td", { class: "mono" }, c))))))),
        h("section", { class: "panel card" }, h("h3", null, "Fields worth knowing"),
          h("ul", { class: "pf-help" }, FIELD_HELP.map(([k, v]) => h("li", null, h("code", null, k), " ", h("span", { class: "faint" }, v)))),
          h("p", { class: "faint" }, "Older guides write ssl.… for TLS fields; current Wireshark calls them tls.…. Click any field in a packet's details to see its name.")));
    }

    function wiresharkGuide() {
      const step = (b, t) => h("li", null, h("b", null, b), " ", t);
      return h("section", { class: "section" },
        h("header", null, h("h2", null, "Opening a real capture in Wireshark"), h("p", null, "Everything on this page has a Wireshark equivalent. When you are ready for real traffic, this is the routine.")),
        h("div", { class: "cards" },
          h("section", { class: "panel card" }, h("h3", null, "The routine"),
            h("ol", { class: "runsteps" },
              step("Install it yourself.", "Wireshark is free and open source; get it from its official site. On a work machine, ask first: capture tools are often restricted by policy."),
              step("Open the file.", "File > Open, then a .pcap or .pcapng file. You do not need to capture anything to practise."),
              step("Know the three panes.", "Packet list on top, packet details in the middle, raw bytes at the bottom. This page shows the first two."),
              step("Set the clock to UTC.", "View > Time Display Format > UTC Date and Time of Day, so times line up with the SIEM."),
              step("Filter.", "Type a display filter in the bar above the list and press Enter. Green means valid, red means not."),
              step("Filter from a field.", "Right-click a field in the details pane > Apply as Filter > Selected. Clicking a field here does the same."),
              step("Get the overview.", "Statistics > Protocol Hierarchy (what is in the file) and Statistics > Conversations (who talked to whom, how much)."),
              step("Read a whole conversation.", "Right-click a packet > Follow > TCP Stream shows both sides as text."),
              step("Carve files, carefully.", "File > Export Objects > HTTP saves files sent over plain HTTP. Hash them; never open them."),
              step("Export for scripts.", "File > Export Packet Dissections > As CSV writes the packet list as a spreadsheet: the input of write-it exercise pk01."))),
          h("section", { class: "panel card" }, h("h3", null, "Capture filters are a different language"),
            h("p", null, "A capture filter is set before recording and decides what gets saved at all. It uses the older BPF syntax. A display filter only hides packets from view and can be changed at any time."),
            h("pre", { class: "kqlbox" }, "capture filter:  host 10.20.0.14 and tcp port 80\ndisplay filter:  ip.addr == 10.20.0.14 && tcp.port == 80"),
            h("h3", { class: "mt" }, "The same filters on the command line"),
            h("p", null, "tshark is Wireshark without the window. It takes the same display filters with -Y and prints chosen fields with -e."),
            h("pre", { class: "kqlbox" }, "tshark -r capture.pcapng -Y 'dns.flags.rcode == 3'\ntshark -r capture.pcapng -Y http.request -T fields -e frame.time -e ip.src -e http.host -e http.request.uri"),
            h("p", { class: "faint" }, "Shown as text to read; this page runs nothing.")),
          h("section", { class: "panel card" }, h("h3", null, "Handle captures safely"),
            h("ul", { class: "lookfor" },
              h("li", null, "Public malware captures contain real attack traffic and sometimes real payloads. Open them in an isolated VM (the homelab), not on a machine you use for anything else."),
              h("li", null, "Never run or open a file carved out of a capture. Hash it and look the hash up."),
              h("li", null, "Keep Wireshark updated. Its protocol decoders parse untrusted input, and crafted capture files have exploited bugs in them before."),
              h("li", null, "Captures from a workplace hold passwords, personal data and customer traffic. They stay at work, under that workplace's rules."))),
          h("section", { class: "panel card" }, h("h3", null, "Where public sample captures live"),
            h("p", null, "Named here so you can find them yourself; this console links to none of them and downloads nothing."),
            h("ul", { class: "lookfor" },
              h("li", null, h("b", null, "The Wireshark wiki's SampleCaptures page."), " Small captures of almost every protocol, made for learning. The best first stop."),
              h("li", null, h("b", null, "PacketLife.net's capture collection."), " Short, clean examples of individual protocols."),
              h("li", null, h("b", null, "NETRESEC's list of publicly available PCAP files."), " A directory of larger data sets: research, competitions, malware."),
              h("li", null, h("b", null, "Malware-Traffic-Analysis.net."), " Real infection traffic with written exercises and answers. Real malware: VM only.")))));
    }

    function captureView(cap) {
      const id = cap.id;
      if (PS.draft[id] === undefined) PS.draft[id] = "";
      if (PS.applied[id] === undefined) PS.applied[id] = "";
      let shownNos = run(cap, PS.applied[id]);
      if (!PS.sel[id] || !shownNos.includes(PS.sel[id])) PS.sel[id] = shownNos[0] || null;
      const d = done();

      // ---- filter bar ----
      const errEl = h("p", { class: "pf-err", id: "pf-err", role: "alert" });
      const statusEl = h("p", { class: "pf-status", id: "pf-status", "aria-live": "polite" });
      const input = h("input", { type: "text", class: "pf-input", id: "pf-input", value: PS.draft[id], spellcheck: "false", autocapitalize: "off", autocomplete: "off",
        "aria-label": "Display filter", "aria-describedby": "pf-err pf-status", placeholder: "Apply a display filter, e.g. dns" });
      const validate = () => {
        try { compile(input.value); input.classList.toggle("ok", !!input.value.trim()); input.classList.remove("bad"); input.removeAttribute("aria-invalid"); return null; }
        catch (e) { input.classList.add("bad"); input.classList.remove("ok"); input.setAttribute("aria-invalid", "true"); return e; }
      };
      const showErr = (e) => {
        errEl.replaceChildren();
        if (!e) return;
        const pos = e.pos === null || e.pos === undefined ? null : e.pos;
        errEl.append(h("b", null, "Not applied. "), e.message);
        if (pos !== null) errEl.append(h("pre", { class: "pf-caret" }, input.value + "\n" + " ".repeat(Math.max(0, pos)) + "^"));
      };
      const apply = () => {
        PS.draft[id] = input.value;
        const e = validate(); showErr(e);
        if (e) return;
        PS.applied[id] = input.value.trim();
        api.logEvent("packets-filter:" + id);
        refresh();
      };
      input.addEventListener("input", () => { PS.draft[id] = input.value; const e = validate(); if (!e) showErr(null); });
      input.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); apply(); } });
      validate();

      // ---- packet list and details ----
      const tbody = h("tbody");
      const listBox = h("div", { class: "pf-list" }, h("table", { class: "pkts", role: "grid", "aria-label": "Packet list" },
        h("thead", null, h("tr", null, ["No.", PS.time === "rel" ? "Time" : "Time (UTC)", "Source", "Destination", "Protocol", "Length", "Info"].map((c, i) => h("th", { class: i === 0 || i === 5 ? "num" : "" }, c)))),
        tbody));
      const detail = h("div", { class: "pf-detail", "aria-live": "polite" });
      function rowOf(p) {
        const tr = h("tr", { class: "pk" + (p.no === PS.sel[id] ? " sel" : ""), role: "row", tabindex: p.no === PS.sel[id] ? "0" : "-1", "aria-selected": String(p.no === PS.sel[id]), "data-no": String(p.no),
          onclick: () => select(p.no, false),
          onkeydown: (e) => {
            const i = shownNos.indexOf(p.no);
            if (e.key === "ArrowDown" || e.key === "j") { e.preventDefault(); if (i < shownNos.length - 1) select(shownNos[i + 1], true); }
            if (e.key === "ArrowUp" || e.key === "k") { e.preventDefault(); if (i > 0) select(shownNos[i - 1], true); }
            if (e.key === "Home") { e.preventDefault(); select(shownNos[0], true); }
            if (e.key === "End") { e.preventDefault(); select(shownNos[shownNos.length - 1], true); }
          } },
          [String(p.no), PS.time === "rel" ? p.t.toFixed(6) : p.clock, p.src, p.dst, p.proto, String(p.len), p.info].map((c, i) => h("td", { role: "gridcell", class: i === 0 || i === 5 ? "num" : i === 6 ? "pk-info" : "" }, c)));
        return tr;
      }
      function select(no, focus) {
        PS.sel[id] = no;
        tbody.querySelectorAll("tr.pk").forEach((tr) => { const on = +tr.dataset.no === no; tr.classList.toggle("sel", on); tr.setAttribute("aria-selected", String(on)); tr.tabIndex = on ? 0 : -1; if (on && focus) { tr.focus(); tr.scrollIntoView({ block: "nearest" }); } });
        drawDetail();
      }
      function drawDetail() {
        const p = cap.packets.find((x) => x.no === PS.sel[id]);
        if (!p) { detail.replaceChildren(h("p", { class: "empty" }, "No packet matches this filter. Change or clear it.")); return; }
        detail.replaceChildren(
          h("h3", null, `Packet ${p.no}`, h("span", { class: "faint pf-sub" }, ` ${p.proto}: ${p.info}`)),
          ...p.layers.map((L) => h("details", { open: PS.open.has(L.proto) || null, ontoggle: (e) => { if (e.target.open) PS.open.add(L.proto); else PS.open.delete(L.proto); } },
            h("summary", null, L.title),
            h("ul", { class: "pf-fields" }, L.fields.map((x) => h("li", { class: "ind-" + Math.min(x.ind, 3) },
              x.key ? h("button", { type: "button", class: "pf-field", title: "Filter on " + fieldFilter(x.key, x.raw), onclick: () => useField(x) },
                h("span", null, x.label), h("span", { class: "pf-key" }, x.key))
                : h("span", null, x.label)))))),
          h("p", { class: "faint pf-note" }, "Click a field to filter on it. Wireshark also shows a third pane with the raw bytes; these teaching captures are decoded lists, so there are no bytes to show."));
      }
      function useField(x) {
        const expr = fieldFilter(x.key, x.raw);
        const cur = input.value.trim();
        input.value = PS.click === "and" && cur ? `(${cur}) && ${expr}` : expr;
        api.logEvent("packets-field:" + x.key);
        apply();
        input.focus();
      }
      function refresh() {
        shownNos = run(cap, PS.applied[id]);
        if (!shownNos.includes(PS.sel[id])) PS.sel[id] = shownNos[0] || null;
        tbody.replaceChildren(...cap.packets.filter((p) => shownNos.includes(p.no)).map(rowOf));
        statusEl.replaceChildren(`Displayed: ${shownNos.length} of ${cap.packets.length} packets`, PS.applied[id] ? h("span", { class: "mono" }, `  (${PS.applied[id]})`) : "");
        drawDetail();
      }
      refresh();

      const seg = (label, key, value, text) => h("button", { type: "button", class: "filter", "aria-pressed": String(PS[key] === value), onclick: () => { PS[key] = value; render(); } }, text);

      // ---- tasks and questions ----
      const tasks = h("section", { class: "panel card" }, h("h3", null, "Filter practice ", info("display-filter")),
        h("p", { class: "faint" }, "Type a filter in the bar and press Enter, then check it. Any filter that shows exactly the right packets counts."),
        h("ol", { class: "pf-tasks" }, cap.tasks.map((t) => {
          const k = `${id}:${t.id}`, ok = d.has(k), msg = PS.msg[k];
          return h("li", null,
            h("p", null, t.ask, " ", ok ? chip("ok", "done") : null),
            h("div", { class: "seg" },
              h("button", { type: "button", class: "btn small", onclick: () => checkTask(t) }, "Check my filter"),
              !PS.hint[k] ? h("button", { type: "button", class: "filter", onclick: () => { PS.hint[k] = true; render(); } }, "Hint") : null,
              !PS.show[k] ? h("button", { type: "button", class: "filter", onclick: () => { PS.show[k] = true; api.logEvent("packets-show:" + k); render(); } }, "Show a filter that works") : null),
            msg ? h("p", { class: msg.ok ? "okbox" : "warnbox" }, msg.text) : null,
            PS.hint[k] ? h("p", { class: "hint" }, t.hint) : null,
            PS.show[k] ? h("p", null, h("code", null, t.filter), " ", h("button", { type: "button", class: "linkbtn", onclick: () => { input.value = t.filter; apply(); } }, "Use it")) : null);
        })));
      function checkTask(t) {
        const k = `${id}:${t.id}`;
        const want = run(cap, t.filter), got = run(cap, PS.applied[id]);
        if (!PS.applied[id]) PS.msg[k] = { ok: false, text: "Apply a filter first: type it in the bar and press Enter." };
        else if (sameSet(want, got)) { PS.msg[k] = { ok: true, text: `Right: ${got.length} packet${got.length > 1 ? "s" : ""}, exactly the ones this task needs.` }; markDone(k); }
        else {
          const miss = want.filter((n) => !got.includes(n)).length, extra = got.filter((n) => !want.includes(n)).length;
          PS.msg[k] = { ok: false, text: `Not yet. Your filter shows ${got.length} packet${got.length === 1 ? "" : "s"}; this task needs ${want.length}.${miss ? ` ${miss} that it needs ${miss === 1 ? "is" : "are"} hidden.` : ""}${extra ? ` ${extra} that it does not need ${extra === 1 ? "is" : "are"} showing.` : ""}` };
        }
        render();
      }
      const questions = h("section", { class: "panel card" }, h("h3", null, "Questions"),
        h("ol", { class: "pf-qs" }, cap.questions.map((q, i) => {
          const k = `${id}:q${i}`, pick = PS.picked[k];
          return h("li", null, h("p", { class: "b" }, q.q),
            h("div", { class: "seg", role: "group", "aria-label": "Answers" }, q.options.map((o, j) => h("button", { type: "button", class: "filter", "aria-pressed": String(pick === j),
              onclick: () => { PS.picked[k] = j; if (j === q.answer) markDone(k); else api.logEvent("packets-wrong:" + k); render(); } }, o))),
            pick === undefined ? null : pick === q.answer ? h("p", { class: "okbox" }, h("b", null, "Yes. "), q.why) : h("p", { class: "warnbox" }, h("b", null, "Not quite. "), "Look at the packets again, or try another answer."));
        })));

      const addrs = [...new Set(cap.packets.flatMap((p) => [p.src, p.dst]))];
      return h("div", { class: "page" },
        h("p", { class: "crumbs" }, h("a", { href: "#/packets" }, "Packets"), " / ", cap.file),
        h("div", { class: "pagehead" }, h("div", null, h("h1", null, cap.title),
          h("p", null, cap.story),
          h("p", { class: "faint" }, `${cap.file}: ${cap.packets.length} packets from ${cap.start.replace("T", " ").replace(/(\.\d+)?Z$/, "")} UTC. Synthetic. Ideas: `, cap.terms.map((t) => [term(t), " "])))),
        h("div", { class: "seg pf-caps", role: "navigation", "aria-label": "Captures" }, CAPTURES.map((c, i) => h("a", { class: "filter", href: "#/packets/" + c.id, "aria-current": c.id === id ? "page" : null }, `${i + 1}. ${c.title}`))),
        h("section", { class: "panel pf-ws", "aria-label": "Capture" },
          h("form", { class: "pf-bar", onsubmit: (e) => { e.preventDefault(); apply(); } },
            input,
            h("button", { type: "submit", class: "btn primary small" }, "Apply"),
            h("button", { type: "button", class: "btn small", onclick: () => { input.value = ""; apply(); } }, "Clear")),
          errEl, statusEl,
          h("div", { class: "seg pf-opts" },
            h("span", { class: "faint" }, "Time:"), seg("time", "time", "rel", "Seconds since start"), seg("time", "time", "utc", "UTC time of day"),
            h("span", { class: "faint" }, " Clicking a field:"), seg("click", "click", "replace", "Replaces the filter"), seg("click", "click", "and", "Adds it with &&")),
          listBox, detail),
        h("div", { class: "cards" }, tasks, questions),
        h("div", { class: "cards" },
          h("section", { class: "panel card" }, h("h3", null, "What to look for"), h("ul", { class: "lookfor" }, cap.look.map((x) => h("li", null, x)))),
          h("section", { class: "panel card" }, h("h3", null, "Who is who"),
            h("div", { class: "scroll-x" }, h("table", { class: "data compact" }, h("tbody", null, addrs.map((a) => h("tr", null, h("td", { class: "mono" }, a), h("td", null, WHO[a] || "")))))),
            id === "scan" ? h("p", null, h("a", { href: "#/write/pk01" }, "Script it: write-it exercise pk01 reads this capture's CSV export.")) : null,
            id === "beacon" ? h("p", null, h("a", { href: "#/hunt/h10" }, "Hunt it: exercise h10 finds this machine talking to a threat-intel address in the connection log.")) : null)),
        h("details", { class: "section pf-syntaxfold" }, h("summary", null, "Display filter syntax"), cheatSheet()),
        h("div", { class: "lesson-done" }, (() => { const i = CAPTURES.indexOf(cap), nx = CAPTURES[i + 1];
          return nx ? h("a", { href: "#/packets/" + nx.id }, "Next: " + nx.title) : h("a", { href: "#/packets" }, "All captures"); })()));
    }
    return { packets: renderPackets };
  });
})();
