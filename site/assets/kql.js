/* A small KQL (Kusto Query Language) engine for learning, written for this console.
   It runs entirely in the browser over the lab's synthetic tables. It implements a subset
   of real KQL with the same names and semantics where it can, and explains its errors.

   Supported:
     Table | where <expr> | project a, b = expr | project-away a | project-rename new = old
       | extend x = expr | summarize agg(...) [, ...] [by col | name = expr | bin(col, 1h)]
       | order by / sort by col [asc|desc] | take N / limit N | top N by col [asc|desc]
       | distinct a, b | count
   Expressions: == != =~ !~ < <= > >= and or, contains !contains has !has startswith endswith
     (with _cs variants for case-sensitive), in / !in / in~ (list or (subquery)), between (a .. b),
     matches regex, + - * /, string "..." '...' @"...", numbers, true/false, 1d 2h 30m 10s,
     datetime(...), and the functions listed in FUNCS below.
   Aggregates: count() countif() dcount() sum() avg() min() max() make_set() make_list(). */
(function () {
  "use strict";

  class KQLError extends Error { constructor(msg, pos) { super(msg); this.pos = pos; } }
  class DT { constructor(ms) { this.ms = ms; } toString() { return new Date(this.ms).toISOString().replace(".000Z", "Z"); } }
  class TS { constructor(ms) { this.ms = ms; } toString() { return fmtTs(this.ms); } }
  const ISO = /^\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d(\.\d+)?)?Z$/;
  const UNIT = { d: 864e5, h: 36e5, m: 6e4, s: 1e3, ms: 1, tick: 1e-4 };
  function fmtTs(ms) {
    const neg = ms < 0; ms = Math.abs(ms);
    const d = Math.floor(ms / 864e5), h = Math.floor(ms % 864e5 / 36e5), m = Math.floor(ms % 36e5 / 6e4), s = Math.floor(ms % 6e4 / 1e3);
    const p = (x) => String(x).padStart(2, "0");
    return (neg ? "-" : "") + (d ? d + "." : "") + `${p(h)}:${p(m)}:${p(s)}`;
  }

  // ------------------------------------------------------------ tokenizer
  const TWO = ["==", "!=", "=~", "!~", "<=", ">=", ".."];
  function tokenize(src) {
    const toks = []; let i = 0;
    while (i < src.length) {
      const c = src[i];
      if (/\s/.test(c)) { i++; continue; }
      if (c === "/" && src[i + 1] === "/") { while (i < src.length && src[i] !== "\n") i++; continue; }
      const start = i;
      if (c === '"' || c === "'" || (c === "@" && (src[i + 1] === '"' || src[i + 1] === "'"))) {
        const verbatim = c === "@"; if (verbatim) i++;
        const q = src[i++]; let s = "";
        while (i < src.length && src[i] !== q) {
          if (!verbatim && src[i] === "\\" && i + 1 < src.length) { const n = src[i + 1]; s += n === "n" ? "\n" : n === "t" ? "\t" : n; i += 2; }
          else s += src[i++];
        }
        if (src[i] !== q) throw new KQLError("This string is never closed: add the matching quote.", start);
        i++; toks.push({ t: "str", v: s, pos: start }); continue;
      }
      if (/[0-9]/.test(c)) {
        let s = ""; while (i < src.length && /[0-9.]/.test(src[i]) && !(src[i] === "." && src[i + 1] === ".")) s += src[i++];
        const unit = /^(ms|d|h|m|s|tick)\b/.exec(src.slice(i));
        if (unit) { i += unit[1].length; toks.push({ t: "ts", v: new TS(parseFloat(s) * UNIT[unit[1]]), pos: start }); continue; }
        toks.push({ t: "num", v: parseFloat(s), pos: start }); continue;
      }
      if (/[A-Za-z_]/.test(c)) {
        let s = ""; while (i < src.length && /[A-Za-z0-9_]/.test(src[i])) s += src[i++];
        // project-away, project-rename, mv-expand style hyphenated operators
        if ((s === "project") && src[i] === "-" && /^-(away|rename|keep|reorder)\b/.test(src.slice(i))) { const m = /^-(\w+)/.exec(src.slice(i)); s += m[0]; i += m[0].length; }
        if (s === "in" && src[i] === "~") { s = "in~"; i++; }
        if (s.toLowerCase() === "datetime" && src.slice(i).trimStart().startsWith("(")) {
          const open = src.indexOf("(", i), close = src.indexOf(")", open);
          if (close < 0) throw new KQLError("datetime( is never closed.", start);
          const raw = src.slice(open + 1, close).trim().replace(/^["']|["']$/g, "");
          const ms = Date.parse(/Z$|[+-]\d\d:?\d\d$/.test(raw) || raw.length <= 10 ? raw : raw + "Z");
          if (Number.isNaN(ms)) throw new KQLError(`datetime(${raw}) is not a date KQL understands. Try datetime(2026-11-16T09:05:00Z).`, start);
          i = close + 1; toks.push({ t: "lit", v: new DT(ms), pos: start }); continue;
        }
        toks.push({ t: "id", v: s, pos: start }); continue;
      }
      if (c === "!" && /^!(contains|has|startswith|endswith|in)\b/i.test(src.slice(i))) {
        const m = /^!([A-Za-z_]+~?)/.exec(src.slice(i)); i += m[0].length; toks.push({ t: "id", v: "!" + m[1], pos: start }); continue;
      }
      const two = src.slice(i, i + 2);
      if (TWO.includes(two)) { toks.push({ t: "op", v: two, pos: start }); i += 2; continue; }
      if ("|(),=<>+-*/[].".includes(c)) { toks.push({ t: "op", v: c, pos: start }); i++; continue; }
      throw new KQLError(`Unexpected character "${c}".`, start);
    }
    toks.push({ t: "eof", v: "", pos: src.length });
    return toks;
  }

  // ------------------------------------------------------------ parser
  const OPS_WORDS = ["contains", "!contains", "contains_cs", "has", "!has", "has_cs", "startswith", "!startswith", "endswith", "!endswith", "in", "!in", "in~", "between", "matches"];
  function parse(src, tables) {
    const toks = tokenize(src); let p = 0;
    const peek = () => toks[p], next = () => toks[p++];
    const isOp = (v) => peek().t === "op" && peek().v === v;
    const isId = (v) => peek().t === "id" && peek().v.toLowerCase() === v;
    const expectOp = (v, hint) => { if (!isOp(v)) throw new KQLError(hint || `Expected "${v}" here.`, peek().pos); return next(); };
    const ident = (what) => { const t = peek(); if (t.t !== "id") throw new KQLError(`Expected ${what} here.`, t.pos); p++; return t.v; };

    function parseQuery(stopAtParen) {
      const t = peek();
      if (t.t !== "id") throw new KQLError("A query starts with a table name, for example: SigninLogs", t.pos);
      const name = next().v;
      const real = Object.keys(tables).find((k) => k.toLowerCase() === name.toLowerCase());
      if (!real) throw new KQLError(`There is no table called "${name}". Tables here: ${Object.keys(tables).join(", ")}.`, t.pos);
      if (real !== name) throw new KQLError(`Table names are case-sensitive in KQL: write ${real}, not ${name}.`, t.pos);
      const ops = [];
      while (isOp("|")) { next(); ops.push(parseOp()); }
      if (!(stopAtParen && isOp(")")) && peek().t !== "eof") throw new KQLError(`Unexpected "${peek().v}". Each step must start with a pipe: | where ..., | project ..., and so on.`, peek().pos);
      return { table: real, ops };
    }

    function parseOp() {
      const t = peek(); const w = t.t === "id" ? t.v.toLowerCase() : "";
      const pos = t.pos;
      switch (w) {
        case "where": case "filter": next(); return { op: "where", e: parseExpr(), pos };
        case "project": next(); return { op: "project", items: parseItems(false), pos };
        case "extend": next(); return { op: "extend", items: parseItems(true), pos };
        case "project-away": next(); return { op: "away", cols: identList(), pos };
        case "project-rename": next(); return { op: "rename", items: parseItems(true).map((it) => ({ name: it.name, from: it.e.col })), pos };
        case "summarize": next(); return parseSummarize(pos);
        case "order": case "sort": next(); if (!isId("by")) throw new KQLError(`Write "${w} by Column", for example: ${w} by TimeGenerated desc.`, peek().pos); next(); return { op: "order", keys: sortKeys(), pos };
        case "take": case "limit": next(); return { op: "take", n: number(), pos };
        case "top": { next(); const n = number(); if (!isId("by")) throw new KQLError("Write: top 10 by Column desc", peek().pos); next(); return { op: "top", n, keys: sortKeys().slice(0, 1), pos }; }
        case "distinct": next(); return { op: "distinct", cols: identList(), pos };
        case "count": next(); return { op: "count", pos };
        case "join": case "union": case "parse": case "mv-expand": case "make-series": case "render":
          throw new KQLError(`"${w}" is real KQL but this learning engine does not support it yet. Try "in (subquery)" instead of a join.`, pos);
        default: throw new KQLError(t.t === "eof" ? "The query ends with a pipe. Add an operator after it, like: | take 10" : `"${t.v}" is not an operator. Common ones: where, project, extend, summarize, order by, take, top, distinct, count.`, pos);
      }
    }
    function number() { const t = peek(); if (t.t !== "num") throw new KQLError("Expected a number here.", t.pos); p++; return t.v; }
    function identList() { const out = [ident("a column name")]; while (isOp(",")) { next(); out.push(ident("a column name")); } return out; }
    function sortKeys() {
      const out = [];
      do { if (out.length) next(); const e = parseExpr(); let dir = "desc"; if (isId("asc") || isId("desc")) dir = next().v.toLowerCase(); out.push({ e, dir }); } while (isOp(","));
      return out;
    }
    function parseItems(requireName) {
      const out = [];
      do {
        if (out.length) next();
        const save = p;
        if (peek().t === "id" && toks[p + 1].t === "op" && toks[p + 1].v === "=") { const name = next().v; next(); out.push({ name, e: parseExpr() }); }
        else { p = save; const e = parseExpr(); if (requireName && !e.col) throw new KQLError("Give the new column a name: name = expression.", toks[save].pos); out.push({ name: e.col || defaultName(e), e }); }
      } while (isOp(","));
      return out;
    }
    function parseSummarize(pos) {
      const aggs = [];
      if (!isId("by")) {
        do {
          if (aggs.length) next();
          let name = null;
          if (peek().t === "id" && toks[p + 1].t === "op" && toks[p + 1].v === "=") { name = next().v; next(); }
          const e = parseExpr();
          if (e.kind !== "call" || !AGGS[e.fn]) throw new KQLError("summarize needs an aggregation such as count(), dcount(Column), countif(condition), min(), max(), avg(), sum(), make_set().", toks[p - 1].pos);
          aggs.push({ name: name || aggName(e), e });
        } while (isOp(","));
      }
      let by = [];
      if (isId("by")) {
        next();
        if (peek().t === "eof" || isOp("|")) throw new KQLError("Expected a column after by. List what to group on, for example: summarize count() by UserPrincipalName", peek().pos);
        by = parseItems(false);
      }
      if (!aggs.length && !by.length) throw new KQLError("summarize needs at least one aggregation or a by clause.", pos);
      return { op: "summarize", aggs, by, pos };
    }

    function parseExpr() { return parseOr(); }
    function parseOr() { let l = parseAnd(); while (isId("or")) { next(); l = { kind: "bin", o: "or", l, r: parseAnd() }; } return l; }
    function parseAnd() { let l = parseCmp(); while (isId("and")) { next(); l = { kind: "bin", o: "and", l, r: parseCmp() }; } return l; }
    function parseCmp() {
      const l = parseAdd(); const t = peek();
      if (t.t === "op" && ["==", "!=", "=~", "!~", "<", "<=", ">", ">="].includes(t.v)) { next(); return { kind: "bin", o: t.v, l, r: parseAdd(), pos: t.pos }; }
      if (t.t === "op" && t.v === "=") throw new KQLError('Use == to compare. A single = only names a new column.', t.pos);
      if (t.t === "id") {
        const w = t.v.toLowerCase();
        const base = w.replace(/^!/, "");
        if (OPS_WORDS.includes(w) || /_cs$/.test(w) && OPS_WORDS.includes(w.replace(/_cs$/, ""))) {
          next();
          if (base === "in" || base === "in~") return { kind: "in", neg: w.startsWith("!"), ci: base === "in~", l, list: parseInList(), pos: t.pos };
          if (base === "between") { expectOp("(", "between needs a range: between (a .. b)"); const a = parseAdd(); expectOp("..", "Separate the range ends with .."); const b = parseAdd(); expectOp(")"); return { kind: "between", l, a, b }; }
          if (base === "matches") { if (!isId("regex")) throw new KQLError('Write: matches regex "pattern"', peek().pos); next(); return { kind: "regex", l, r: parseAdd() }; }
          return { kind: "strop", o: w, l, r: parseAdd(), pos: t.pos };
        }
      }
      return l;
    }
    function parseInList() {
      expectOp("(", 'in needs a list in brackets: in ("a", "b") or a subquery: in (Table | project Column)');
      if (peek().t === "id" && Object.keys(tables).some((k) => k === peek().v) && (toks[p + 1].v === "|" || toks[p + 1].v === ")")) {
        const sub = parseQuery(true); expectOp(")"); return { sub };
      }
      const items = [parseAdd()]; while (isOp(",")) { next(); items.push(parseAdd()); } expectOp(")", "Close the list with )");
      return { items };
    }
    function parseAdd() { let l = parseMul(); while (isOp("+") || isOp("-")) { const o = next().v; l = { kind: "bin", o, l, r: parseMul() }; } return l; }
    function parseMul() { let l = parseUnary(); while (isOp("*") || isOp("/")) { const o = next().v; l = { kind: "bin", o, l, r: parseUnary() }; } return l; }
    function parseUnary() { if (isOp("-")) { next(); return { kind: "neg", e: parseUnary() }; } return parsePrimary(); }
    function parsePrimary() {
      const t = peek();
      if (t.t === "str" || t.t === "num" || t.t === "ts" || t.t === "lit") { next(); return { kind: "lit", v: t.v }; }
      if (t.t === "op" && t.v === "(") { next(); const e = parseExpr(); expectOp(")", "Close the bracket with )"); return e; }
      if (t.t === "id") {
        next(); const lw = t.v.toLowerCase();
        if (lw === "true" || lw === "false") return { kind: "lit", v: lw === "true" };
        if (isOp("(")) {
          next(); const args = [];
          if (!isOp(")")) { args.push(parseExpr()); while (isOp(",")) { next(); args.push(parseExpr()); } }
          expectOp(")", `Close ${t.v}( with )`);
          const fn = lw;
          if (!FUNCS[fn] && !AGGS[fn]) throw new KQLError(`Unknown function ${t.v}(). Supported: ${Object.keys(FUNCS).concat(Object.keys(AGGS)).sort().join(", ")}.`, t.pos);
          return { kind: "call", fn, args, pos: t.pos };
        }
        let e = { kind: "col", col: t.v, pos: t.pos };
        while (isOp("[")) { next(); const idx = parseExpr(); expectOp("]"); e = { kind: "index", e, idx }; }
        return e;
      }
      throw new KQLError(t.t === "eof" ? "The query stops in the middle of an expression." : `Unexpected "${t.v}".`, t.pos);
    }
    return parseQuery(false);
  }
  function defaultName(e) { return e.kind === "call" ? `${e.fn}_` : "Column1"; }
  function aggName(e) {
    const a = e.args[0] && e.args[0].kind === "col" ? e.args[0].col : "";
    return { count: "count_", countif: "countif_", dcount: `dcount_${a}`, sum: `sum_${a}`, avg: `avg_${a}`, min: `min_${a}`, max: `max_${a}`, make_set: `set_${a}`, make_list: `list_${a}` }[e.fn];
  }

  // ------------------------------------------------------------ values and functions
  const isNull = (v) => v === null || v === undefined || (typeof v === "number" && Number.isNaN(v));
  const str = (v) => isNull(v) ? "" : (v instanceof DT || v instanceof TS) ? v.toString() : Array.isArray(v) ? JSON.stringify(v) : String(v);
  const tok = (s) => s.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  function typeName(v) { return isNull(v) ? "null" : v instanceof DT ? "datetime" : v instanceof TS ? "timespan" : Array.isArray(v) ? "dynamic" : typeof v === "number" ? "number" : typeof v === "boolean" ? "bool" : "string"; }
  function cmp(a, b) {
    if (isNull(a) || isNull(b)) return isNull(a) && isNull(b) ? 0 : isNull(a) ? -1 : 1;
    if (a instanceof DT || a instanceof TS) a = a.ms; if (b instanceof DT || b instanceof TS) b = b.ms;
    if (typeof a === "number" && typeof b === "number") return a - b;
    return String(a) < String(b) ? -1 : String(a) > String(b) ? 1 : 0;
  }
  function checkComparable(a, b, node) {
    const ta = typeName(a), tb = typeName(b);
    if (ta === "null" || tb === "null" || ta === tb) return;
    if ((ta === "string" && tb === "number") || (ta === "number" && tb === "string")) {
      const colSide = node.l.kind === "col" ? node.l.col : node.r.kind === "col" ? node.r.col : null;
      throw new KQLError(`Cannot compare a string with a number${colSide ? ` (${colSide} holds text)` : ""}. Put the value in quotes, for example ${colSide || "Column"} == "0".`, node.pos);
    }
    if ((ta === "string" && tb === "datetime") || (ta === "datetime" && tb === "string")) throw new KQLError("Cannot compare a datetime with text. Use datetime(2026-11-16T09:05:00Z) or ago(1d).", node.pos);
  }
  function ipToInt(ip) { const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(String(ip)); if (!m) return null; const o = m.slice(1).map(Number); if (o.some((x) => x > 255)) return null; return ((o[0] << 24) >>> 0) + (o[1] << 16) + (o[2] << 8) + o[3]; }
  function inRange(ip, cidr) { const [net, bits = "32"] = String(cidr).split("/"); const a = ipToInt(ip), n = ipToInt(net), b = parseInt(bits, 10); if (a === null || n === null || !(b >= 0 && b <= 32)) return null; const mask = b === 0 ? 0 : (0xffffffff << (32 - b)) >>> 0; return ((a & mask) >>> 0) === ((n & mask) >>> 0); }
  function b64(s) { try { const bin = atob(String(s).trim()); const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0)); return new TextDecoder("utf-8").decode(bytes); } catch (e) { return null; } }

  const FUNCS = {
    tolower: (a) => str(a).toLowerCase(), toupper: (a) => str(a).toUpperCase(), strlen: (a) => str(a).length,
    substring: (s, st, len) => len === undefined ? str(s).slice(st) : str(s).substr(st, len),
    strcat: (...xs) => xs.map(str).join(""), tostring: (a) => str(a),
    toint: (a) => { const n = parseInt(str(a), 10); return Number.isNaN(n) ? null : n; }, tolong: (a) => FUNCS.toint(a),
    todouble: (a) => { const n = parseFloat(str(a)); return Number.isNaN(n) ? null : n; }, toreal: (a) => FUNCS.todouble(a),
    todatetime: (a) => a instanceof DT ? a : (Number.isNaN(Date.parse(str(a))) ? null : new DT(Date.parse(str(a)))),
    isempty: (a) => isNull(a) || str(a) === "", isnotempty: (a) => !(isNull(a) || str(a) === ""), isnull: (a) => isNull(a), isnotnull: (a) => !isNull(a),
    iff: (c, a, b) => c ? a : b, iif: (c, a, b) => c ? a : b, not: (a) => !a,
    bin: (v, size) => {
      if (v instanceof DT && size instanceof TS) return new DT(Math.floor(v.ms / size.ms) * size.ms);
      if (typeof v === "number" && typeof size === "number") return Math.floor(v / size) * size;
      throw new KQLError("bin() takes a datetime and a timespan, like bin(TimeGenerated, 1h), or two numbers.");
    },
    startofday: (v) => v instanceof DT ? new DT(Math.floor(v.ms / 864e5) * 864e5) : null,
    hourofday: (v) => v instanceof DT ? new Date(v.ms).getUTCHours() : null,
    dayofweek: (v) => v instanceof DT ? new TS(new Date(v.ms).getUTCDay() * 864e5) : null,
    ago: (t) => { if (!(t instanceof TS)) throw new KQLError("ago() takes a timespan, like ago(1d)."); return new DT(Engine.now.ms - t.ms); },
    now: () => Engine.now,
    datetime_diff: (part, a, b) => {
      if (!(a instanceof DT) || !(b instanceof DT)) return null;
      const div = { second: 1e3, minute: 6e4, hour: 36e5, day: 864e5 }[str(part).toLowerCase()];
      if (!div) throw new KQLError('datetime_diff takes "second", "minute", "hour" or "day" first.');
      return Math.trunc((a.ms - b.ms) / div);
    },
    array_length: (a) => Array.isArray(a) ? a.length : null,
    split: (s, d) => str(s).split(str(d)),
    extract: (re, group, text) => { const m = new RegExp(str(re)).exec(str(text)); return m ? (m[group] ?? null) : null; },
    base64_decode_tostring: (s) => b64(s),
    ipv4_is_private: (ip) => { const n = ipToInt(ip); if (n === null) return null; return ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"].some((c) => inRange(ip, c)); },
    ipv4_is_in_range: (ip, cidr) => inRange(ip, cidr),
  };
  const AGGS = { count: 1, countif: 1, dcount: 1, sum: 1, avg: 1, min: 1, max: 1, make_set: 1, make_list: 1 };

  // ------------------------------------------------------------ evaluation
  function evalE(e, row, ctx) {
    switch (e.kind) {
      case "lit": return e.v;
      case "col": {
        if (!(e.col in row)) {
          const cols = Object.keys(row);
          const near = cols.find((c) => c.toLowerCase() === e.col.toLowerCase());
          throw new KQLError(near ? `Column names are case-sensitive: write ${near}, not ${e.col}.` : `There is no column "${e.col}" at this step. Columns here: ${cols.join(", ")}.`, e.pos);
        }
        return row[e.col];
      }
      case "index": { const base = evalE(e.e, row, ctx), i = evalE(e.idx, row, ctx); return Array.isArray(base) ? (base[i] ?? null) : null; }
      case "neg": { const v = evalE(e.e, row, ctx); return v instanceof TS ? new TS(-v.ms) : -v; }
      case "bin": {
        if (e.o === "and") return !!evalE(e.l, row, ctx) && !!evalE(e.r, row, ctx);
        if (e.o === "or") return !!evalE(e.l, row, ctx) || !!evalE(e.r, row, ctx);
        const a = evalE(e.l, row, ctx), b = evalE(e.r, row, ctx);
        switch (e.o) {
          case "==": checkComparable(a, b, e); return cmp(a, b) === 0 && !isNull(a);
          case "!=": checkComparable(a, b, e); return cmp(a, b) !== 0;
          case "=~": return str(a).toLowerCase() === str(b).toLowerCase();
          case "!~": return str(a).toLowerCase() !== str(b).toLowerCase();
          case "<": checkComparable(a, b, e); return cmp(a, b) < 0; case "<=": checkComparable(a, b, e); return cmp(a, b) <= 0;
          case ">": checkComparable(a, b, e); return cmp(a, b) > 0; case ">=": checkComparable(a, b, e); return cmp(a, b) >= 0;
          case "+": if (a instanceof DT && b instanceof TS) return new DT(a.ms + b.ms); if (a instanceof TS && b instanceof TS) return new TS(a.ms + b.ms); if (typeof a === "number" && typeof b === "number") return a + b; throw new KQLError("+ adds numbers, or a timespan to a datetime. Use strcat() to join text.");
          case "-": if (a instanceof DT && b instanceof TS) return new DT(a.ms - b.ms); if (a instanceof DT && b instanceof DT) return new TS(a.ms - b.ms); if (a instanceof TS && b instanceof TS) return new TS(a.ms - b.ms); if (typeof a === "number" && typeof b === "number") return a - b; throw new KQLError("- subtracts numbers, datetimes or timespans.");
          case "*": return Number(a) * Number(b);
          case "/": if (a instanceof TS && b instanceof TS) return a.ms / b.ms; return Number(a) / Number(b);
        }
        break;
      }
      case "strop": {
        const a = evalE(e.l, row, ctx), b = str(evalE(e.r, row, ctx)); const o = e.o.replace(/^!/, ""), neg = e.o.startsWith("!");
        const cs = /_cs$/.test(o), base = o.replace(/_cs$/, "");
        const hay = Array.isArray(a) ? a.map(str) : [str(a)];
        const f = (s) => {
          const x = cs ? s : s.toLowerCase(), y = cs ? b : b.toLowerCase();
          if (base === "contains") return x.includes(y);
          if (base === "startswith") return x.startsWith(y);
          if (base === "endswith") return x.endsWith(y);
          if (base === "has") { const want = tok(y); if (!want.length) return false; const words = tok(x); for (let i = 0; i + want.length <= words.length; i++) if (want.every((w, j) => words[i + j] === w)) return true; return false; }
          return false;
        };
        const r = hay.some(f); return neg ? !r : r;
      }
      case "in": {
        const v = evalE(e.l, row, ctx);
        let set;
        if (e.list.sub) { set = ctx.subCache.get(e.list) || subValues(e.list.sub, ctx); ctx.subCache.set(e.list, set); }
        else set = e.list.items.map((x) => evalE(x, row, ctx));
        const hit = set.some((x) => e.ci ? str(x).toLowerCase() === str(v).toLowerCase() : (typeof x === typeof v ? cmp(x, v) === 0 : str(x) === str(v)));
        return e.neg ? !hit : hit;
      }
      case "between": { const v = evalE(e.l, row, ctx), a = evalE(e.a, row, ctx), b = evalE(e.b, row, ctx); return cmp(v, a) >= 0 && cmp(v, b) <= 0; }
      case "regex": { try { return new RegExp(str(evalE(e.r, row, ctx))).test(str(evalE(e.l, row, ctx))); } catch (x) { throw new KQLError("That regular expression is not valid."); } }
      case "call": {
        if (AGGS[e.fn]) throw new KQLError(`${e.fn}() is an aggregation: use it inside summarize, for example | summarize ${e.fn}(...) by Column.`, e.pos);
        const args = e.args.map((a) => evalE(a, row, ctx));
        try { return FUNCS[e.fn](...args); } catch (x) { if (x instanceof KQLError) { x.pos = x.pos ?? e.pos; throw x; } throw new KQLError(`${e.fn}() failed: ${x.message}`, e.pos); }
      }
    }
    throw new KQLError("Could not evaluate this expression.");
  }
  function subValues(q, ctx) {
    const r = execute(q, ctx);
    if (!r.columns.length) return [];
    return r.rows.map((row) => row[r.columns[0]]);
  }
  function aggregate(agg, rows, ctx) {
    const e = agg.e, arg = (row, i = 0) => evalE(e.args[i], row, ctx);
    switch (e.fn) {
      case "count": return rows.length;
      case "countif": return rows.filter((r) => arg(r)).length;
      case "dcount": return new Set(rows.map((r) => str(arg(r)))).size;
      case "sum": return rows.reduce((s, r) => s + (Number(arg(r)) || 0), 0);
      case "avg": { const xs = rows.map((r) => arg(r)).filter((x) => !isNull(x)); if (!xs.length) return null; if (xs[0] instanceof TS) return new TS(xs.reduce((s, x) => s + x.ms, 0) / xs.length); return xs.reduce((s, x) => s + Number(x), 0) / xs.length; }
      case "min": return rows.map((r) => arg(r)).filter((x) => !isNull(x)).reduce((m, x) => (m === null || cmp(x, m) < 0 ? x : m), null);
      case "max": return rows.map((r) => arg(r)).filter((x) => !isNull(x)).reduce((m, x) => (m === null || cmp(x, m) > 0 ? x : m), null);
      case "make_set": { const seen = new Map(); rows.forEach((r) => { const v = arg(r); if (!isNull(v)) seen.set(str(v), v); }); return [...seen.values()].map(str).slice(0, e.args[1] ? evalE(e.args[1], {}, ctx) : 1e9); }
      case "make_list": return rows.map((r) => str(arg(r))).slice(0, e.args[1] ? evalE(e.args[1], {}, ctx) : 1e9);
    }
  }

  function execute(q, ctx) {
    let cols = ctx.columns[q.table].slice();
    let rows = ctx.tables[q.table];
    const stages = [{ label: q.table, rows: rows.length }];
    for (const op of q.ops) {
      try {
        switch (op.op) {
          case "where": rows = rows.filter((r) => { const v = evalE(op.e, r, ctx); if (typeof v !== "boolean") throw new KQLError("where needs a true/false condition, for example: where Column == \"value\".", op.pos); return v; }); break;
          case "project": rows = rows.map((r) => { const o = {}; op.items.forEach((it) => { o[it.name] = evalE(it.e, r, ctx); }); return o; }); cols = op.items.map((it) => it.name); break;
          case "extend": rows = rows.map((r) => { const o = { ...r }; op.items.forEach((it) => { o[it.name] = evalE(it.e, o, ctx); }); return o; }); op.items.forEach((it) => { if (!cols.includes(it.name)) cols.push(it.name); }); break;
          case "away": op.cols.forEach((c) => { if (!cols.includes(c)) throw new KQLError(`There is no column "${c}" to remove.`, op.pos); }); cols = cols.filter((c) => !op.cols.includes(c)); rows = rows.map((r) => { const o = { ...r }; op.cols.forEach((c) => delete o[c]); return o; }); break;
          case "rename": rows = rows.map((r) => { const o = {}; cols.forEach((c) => { const it = op.items.find((x) => x.from === c); o[it ? it.name : c] = r[c]; }); return o; }); cols = cols.map((c) => { const it = op.items.find((x) => x.from === c); return it ? it.name : c; }); break;
          case "summarize": {
            const groups = new Map();
            rows.forEach((r) => {
              const keyVals = op.by.map((b) => evalE(b.e, r, ctx));
              const k = keyVals.map(str).join("\u0001");
              if (!groups.has(k)) groups.set(k, { keyVals, rows: [] });
              groups.get(k).rows.push(r);
            });
            if (!op.by.length && !groups.size) groups.set("", { keyVals: [], rows: [] });
            const byNames = op.by.map((b) => b.e.kind === "call" && b.e.fn === "bin" && b.e.args[0].kind === "col" && b.name === "bin_" ? b.e.args[0].col : b.name);
            rows = [...groups.values()].map((g) => { const o = {}; byNames.forEach((n, i) => { o[n] = g.keyVals[i]; }); op.aggs.forEach((a) => { o[a.name] = aggregate(a, g.rows, ctx); }); return o; });
            cols = byNames.concat(op.aggs.map((a) => a.name));
            break;
          }
          case "order": rows = rows.slice().sort((a, b) => { for (const k of op.keys) { const c = cmp(evalE(k.e, a, ctx), evalE(k.e, b, ctx)); if (c) return k.dir === "asc" ? c : -c; } return 0; }); break;
          case "take": rows = rows.slice(0, op.n); break;
          case "top": { const k = op.keys[0]; rows = rows.slice().sort((a, b) => { const c = cmp(evalE(k.e, a, ctx), evalE(k.e, b, ctx)); return k.dir === "asc" ? c : -c; }).slice(0, op.n); break; }
          case "distinct": { const seen = new Set(); rows = rows.filter((r) => { const k = op.cols.map((c) => { if (!(c in r)) throw new KQLError(`There is no column "${c}".`, op.pos); return str(r[c]); }).join("\u0001"); if (seen.has(k)) return false; seen.add(k); return true; }).map((r) => Object.fromEntries(op.cols.map((c) => [c, r[c]]))); cols = op.cols.slice(); break; }
          case "count": rows = [{ Count: rows.length }]; cols = ["Count"]; break;
        }
      } catch (x) { if (x instanceof KQLError && x.pos === undefined) x.pos = op.pos; throw x; }
      stages.push({ label: op.op === "away" ? "project-away" : op.op === "rename" ? "project-rename" : op.op, rows: rows.length });
    }
    return { columns: cols, rows, stages };
  }

  // ------------------------------------------------------------ public API
  const Engine = {
    now: new DT(Date.UTC(2026, 10, 21)),
    KQLError, DT, TS, str, ipToInt, inRange,
    /* tables: {Name: [rowObjects]}. Timestamp-like strings become datetimes; RowId is kept. */
    load(raw) {
      const tables = {}, columns = {}; let maxMs = 0;
      for (const [name, rows] of Object.entries(raw)) {
        const cols = rows.length ? Object.keys(rows[0]) : [];
        columns[name] = cols;
        tables[name] = rows.map((r) => {
          const o = {};
          for (const c of cols) { const v = r[c]; if (typeof v === "string" && ISO.test(v)) { const ms = Date.parse(v); o[c] = new DT(ms); if (ms > maxMs) maxMs = ms; } else o[c] = v; }
          return o;
        });
      }
      if (maxMs) this.now = new DT(Math.ceil(maxMs / 864e5) * 864e5);
      return { tables, columns };
    },
    run(src, db) {
      const t0 = performance.now();
      const q = parse(src, db.tables);
      const res = execute(q, { tables: db.tables, columns: db.columns, subCache: new Map() });
      res.ms = performance.now() - t0;
      return res;
    },
  };
  window.KQL = Engine;
})();
