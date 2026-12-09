/* Daily brief: the security podcast briefs bundled by `python3 -m console.briefs` into data/briefs.js
   (git-ignored, local only). The newest brief shows first, with links to the others (up to 14 days).

   The markdown is a small subset (#, ##, ### headings; - and 1. lists; **bold**; *italic*; --- rules;
   paragraphs) parsed here into DOM nodes built with h(), which sets text through textContent. Nothing
   from a brief is ever inserted as HTML: a tag in the file shows up as literal text. */
(function () {
  "use strict";

  // ---- inline: **bold** and *italic*, everything else literal text
  function inline(h, s) {
    const out = [];
    const re = /\*\*(.+?)\*\*|\*([^*\s](?:[^*]*[^*\s])?)\*/g;
    let last = 0, m;
    while ((m = re.exec(s))) {
      if (m.index > last) out.push(s.slice(last, m.index));
      out.push(m[1] !== undefined ? h("strong", null, inline(h, m[1])) : h("em", null, m[2]));
      last = re.lastIndex;
    }
    if (last < s.length) out.push(s.slice(last));
    return out;
  }

  // ---- blocks: returns [{type, ...}] so the page can group sections and tests can inspect the tree
  function parse(md) {
    const blocks = [];
    let para = null, list = null;
    const flush = () => { if (para) blocks.push({ type: "p", text: para.join(" ") }); para = null; list = null; };
    for (const raw of String(md).replace(/\r\n?/g, "\n").split("\n")) {
      const line = raw.replace(/\s+$/, "");
      let m;
      if (!line.trim()) { flush(); continue; }
      if ((m = /^(#{1,3})\s+(.*)$/.exec(line))) { flush(); blocks.push({ type: "h" + m[1].length, text: m[2] }); continue; }
      if (/^\s*(?:-{3,}|\*{3,}|_{3,})\s*$/.test(line)) { flush(); blocks.push({ type: "hr" }); continue; }
      if ((m = /^\s*([-*]|\d+\.)\s+(.*)$/.exec(line))) {
        const kind = /\d/.test(m[1]) ? "ol" : "ul";
        if (para) { blocks.push({ type: "p", text: para.join(" ") }); para = null; }
        if (!list || list.type !== kind) { list = { type: kind, items: [] }; blocks.push(list); }
        list.items.push(m[2]);
        continue;
      }
      if (list && /^\s+\S/.test(raw)) { list.items[list.items.length - 1] += " " + line.trim(); continue; }
      list = null;
      (para = para || []).push(line.trim());
    }
    flush();
    return blocks;
  }

  function toNodes(h, blocks) {
    return blocks.map((b) => {
      if (b.type === "hr") return h("hr");
      if (b.type === "ul" || b.type === "ol") return h(b.type, null, b.items.map((it) => h("li", null, inline(h, it))));
      if (b.type === "p") return h("p", null, inline(h, b.text));
      return h(b.type === "h1" ? "h2" : b.type === "h2" ? "h2" : "h3", null, inline(h, b.text));
    });
  }

  // Group the body into sections at each ## heading; the "Do one thing today" section becomes a callout.
  function sections(blocks) {
    const out = [{ head: null, body: [] }];
    for (const b of blocks) {
      if (b.type === "h2") out.push({ head: b, body: [] });
      else if (b.type === "hr") out.push({ head: null, body: [] });
      else out[out.length - 1].body.push(b);
    }
    return out.filter((s) => s.head || s.body.length);
  }

  window.SLC_BRIEF_MD = { parse, inline, toNodes, sections };

  window.SLC_EXTS = (window.SLC_EXTS || []).concat(function (api) {
    const { h, state, render } = api;
    const navLink = () => (typeof document !== "undefined" && document.querySelector ? document.querySelector('a[data-page="brief"]') : null);
    const data = () => window.SLC_BRIEFS || null;
    let status = window.SLC_BRIEFS ? "ok" : "loading";
    // the brief is the owner's own reading: listed in live mode only, never in the static demo
    const showNav = () => { const a = navLink(); if (a) a.hidden = !state.live || !((data() || {}).briefs || []).length; };
    if (status === "ok") showNav();
    else if (typeof document !== "undefined" && document.createElement && document.head) {
      const sc = document.createElement("script"); sc.src = "data/briefs.js";
      sc.onload = () => { status = data() ? "ok" : "missing"; showNav(); if (state.page === "brief") render(); };
      sc.onerror = () => { status = "missing"; if (state.page === "brief") render(); };
      document.head.append(sc);
    } else status = "missing";

    function renderBrief() {
      const d = data();
      if (!d) return h("div", { class: "page" }, h("h1", null, "Daily brief"),
        h("p", { class: "empty" }, status === "loading" ? "Loading" : "No briefs in this copy of the console. Add briefs/YYYY-MM-DD.md and run python3 -m console.briefs."));
      const all = d.briefs || [];
      if (!all.length) return h("div", { class: "page" }, h("h1", null, "Daily brief"),
        h("p", { class: "empty" }, "No briefs yet. Add briefs/YYYY-MM-DD.md and run python3 -m console.briefs."));
      const cur = (state.briefDate && all.find((b) => b.date === state.briefDate)) || all[0];
      const fmt = (iso) => new Date(iso + "T12:00:00").toLocaleDateString(undefined, { weekday: "short", month: "short", day: "numeric" });
      const picker = h("nav", { class: "brief-days", "aria-label": "Briefs by day" },
        all.map((b, i) => h("a", { href: "#/brief/" + b.date, class: "filter" + (b.date === cur.date ? " on" : "") + (b.error ? " brief-missing" : ""),
          "aria-current": b.date === cur.date ? "page" : null, title: b.error ? "Left out of this build" : b.title }, i === 0 ? "Latest: " + fmt(b.date) : fmt(b.date))));
      if (cur.error) return h("div", { class: "page" }, h("h1", null, "Daily brief"), picker, h("p", { class: "warnbox" }, cur.error));
      const blocks = parse(cur.markdown);
      const body = blocks[0] && blocks[0].type === "h1" ? blocks.slice(1) : blocks;
      return h("div", { class: "page dbrief" },
        h("div", { class: "pagehead" }, h("div", null, h("h1", null, inline(h, cur.title)),
          h("p", { class: "faint" }, cur.date === all[0].date ? "Today's brief. " : "", "Local only: briefs are not part of the published console."))),
        picker,
        sections(body).map((s) => {
          const callout = s.head && /^do one thing/i.test(s.head.text);
          return h("section", { class: callout ? "panel card brief-do" : "brief-section" },
            s.head ? h("h2", null, inline(h, s.head.text)) : null, toNodes(h, s.body));
        }));
    }

    return { brief: renderBrief };
  });
})();
