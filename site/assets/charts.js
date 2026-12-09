/* Minimal SVG chart primitives for the security lab console. Written for this project; no
   chart library. Colour comes from CSS classes (c-tp, c-benign, c-esc, c-hr, c-ink, c-mark,
   c-muted) so the theme stays in app.css. Every chart gets role="img" and an aria-label summary;
   the page also offers the underlying numbers as a table. */
(function () {
  "use strict";
  const NS = "http://www.w3.org/2000/svg";
  function s(tag, attrs, ...kids) {
    const el = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs || {})) if (v !== null && v !== undefined) el.setAttribute(k, String(v));
    for (const kid of kids.flat()) if (kid !== null && kid !== undefined) el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    return el;
  }
  function svg(w, h, label) {
    return s("svg", { viewBox: `0 0 ${w} ${h}`, width: w, role: "img", "aria-label": label, class: "chart", preserveAspectRatio: "xMinYMin meet" });
  }
  const fmt = (v, d) => (v === null || v === undefined || Number.isNaN(v)) ? "n/a" : (d === "pct" ? (v === 1 ? "100%" : (v * 100).toFixed(1) + "%") : (typeof d === "number" ? Number(v).toFixed(d) : String(v)));
  const tip = (el, text) => { el.append(s("title", null, text)); return el; };

  /* Horizontal bars. rows: [{label, value, cls, sub}] ; opts: {max, fmt, width, label} */
  function bars(rows, opts = {}) {
    const W = opts.width || 560, lw = opts.labelWidth || 150, rh = 26, pad = 6, H = rows.length * rh + pad * 2;
    const max = opts.max ?? Math.max(1e-9, ...rows.map((r) => r.value || 0));
    const g = svg(W, H, opts.label || "bar chart");
    const valueText = (r) => (opts.subOnly && r.sub ? r.sub : fmt(r.value, opts.fmt) + (r.sub ? "  " + r.sub : ""));
    // reserve room on the right for the longest value label so text never runs past the chart
    const reserve = Math.min(W - lw - 40, 12 + Math.max(...rows.map((r) => valueText(r).length)) * 7);
    const span = Math.max(40, W - lw - reserve);
    rows.forEach((r, i) => {
      const y = pad + i * rh;
      const w = Math.max(r.value ? 2 : 0, (r.value || 0) / max * span);
      g.append(s("text", { x: lw - 8, y: y + rh / 2 + 4, class: "ch-label", "text-anchor": "end" }, r.label));
      g.append(tip(s("rect", { x: lw, y: y + 5, width: w, height: rh - 10, class: "ch-bar " + (r.cls || "c-ink"), rx: 1 }),
        `${r.label}: ${fmt(r.value, opts.fmt)}${r.sub ? " (" + r.sub + ")" : ""}`));
      g.append(s("text", { x: lw + w + 6, y: y + rh / 2 + 4, class: "ch-value" }, valueText(r)));
    });
    return g;
  }

  /* Stacked horizontal bars. rows: [{label, parts:[{key, value, cls}]}], legend: [{key, label, cls}] */
  function stacked(rows, legend, opts = {}) {
    const W = opts.width || 640, lw = opts.labelWidth || 190, rh = 30, top = 26, H = top + rows.length * rh + 6;
    const g = svg(W, H, opts.label || "stacked bar chart");
    let lx = lw;
    legend.forEach((l) => {
      g.append(s("rect", { x: lx, y: 6, width: 10, height: 10, class: "ch-bar " + l.cls }));
      g.append(s("text", { x: lx + 14, y: 15, class: "ch-legend" }, l.label));
      lx += 14 + l.label.length * 6.6 + 16;
    });
    const span = W - lw - 12;
    rows.forEach((r, i) => {
      const y = top + i * rh, total = r.parts.reduce((a, p) => a + p.value, 0) || 1;
      g.append(s("text", { x: lw - 8, y: y + rh / 2 + 4, class: "ch-label", "text-anchor": "end" }, r.label));
      let x = lw;
      r.parts.forEach((p) => {
        if (!p.value) return;
        const w = p.value / total * span;
        const leg = legend.find((l) => l.key === p.key) || { label: p.key };
        g.append(tip(s("rect", { x, y: y + 5, width: Math.max(0, w - 1), height: rh - 10, class: "ch-bar " + p.cls }), `${r.label}: ${leg.label} ${p.value}`));
        if (w > 22) g.append(s("text", { x: x + w / 2, y: y + rh / 2 + 4, class: "ch-inbar", "text-anchor": "middle" }, p.value));
        x += w;
      });
    });
    return g;
  }

  /* Line chart. xs: [1,3,5,10]; series: [{name, values:[...], cls, dash}] ; opts: {ymin, ymax, xlabel} */
  function lines(xs, series, opts = {}) {
    // the right margin holds the end labels: wide enough for the longest series name (about 7px per character)
    const R = opts.right || Math.max(120, 16 + Math.max(0, ...series.map((se) => String(se.name).length)) * 7);
    const W = opts.width || 560, H = opts.height || 260, L = 44, T = 14, B = 34;
    const ymin = opts.ymin ?? 0, ymax = opts.ymax ?? 1;
    const g = svg(W, H, opts.label || "line chart");
    const X = (i) => L + (xs.length === 1 ? 0 : i / (xs.length - 1)) * (W - L - R);
    const Y = (v) => T + (1 - (v - ymin) / (ymax - ymin)) * (H - T - B);
    for (let k = 0; k <= 4; k++) {
      const v = ymin + (ymax - ymin) * k / 4;
      g.append(s("line", { x1: L, x2: W - R, y1: Y(v), y2: Y(v), class: "ch-grid" }));
      g.append(s("text", { x: L - 6, y: Y(v) + 4, class: "ch-axis", "text-anchor": "end" }, v.toFixed(2)));
    }
    xs.forEach((x, i) => g.append(s("text", { x: X(i), y: H - B + 18, class: "ch-axis", "text-anchor": "middle" }, String(x))));
    if (opts.xlabel) g.append(s("text", { x: (L + W - R) / 2, y: H - 4, class: "ch-axis", "text-anchor": "middle" }, opts.xlabel));
    /* opts.focus: names drawn in full ink with fixed end labels. Every other series is faded, and its
       name appears only while it is hovered (or its dot focused), so ten close lines stay readable. */
    const focus = opts.focus ? new Set(opts.focus) : null;
    const isFaded = (se) => !!focus && !focus.has(se.name);
    const ends = [];
    const order = focus ? series.filter(isFaded).concat(series.filter((se) => !isFaded(se))) : series;
    order.forEach((se) => {
      const faded = isFaded(se);
      const grp = s("g", { class: "ch-series" + (faded ? " faded" : "") });
      const pts = se.values.map((v, i) => [X(i), Y(v ?? ymin)]);
      const points = pts.map((p) => p.join(",")).join(" ");
      grp.append(s("polyline", { points, class: "ch-line " + (se.cls || "c-ink"), "stroke-dasharray": se.dash || null }));
      if (faded) grp.append(s("polyline", { points, class: "ch-hit" }));
      se.values.forEach((v, i) => grp.append(tip(s("circle", { cx: pts[i][0], cy: pts[i][1], r: 3.5, class: "ch-dot " + (se.cls || "c-ink") }), `${se.name} at ${xs[i]}: ${fmt(v, 3)}`)));
      const end = { y: pts[pts.length - 1][1], name: se.name, cls: se.cls };
      if (faded) grp.append(s("text", { x: W - R + 8, y: end.y + 4, class: "ch-endlabel ch-hoverlabel " + (se.cls || "") }, se.name));
      else ends.push(end);
      g.append(grp);
    });
    ends.sort((a, b) => a.y - b.y);
    let last = -Infinity;
    ends.forEach((e) => { const y = Math.max(e.y, last + 13); last = y; g.append(s("text", { x: W - R + 8, y: y + 4, class: "ch-endlabel " + (e.cls || "") }, e.name)); });
    return g;
  }

  /* Dot strip: one dot per item along a 0..max axis, one row per group, with an optional threshold. */
  function strip(groups, opts = {}) {
    // with a threshold, a band above the rows holds its label, clear of dots stacked at the top of the first row
    const W = opts.width || 620, L = 150, R = 20, rh = 46, T = opts.threshold !== undefined ? 30 : 10, H = T + groups.length * rh + 30;
    const max = opts.max ?? Math.max(1e-9, ...groups.flatMap((g) => g.items.map((i) => i.value)));
    const g = svg(W, H, opts.label || "dot strip");
    const X = (v) => L + Math.min(1, v / max) * (W - L - R);
    for (let k = 0; k <= 4; k++) {
      const v = max * k / 4;
      g.append(s("line", { x1: X(v), x2: X(v), y1: T, y2: H - 26, class: "ch-grid" }));
      g.append(s("text", { x: X(v), y: H - 10, class: "ch-axis", "text-anchor": "middle" }, v.toFixed(2)));
    }
    groups.forEach((gr, gi) => {
      const y0 = T + gi * rh + rh / 2;
      g.append(s("text", { x: L - 10, y: y0 + 4, class: "ch-label", "text-anchor": "end" }, gr.label));
      const sorted = gr.items.slice().sort((a, b) => a.value - b.value);
      const placed = [];
      sorted.forEach((it) => {
        const x = X(it.value);
        let dy = 0, tries = 0;
        while (placed.some((p) => Math.abs(p[0] - x) < 7 && Math.abs(p[1] - dy) < 7) && tries < 8) { dy = (tries % 2 ? -1 : 1) * Math.ceil((tries + 1) / 2) * 7; tries++; }
        placed.push([x, dy]);
        g.append(tip(s("circle", { cx: x, cy: y0 + dy, r: 4, class: "ch-dot " + (it.cls || gr.cls || "c-ink") }), it.title || `${fmt(it.value, 3)}`));
      });
    });
    if (opts.threshold !== undefined) {
      const x = X(opts.threshold);
      const text = opts.thresholdLabel || `threshold ${opts.threshold}`;
      const right = x + 4 + text.length * 7 > W - R; // near the right edge, set the label to the line's left
      g.append(s("line", { x1: x, x2: x, y1: T - 22, y2: H - 26, class: "ch-threshold" }));
      g.append(s("text", { x: right ? x - 4 : x + 4, y: T - 12, class: "ch-thlabel", "text-anchor": right ? "end" : "start" }, text));
    }
    return g;
  }

  /* Funnel: decreasing horizontal bars with counts and the share kept from the previous step. */
  function funnel(steps, opts = {}) {
    const W = opts.width || 620, rh = 34, H = steps.length * rh + 8, lw = 230;
    const max = Math.max(1, ...steps.map((st) => st.value || 0));
    const g = svg(W, H, opts.label || "funnel");
    const reserve = 12 + Math.max(...steps.map((st) => (String(st.value) + (st.note ? "  " + st.note : "")).length)) * 7;
    steps.forEach((st, i) => {
      const y = 4 + i * rh, w = Math.max(st.value ? 3 : 0, st.value / max * (W - lw - reserve));
      g.append(s("text", { x: lw - 10, y: y + rh / 2 + 4, class: "ch-label", "text-anchor": "end" }, st.label));
      g.append(tip(s("rect", { x: lw, y: y + 6, width: w, height: rh - 12, class: "ch-bar " + (st.cls || "c-ink") }), `${st.label}: ${st.value}`));
      g.append(s("text", { x: lw + w + 8, y: y + rh / 2 + 4, class: "ch-value" }, String(st.value) + (st.note ? "  " + st.note : "")));
    });
    return g;
  }

  /* Timeline: dots on a time axis, one row per lane. events: [{t: Date, lane, cls, title}] */
  function timeline(lanes, events, opts = {}) {
    const W = opts.width || 760, L = 170, R = 36, rh = 30, T = 8, H = T + lanes.length * rh + 34;
    const ts = events.map((e) => e.t.getTime());
    const t0 = Math.min(...ts), t1 = Math.max(...ts), span = Math.max(1, t1 - t0);
    const X = (t) => L + (t - t0) / span * (W - L - R);
    const g = svg(W, H, opts.label || "timeline");
    const days = Math.ceil(span / 864e5);
    const step = days > 20 ? 7 : days > 8 ? 2 : 1;
    for (let d = 0; d <= days; d += step) {
      const t = t0 + d * 864e5, x = X(t);
      if (t > t1) break; // never draw a tick past the data range
      g.append(s("line", { x1: x, x2: x, y1: T, y2: H - 28, class: "ch-grid" }));
      g.append(s("text", { x, y: H - 12, class: "ch-axis", "text-anchor": "middle" }, new Date(t).toISOString().slice(5, 10)));
    }
    lanes.forEach((ln, i) => {
      const y = T + i * rh + rh / 2;
      g.append(s("text", { x: L - 10, y: y + 4, class: "ch-label", "text-anchor": "end" }, ln.label));
      g.append(s("line", { x1: L, x2: W - R, y1: y, y2: y, class: "ch-lane" }));
    });
    events.forEach((e) => {
      const i = lanes.findIndex((l) => l.key === e.lane);
      if (i < 0) return;
      g.append(tip(s("circle", { cx: X(e.t.getTime()), cy: T + i * rh + rh / 2, r: e.r || 5, class: "ch-dot " + (e.cls || "c-ink") }), e.title || ""));
    });
    return g;
  }

  window.Charts = { bars, stacked, lines, strip, funnel, timeline, fmt };
})();
