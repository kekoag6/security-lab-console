/* Guide pages: click-by-click guides bundled read-only at build time from sibling projects.
   - Homelab: detection-homelab's lab guide (guide/lab-guide.json).
   - RAG walkthrough: detection-rag's hands-on walkthrough (guide/walkthrough.json), same schema.
   A guide's own status says what is done in its repo; ticks made here are kept in this browser only,
   under a separate storage key per guide. Nothing on these pages runs a command: they show what to
   click and type, where, what you should see, how to read it, and what to watch out for. */
(function () {
  "use strict";
  const ls = { get: (k, d) => { try { return JSON.parse(localStorage.getItem(k) || "null") ?? d; } catch (e) { return d; } },
    set: (k, v) => { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) { /* storage blocked */ } } };

  const GUIDES = [
    { page: "homelab", stepKey: "labStep", key: "slc-lab-done", notes: "slc-lab-notes", ev: "lab",
      get: (snap) => (snap.homelab || {}).guide, crumb: "Homelab", heading: "Detection homelab",
      defaultTitle: "Build the detection homelab", project: "detection-homelab", termKey: "homelab",
      repo: "the lab repository", skillsTitle: "Skills this lab builds", skillsHint: "Hover a skill for why employers care.",
      allDone: "Every step is done. Time to show the lab.", exercises: true },
    { page: "ragwalk", stepKey: "ragStep", key: "slc-ragwalk-done", notes: "slc-ragwalk-notes", ev: "ragwalk",
      get: (snap) => (snap.rag || {}).walkthrough, crumb: "RAG walkthrough", heading: "detection-rag walkthrough",
      defaultTitle: "detection-rag: a hands-on walkthrough", project: "detection-rag", termKey: "rag",
      repo: "the detection-rag repository", skillsTitle: "Skills this walkthrough builds", skillsHint: "Hover a skill for why it matters.",
      allDone: "Every step is done. You have run, read, changed and broken the system.", exercises: false },
  ];

  const makeGuide = (cfg) => function (api) {
    const { h, term, chip, state, render } = api;
    const KEY = cfg.key, NOTES = cfg.notes, HREF = "#/" + cfg.page;
    const guide = () => cfg.get(state.snap) || null;
    const steps = (g) => g.parts.flatMap((p) => p.steps.map((s) => ({ ...s, part: p })));
    const ticks = () => ls.get(KEY, {});
    const isDone = (s) => s.status === "done" || !!ticks()[s.id];
    const doneBy = (s) => (s.status === "done" ? "done in the lab" : ticks()[s.id] ? "you marked it done" : null);
    function setDone(id, on) {
      const t = ticks(); if (on) t[id] = new Date().toISOString(); else delete t[id]; ls.set(KEY, t);
      if (on) api.logEvent(cfg.ev + ":" + id);
    }
    const nextStep = (g) => steps(g).find((s) => !isDone(s)) || null;
    const placeChip = (g, w) => { const p = (g.places || {})[w]; return h("span", { class: "where", title: p ? p.what : w }, p ? p.name : w); };
    const ownerChip = (g) => h("span", { class: "owner-only", title: (g.legend || {}).owner_only || "Owner only" }, "Owner only");
    const statusChip = (s) => isDone(s) ? chip("ok", s.status === "done" ? "done" : "done (you)") : s.status === "current" ? chip("accent", "current") : chip("neutral", "to do");

    function copyBtn(text) {
      return h("button", { type: "button", class: "btn small", onclick: (e) => {
        const b = e.currentTarget; const ok = () => { b.textContent = "Copied"; setTimeout(() => { b.textContent = "Copy"; }, 1400); };
        const fallback = () => { const pre = b.closest(".cmdbox")?.querySelector("pre"); if (pre) { const r = document.createRange(); r.selectNodeContents(pre); const sel = getSelection(); sel.removeAllRanges(); sel.addRange(r); b.textContent = "Selected: press Cmd+C"; } };
        if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(text).then(ok, fallback); else fallback(); } }, "Copy");
    }

    function skillTracker(g) {
      const all = steps(g);
      return h("section", { class: "panel card" }, h("h3", null, cfg.skillsTitle),
        h("p", { class: "faint" }, "Each bar counts the finished steps that exercise the skill. " + cfg.skillsHint),
        h("ul", { class: "skillbars" }, Object.entries(g.skills || {}).map(([k, sk]) => {
          const uses = all.filter((s) => s.skills.includes(k)); const done = uses.filter(isDone).length;
          return h("li", null, h("span", { class: "sk-name", title: sk.why }, sk.name),
            h("span", { class: "sk-bar", "aria-hidden": "true" }, h("span", { class: "sk-fill", "data-w": String(uses.length ? Math.round(100 * done / uses.length) : 0) })),
            h("span", { class: "sk-n faint" }, `${done}/${uses.length}`));
        })));
    }
    // Width from data-w without inline style attributes (the CSP forbids them): set via CSSOM after render.
    const sizeBars = () => setTimeout(() => document.querySelectorAll(".sk-fill[data-w]").forEach((el) => { el.style.width = el.dataset.w + "%"; }), 0);

    function renderIndex(g) {
      const all = steps(g); const done = all.filter(isDone).length; const nx = nextStep(g);
      const ex = cfg.exercises ? ((state.snap.homelab || {}).exercises || []) : [];
      sizeBars();
      return h("div", { class: "page" },
        h("div", { class: "pagehead" }, h("div", null, h("h1", null, g.title || cfg.defaultTitle),
          h("p", null, g.intro),
          h("p", { class: "faint" }, "From the ", term(cfg.termKey, cfg.project), " project's step-by-step guide",
            g.updated ? `, updated ${g.updated}` : "", `. Steps marked done in ${cfg.repo} count automatically; ticks you add here stay in this browser.`))),
        h("p", { class: "warnbox" }, h("b", null, "Before you follow a step: "), g.caveat),
        h("div", { class: "lab-top" },
          h("section", { class: "panel card" },
            h("h3", null, `${done} of ${all.length} steps done`),
            h("div", { class: "lab-parts-bar", role: "img", "aria-label": `${done} of ${all.length} steps done` },
              g.parts.map((p) => { const n = p.steps.filter(isDone).length;
                return h("a", { href: HREF + "/" + (p.steps.find((s) => !isDone(s)) || p.steps[0]).id, class: "lpb" + (n === p.steps.length ? " full" : n ? " some" : ""), title: `${p.title}: ${n}/${p.steps.length}` }, p.id.toUpperCase()); })),
            nx ? h("p", null, h("a", { class: "btn primary", href: HREF + "/" + nx.id }, "Continue: " + nx.title), " ", h("span", { class: "faint" }, nx.part.title)) : h("p", { class: "okbox" }, cfg.allDone),
            h("h3", { class: "mt" }, "How to read a step"),
            h("ul", { class: "legend-list" }, Object.entries(g.legend || {}).map(([k, v]) => {
              const label = k === "owner_only" ? "Owner only" : k[0].toUpperCase() + k.slice(1);
              const text = String(v).replace(new RegExp("^" + label + ":\\s*", "i"), "");
              return h("li", null, h("b", null, label), ": ", text); }))),
          skillTracker(g)),
        g.parts.map((p) => h("section", { class: "section" },
          h("header", null, h("h2", null, `${p.id.toUpperCase()}. ${p.title}`), h("p", { class: "faint" }, p.goal)),
          h("ol", { class: "lab-steps" }, p.steps.map((s) => h("li", null,
            h("a", { href: HREF + "/" + s.id, class: "panel lab-row" + (isDone(s) ? " is-done" : "") },
              statusChip(s), h("b", null, s.title), h("span", { class: "lab-row-meta" }, placeChip(g, s.where), s.owner_only ? ownerChip(g) : null))))))),
        ex.length ? h("section", { class: "section" }, h("header", null, h("h2", null, "Exercises in the lab repository")),
          h("ul", { class: "lookfor" }, ex.map((e) => h("li", null, h("b", { class: "mono" }, e.id), " ", e.title, " ", chip("neutral", e.status))))) : null);
    }

    function renderStep(g, s) {
      const all = steps(g); const i = all.findIndex((x) => x.id === s.id); const prev = all[i - 1], next = all[i + 1];
      const lg = g.legend || {}; const notes = ls.get(NOTES, {});
      const block = (cls, label, items) => items.length ? h("section", { class: "lab-block " + cls }, h("h3", null, label), h("ul", null, items.map((x) => h("li", null, x)))) : null;
      const d = doneBy(s);
      api.logEvent(cfg.ev + "-view:" + s.id);
      return h("div", { class: "page" },
        h("p", { class: "crumbs" }, h("a", { href: HREF }, cfg.crumb), " / ", `${s.part.id.toUpperCase()}. ${s.part.title}`),
        h("div", { class: "pagehead" }, h("div", null, h("h1", null, s.title),
          h("p", { class: "lab-badges" }, h("span", { class: "faint" }, "Where: "), placeChip(g, s.where), " ", s.owner_only ? ownerChip(g) : null, " ", statusChip(s)),
          h("p", null, s.why))),
        s.owner_only ? h("p", { class: "warnbox" }, h("b", null, "Owner only. "), String(lg.owner_only || "").replace(/^owner only:\s*/i, "").replace(/^./, (c) => c.toUpperCase()), ". Do this step yourself; no assistant or script should type it for you.") : null,
        h("div", { class: "lab-grid" },
          h("div", { class: "lab-main" },
            s.do.length ? h("section", { class: "lab-block do" }, h("h3", null, "Do", h("span", { class: "faint" }, " " + (lg.do || ""))), h("ol", null, s.do.map((x) => h("li", null, x)))) : null,
            s.cmd ? h("section", { class: "lab-block cmdbox" }, h("div", { class: "blockhead" }, h("h3", null, `Type this in ${((g.places || {})[s.where] || {}).name || s.where}`), copyBtn(s.cmd.text)),
              h("pre", { class: "kqlbox", "aria-label": `${s.cmd.shell} command` }, s.cmd.text),
              h("p", { class: "faint" }, "Read it before you press Return: you should be able to say what it does.")) : null,
            block("see", "You should see", s.see),
            block("read", "How to read it", s.read),
            s.watch.length ? h("section", { class: "lab-block watch warnbox" }, h("h3", null, "Watch out"), h("ul", null, s.watch.map((x) => h("li", null, x)))) : null,
            h("section", { class: "lab-block" }, h("h3", null, "Doesn't match what you see?"),
              h("p", { class: "faint" }, "Write down what the screen shows instead. The guide gets corrected from real observations."),
              h("label", { class: "sr-only", for: "labnote" }, "Notes for this step"),
              h("textarea", { id: "labnote", rows: "3", placeholder: "What you saw (stays in this browser)",
                oninput: (e) => { const n = ls.get(NOTES, {}); if (e.target.value.trim()) n[s.id] = e.target.value; else delete n[s.id]; ls.set(NOTES, n); } }, notes[s.id] || ""))),
          h("aside", { class: "panel lab-coach", "aria-label": "Step navigator" },
            h("h3", null, `${s.part.id.toUpperCase()}. ${s.part.title}`),
            h("ol", { class: "lab-coach-steps" }, s.part.steps.map((x) => h("li", { class: (x.id === s.id ? "here " : "") + (isDone(x) ? "done" : "") },
              h("a", { href: HREF + "/" + x.id, "aria-current": x.id === s.id ? "step" : null }, isDone(x) ? "✓ " : "", x.title)))),
            h("div", { class: "lab-coach-actions" },
              s.status === "done" ? h("p", { class: "okbox" }, `Done in ${cfg.repo}.`)
                : h("button", { type: "button", class: "btn " + (d ? "" : "primary"), onclick: () => { setDone(s.id, !d); if (!d && next) location.hash = HREF + "/" + next.id; else render(); } }, d ? "Undo: not done yet" : "I did this step"),
              h("div", { class: "note-nav" },
                prev ? h("a", { class: "btn small", href: HREF + "/" + prev.id }, "Previous") : h("span", null),
                next ? h("a", { class: "btn small", href: HREF + "/" + next.id }, "Next") : h("a", { class: "btn small", href: HREF }, "All parts"))),
            s.skills.length ? [h("h3", { class: "mt" }, "Skills practised"), h("ul", { class: "lab-skills" }, s.skills.map((k) => { const sk = (g.skills || {})[k];
              return h("li", { title: sk ? sk.why : "" }, sk ? sk.name : k); }))] : null,
            s.files.length ? [h("h3", { class: "mt" }, "Files in " + cfg.project), h("ul", { class: "lab-files" }, s.files.map((f) => h("li", null, h("code", null, f))))] : null)));
    }

    function renderPage() {
      const g = guide();
      if (!g || g.error) return h("div", { class: "page" }, h("h1", null, cfg.heading),
        h("p", { class: "empty" }, g && g.error ? g.error : `This guide is not in this snapshot. Rebuild with ${cfg.project} present (python3 -m console.build).`));
      const s = state[cfg.stepKey] && steps(g).find((x) => x.id === state[cfg.stepKey]);
      return s ? renderStep(g, s) : renderIndex(g);
    }

    const out = { [cfg.page]: renderPage };
    if (cfg.page === "homelab") out.lab = { guide, steps: () => (guide() && !guide().error ? steps(guide()) : []), isDone };
    return out;
  };

  window.SLC_EXTS = (window.SLC_EXTS || []).concat(GUIDES.map(makeGuide));
})();
