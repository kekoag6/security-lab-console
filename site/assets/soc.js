/* SOC pages: Hunt (KQL console + exercises), Cases (incident response), Toolbox, Network.
   Registered with app.js through window.SLC_EXT(api). Original code and text for this console.
   Everything runs in the browser over the bundled synthetic tables; nothing is executed on a server. */
(function () {
  "use strict";
  /* Evidence preservation: the full rows behind the timeline's row IDs, saved as one JSON file whose
     SHA-256 goes into the case. Pure function, so the tests can rebuild the file byte for byte. */
  function evidenceBundle(c, datasets, exportedAt) {
    const ids = [...new Set((c.timeline || []).map((e) => e.rowId).filter(Boolean))].sort();
    const rows = [], missing = [];
    for (const rid of ids) {
      let found = null;
      for (const [ds, tables] of Object.entries(datasets || {})) { for (const [table, rs] of Object.entries(tables)) { const r = rs.find((x) => x.RowId === rid); if (r) { found = { dataset: ds, table, row: r }; break; } } if (found) break; }
      if (found) rows.push(found); else missing.push(rid);
    }
    const text = JSON.stringify({ case: c.id, title: c.title, exported_at: exportedAt, note: "Synthetic lab data from security-lab-console. Rows are copied whole from the bundled tables.", row_ids: ids, missing, rows }, null, 2) + "\n";
    return { ids, rows, missing, text };
  }
  window.SLC_EVIDENCE = { evidenceBundle };

  window.SLC_EXT = function (api) {
    const { h, term, info, chip, card, dataTable, state, render, loadTables, C } = api;
    const ev = (n) => (api.logEvent || (() => {}))(n);
    const K = window.KQL;
    const LS = {
      get(k, d) { try { const v = JSON.parse(localStorage.getItem(k)); return v === null ? d : v; } catch (e) { return d; } },
      set(k, v) { localStorage.setItem(k, JSON.stringify(v)); },
    };
    const download = (name, text, type) => {
      const a = document.createElement("a");
      a.href = URL.createObjectURL(new Blob([text], { type: type || "text/plain" }));
      a.download = name; document.body.append(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);
    };
    const needTables = (title) => {
      loadTables().then(() => render()).catch(() => {});
      return h("div", { class: "page" }, h("h1", null, title), h("div", { class: "skeleton" }, h("span"), h("span"), h("span")),
        h("p", { class: "faint" }, "Loading the lab's synthetic log tables..."));
    };
    const dbCache = {};
    const db = (ds) => dbCache[ds] || (dbCache[ds] = K.load(window.LAB_TABLES.datasets[ds]));

    // ============================================================ HUNT
    const HS = { ds: "data", query: localStorage.getItem("slc-hunt-query") || "SigninLogs\n| take 10", result: null, error: null, hints: 0, solved: null, open: {} };
    function huntRun() {
      localStorage.setItem("slc-hunt-query", HS.query);
      try { HS.result = K.run(HS.query, db(HS.ds)); HS.error = null; ev("hunt:ran"); }
      catch (e) { HS.result = null; HS.error = e instanceof K.KQLError ? e : new K.KQLError("Unexpected problem: " + e.message, 0); }
      const ex = currentExercise();
      if (ex && HS.result && HS.ds === exDs(ex)) {
        const cells = new Set(HS.result.rows.flatMap((r) => HS.result.columns.flatMap((c) => Array.isArray(r[c]) ? r[c].map(String) : [K.str(r[c])])));
        const ok = ex.expect.every((e) => cells.has(e)) && HS.result.rows.length <= ex.maxRows && HS.result.rows.length > 0;
        HS.solved = ok ? ex.id : null;
        if (ok) { const done = new Set(LS.get("slc-hunt-done", [])); done.add(ex.id); LS.set("slc-hunt-done", [...done]); ev("hunt:" + ex.id); }
      }
      render();
    }
    function currentExercise() { return (window.HUNTS || []).find((x) => x.id === state.huntId) || null; }
    // Each exercise names the data set its answer lives in ("data" unless it says otherwise).
    const exDs = (ex) => (ex && ex.ds) || "data";

    function renderHunt() {
      if (!window.LAB_TABLES) return needTables("Hunt");
      const ex = currentExercise();
      if (ex && HS.exFor !== ex.id) { HS.exFor = ex.id; if (window.LAB_TABLES.datasets[exDs(ex)]) HS.ds = exDs(ex); }
      if (!window.LAB_TABLES.datasets[HS.ds]) HS.ds = "data";
      const D = db(HS.ds);
      const done = new Set(LS.get("slc-hunt-done", []));
      const editor = h("textarea", { class: "kql-editor", spellcheck: "false", autocapitalize: "off", autocomplete: "off", "aria-label": "KQL query", rows: "8",
        oninput: (e) => { HS.query = e.target.value; },
        onkeydown: (e) => {
          if ((e.metaKey || e.ctrlKey) && e.key === "Enter") { e.preventDefault(); HS.query = e.target.value; huntRun(); }
          if (e.key === "Tab" && !e.shiftKey) { e.preventDefault(); const t = e.target, s = t.selectionStart; t.value = t.value.slice(0, s) + "  " + t.value.slice(t.selectionEnd); t.selectionStart = t.selectionEnd = s + 2; HS.query = t.value; }
        } }, HS.query);
      const insert = (txt) => { const t = document.querySelector(".kql-editor"); if (!t) return; const s = t.selectionStart; t.value = t.value.slice(0, s) + txt + t.value.slice(t.selectionEnd); t.focus(); t.selectionStart = t.selectionEnd = s + txt.length; HS.query = t.value; };
      const saved = LS.get("slc-queries", []);

      const schema = h("aside", { class: "panel schema", "aria-label": "Tables" },
        h("div", { class: "blockhead" }, h("h3", null, "Tables ", info("log")), h("p", null, "Click a name to insert it.")),
        h("label", { class: "field sch-ds" }, "Data set", h("select", { onchange: (e) => { HS.ds = e.target.value; render(); } },
          Object.keys(window.LAB_TABLES.datasets).map((d) => h("option", { value: d, selected: d === HS.ds }, d)))),
        h("ul", { class: "sch" }, Object.keys(D.tables).sort().map((t) => h("li", null,
          h("details", { open: HS.open[t] || null, ontoggle: (e) => { HS.open[t] = e.target.open; } },
            h("summary", null, h("button", { type: "button", class: "linkbtn mono", onclick: (e) => { e.preventDefault(); insert(t); } }, t), h("span", { class: "faint" }, ` ${D.tables[t].length}`)),
            h("ul", { class: "cols" }, D.columns[t].map((c) => { const sample = D.tables[t][0] ? K.str(D.tables[t][0][c]) : "";
              return h("li", null, h("button", { type: "button", class: "linkbtn mono", onclick: () => insert(c), title: "e.g. " + sample.slice(0, 80) }, c), h("span", { class: "faint" }, " " + sample.slice(0, 28))); })))))),
        h("p", { class: "faint sch-note" }, "Lab clock: ", K.now.toString(), ". ago() and now() count from here. ", info("utc")));

      const exPanel = ex ? h("section", { class: "panel exercise" + (HS.solved === ex.id ? " solved" : "") },
        h("div", { class: "blockhead" }, h("h3", null, "Exercise: ", ex.title), h("button", { type: "button", class: "linkbtn", onclick: () => { state.huntId = null; location.hash = "#/hunt"; } }, "Close")),
        h("div", { class: "ex-body" },
          h("p", { class: "ex-goal" }, ex.goal),
          h("p", { class: "faint" }, "Ideas: ", ex.terms.map((t) => [term(t), " "])),
          HS.ds !== exDs(ex) ? h("p", { class: "warnbox" }, `This exercise is checked against the "${exDs(ex)}" set. Switch the data set to it to check your answer.`) : null,
          ex.ds ? h("p", { class: "faint" }, "Data set: ", h("span", { class: "mono" }, ex.ds), ". ", (window.SLC_CLOUD && ex.ds === window.SLC_CLOUD.name) ? window.SLC_CLOUD.notice : "") : null,
          ex.hints.slice(0, HS.hints).map((t, i) => h("p", { class: "hint" }, h("b", null, `Hint ${i + 1}: `), t)),
          h("div", { class: "seg" },
            HS.hints < ex.hints.length ? h("button", { type: "button", class: "filter", onclick: () => { HS.hints++; render(); } }, "Show a hint") : null,
            h("button", { type: "button", class: "filter", onclick: () => { HS.query = ex.solution; render(); } }, "Load the solution")),
          HS.solved === ex.id ? h("div", { class: "okbox" }, h("b", null, "Solved. "), ex.learn) : (HS.result ? h("p", { class: "faint" }, "Not yet: the answer is not in this result (or there are too many rows). Keep going.") : null))) : null;

      const examples = h("select", { "aria-label": "Example queries", onchange: (e) => { if (e.target.value !== "") { HS.query = window.HUNT_EXAMPLES[+e.target.value][1]; render(); } } },
        h("option", { value: "" }, "Example queries..."), window.HUNT_EXAMPLES.map(([n], i) => h("option", { value: String(i) }, n)));
      const ed = h("section", { class: "panel editor" },
        h("div", { class: "ed-top" }, h("span", { class: "mono b" }, "Query"), h("span", { class: "faint" }, " ", term("kql", "KQL"), " subset, runs in your browser"), h("span", { class: "spacer" }), examples),
        editor,
        h("div", { class: "ed-bar" },
          h("button", { type: "button", class: "btn primary", onclick: () => { HS.query = document.querySelector(".kql-editor").value; huntRun(); } }, "Run"),
          h("span", { class: "faint" }, "Cmd or Ctrl + Enter"),
          h("span", { class: "spacer" }),
          h("button", { type: "button", class: "btn small", onclick: () => { const name = prompt("Name this query"); if (name) { const q = document.querySelector(".kql-editor").value; LS.set("slc-queries", [...saved.filter((x) => x.name !== name), { name, q, saved: new Date().toISOString() }]); render(); } } }, "Save"),
          saved.length ? h("button", { type: "button", class: "btn small", onclick: () => download("my-hunts.kql", saved.map((x) => `// ${x.name} (saved ${x.saved})\n${x.q}\n`).join("\n"), "text/plain") }, "Export saved") : null),
        saved.length ? h("div", { class: "saved" }, h("span", { class: "faint" }, "Saved: "), saved.map((x) => h("span", { class: "savedq" },
          h("button", { type: "button", class: "linkbtn", onclick: () => { HS.query = x.q; render(); } }, x.name),
          h("button", { type: "button", class: "x", "aria-label": `Delete ${x.name}`, onclick: () => { LS.set("slc-queries", saved.filter((y) => y.name !== x.name)); render(); } }, "×")))) : null);

      return h("div", { class: "page" },
        h("div", { class: "pagehead" }, h("div", null, h("h1", null, "Hunt"),
          h("p", null, "Query the lab's synthetic logs the way an analyst queries Microsoft Sentinel. Write ", term("kql", "KQL"), ", run it, read the result. The exercises below teach the patterns behind real detections, and every answer is checked against the data."))),
        h("div", { class: "hunt-grid" }, schema, h("div", { class: "hunt-main" }, exPanel, ed, renderResult())),
        h("section", { class: "section" },
          h("header", null, h("h2", null, `Hunting exercises (${done.size}/${window.HUNTS.length} solved)`), h("p", null, "Start at the top. Each one names the ideas it uses; hover them for the explanation.")),
          h("ol", { class: "exlist2" }, window.HUNTS.map((x) => h("li", null, h("a", { class: "panel exitem" + (done.has(x.id) ? " done" : "") + (state.huntId === x.id ? " current" : ""), href: "#/hunt/" + x.id, onclick: () => { HS.hints = 0; HS.solved = null; HS.result = null; } },
            h("span", { class: "mono faint" }, x.id), chip(x.level === "basics" ? "neutral" : "accent", x.level), x.ds ? h("span", { class: "mono faint" }, x.ds) : null, done.has(x.id) ? chip("ok", "solved") : null,
            h("b", null, x.title), h("span", { class: "faint" }, x.goal)))))),
        h("section", { class: "section" }, h("header", null, h("h2", null, "KQL in one screen")), kqlCheatSheet()));
    }

    function renderResult() {
      if (HS.error) {
        const pos = HS.error.pos ?? 0; const before = HS.query.slice(0, pos); const line = before.split("\n").length; const col = pos - before.lastIndexOf("\n") - 1;
        const srcLine = HS.query.split("\n")[line - 1] || "";
        return h("section", { class: "panel result error", role: "alert" },
          h("p", null, h("b", null, "The query did not run. "), HS.error.message),
          h("pre", { class: "caret" }, srcLine + "\n" + " ".repeat(Math.max(0, col)) + "^"),
          h("p", { class: "faint" }, `Line ${line}, column ${col + 1}.`));
      }
      const r = HS.result;
      if (!r) return h("section", { class: "panel result empty" }, h("p", { class: "faint" }, "Run a query to see results here. Start with an example, or click a table name on the left."));
      const shown = r.rows.slice(0, 200);
      return h("section", { class: "panel result" },
        h("div", { class: "pipeline", "aria-label": "Rows after each step" }, r.stages.map((s, i) => [i ? h("span", { class: "arrow" }, "→") : null, h("span", { class: "stage" }, h("span", { class: "mono" }, s.label), h("b", null, String(s.rows)))]),
          h("span", { class: "faint" }, ` ${r.ms.toFixed(1)} ms`)),
        h("p", { class: "faint" }, `${r.rows.length} row${r.rows.length === 1 ? "" : "s"}${r.rows.length > 200 ? ", showing the first 200" : ""}. `,
          r.rows.length ? h("button", { type: "button", class: "linkbtn", onclick: () => download("results.csv", [r.columns.join(","), ...r.rows.map((row) => r.columns.map((c) => `"${K.str(row[c]).replace(/"/g, '""')}"`).join(","))].join("\n"), "text/csv") }, "Download CSV") : null),
        h("div", { class: "scroll-x" }, h("table", { class: "data compact results" },
          h("thead", null, h("tr", null, r.columns.map((c) => h("th", null, c)))),
          h("tbody", null, shown.map((row) => h("tr", null, r.columns.map((c) => { const v = row[c]; return h("td", { class: typeof v === "number" ? "num" : "" }, Array.isArray(v) ? v.join(", ") : K.str(v)); })))))));
    }

    function kqlCheatSheet() {
      const rows = [
        ["Pick a table", "SigninLogs", "Every query starts with one."],
        ["Filter rows", "| where ResultType != \"0\"", "Keep rows where the condition is true."],
        ["Text matching", "| where CommandLine has \"-enc\"", "has = whole word, contains = anywhere, both ignore case."],
        ["Lists", "| where FileName in~ (\"cmd.exe\", \"powershell.exe\")", "in is exact, in~ ignores case, !in excludes."],
        ["Subquery", "| where IP in (ThreatIntelIndicators | project Indicator)", "Match against another table's values."],
        ["Choose columns", "| project TimeGenerated, UserPrincipalName", "Keep only what you need to read."],
        ["New column", "| extend Hour = hourofday(TimeGenerated)", "Compute something per row."],
        ["Group and count", "| summarize count(), dcount(UserPrincipalName) by IPAddress", "The workhorse of hunting."],
        ["Time buckets", "| summarize count() by bin(TimeGenerated, 1h)", "Round times down to the hour or day."],
        ["Time window", "| where TimeGenerated > ago(1d)", "Relative to the lab clock."],
        ["Sort and trim", "| order by count_ desc | take 10", "order by defaults to descending."],
        ["Outliers", "| top 5 by Failures", "Sort and take in one step."],
      ];
      return h("div", { class: "panel scroll-x" }, h("table", { class: "data compact" }, h("thead", null, h("tr", null, h("th", null, "Do this"), h("th", null, "Write this"), h("th", null, "Note"))),
        h("tbody", null, rows.map(([a, b, c]) => h("tr", null, h("td", null, a), h("td", { class: "mono" }, b), h("td", { class: "faint" }, c))))));
    }

    // ============================================================ CASES (incident response)
    const PHASES = [
      { key: "prepare", name: "Preparation", term: "playbook", why: "Done before any incident. Look back: did you have what this case needed?",
        items: ["We knew who to call and how to reach them", "Logging was on for the systems involved", "A playbook existed for this kind of alert"] },
      { key: "detect", name: "Detection and analysis", term: "triage", why: "Decide whether it is real, what it touched, and how bad it is. Most of the analyst's time goes here.",
        items: ["Confirmed the alert is real, not a false positive", "Identified affected users, hosts and accounts", "Built a timeline from the logs", "Set severity and scope", "Recorded the indicators of compromise"] },
      { key: "contain", name: "Containment", term: "containment", why: "Stop it spreading, while keeping the evidence and the business running.",
        items: ["Chose short-term containment (sign out, isolate, block)", "Preserved evidence before changing anything", "Got approval for disruptive actions",
          "Exported the sign-in and audit logs for every affected account, app and source address, with a SHA-256 of the export, before any password reset, credential removal or rule deletion"],
        help: { 3: { text: "Find the rows (Hunt h19), add their row IDs to the timeline, then press Preserve evidence.", href: "#/hunt/h19" } } },
      { key: "eradicate", name: "Eradication", term: "persistence", why: "Remove every foothold, not just the one you found first.",
        items: ["Removed the attacker's access (passwords, tokens, sessions)", "Removed malicious files, rules, tasks or services", "Hunted for the same indicators elsewhere"] },
      { key: "recover", name: "Recovery", term: "endpoint", why: "Bring systems back carefully and watch for the attacker returning.",
        items: ["Restored systems and accounts to normal", "Watched closely for signs of return", "Confirmed with the business that things work"] },
      { key: "lessons", name: "Lessons learned", term: "tuning", why: "The incident is not done until it makes the next one easier to catch.",
        items: ["Wrote what happened and why", "Named the detection that would have caught it sooner", "Updated playbooks, rules or training"] },
    ];
    const CASES_KEY = "slc-cases-v1";
    const allCases = () => LS.get(CASES_KEY, []);
    const saveCases = (cs) => LS.set(CASES_KEY, cs);
    const getCase = (id) => allCases().find((c) => c.id === id);
    function updateCase(id, patch) { const cs = allCases().map((c) => c.id === id ? { ...c, ...patch, updated: new Date().toISOString() } : c); saveCases(cs); }
    function newCaseId() { const n = allCases().reduce((m, c) => Math.max(m, parseInt(c.id.split("-")[1], 10) || 0), 0) + 1; return "CASE-" + String(n).padStart(4, "0"); }
    const tid = () => Math.random().toString(36).slice(2, 9);
    // ISO times sort correctly as plain strings; entries without a time go last.
    const byTime = (a, b) => { const x = a.time || "\uffff", y = b.time || "\uffff"; return x < y ? -1 : x > y ? 1 : 0; };

    function createCase(seed) {
      const c = { id: newCaseId(), title: seed.title || "New case", created: new Date().toISOString(), updated: new Date().toISOString(),
        severity: seed.severity || "medium", status: "open", phase: "detect", alerts: seed.alerts || [], checks: {}, timeline: seed.timeline || [],
        iocs: seed.iocs || "", notes: "", summary: seed.summary || "" };
      saveCases([...allCases(), c]); ev("case:created");
      location.hash = "#/cases/" + c.id;
      return c;
    }
    function createCaseFromAlert(run, a) {
      const ds = api.dsOf(run); const meta = ds.alerts[a.alert_id] || {};
      const rows = (ds.rows || {});
      const tl = [{ id: tid(), time: meta.TimeGenerated || "", text: `Alert ${a.alert_id} fired: ${meta.AlertName || a.alert_type} (${meta.Severity || "?"})`, source: "alert" }];
      a.workers.forEach((w) => (w.signals || []).forEach((s) => (s.rows || []).forEach((rid) => {
        const r = rows[rid]; const t = r && (r.row.TimeGenerated || r.row.Timestamp);
        tl.push({ id: tid(), time: t || "", text: `${s.name}: ${s.detail}`, source: `${w.step} / ${rid}`, rowId: rid });
      })));
      const ents = Object.values(meta.Entities || {}).flat().map(String);
      return createCase({ title: `${a.alert_id}: ${meta.AlertName || a.alert_type}`, severity: (meta.Severity || "medium").toLowerCase(),
        alerts: [{ run: run.run_id, alertId: a.alert_id, name: meta.AlertName || a.alert_type, verdict: a.final_verdict }],
        timeline: dedupeTimeline(tl), iocs: ents.join("\n"), summary: meta.Description || "" });
    }
    function dedupeTimeline(tl) { const seen = new Set(); return tl.filter((e) => { const k = e.time + e.text; if (seen.has(k)) return false; seen.add(k); return true; }); }

    function renderCases() {
      const id = state.caseId;
      if (id) return renderCase(id);
      const cs = allCases().slice().reverse();
      return h("div", { class: "page" },
        h("div", { class: "pagehead" }, h("div", null, h("h1", null, "Cases"),
          h("p", null, "Incident response, phase by phase. A ", term("incident", "case"), " collects the alerts, a timeline built from log evidence, indicators, notes and decisions, and follows the NIST incident-response lifecycle from detection to lessons learned. Export any case as a Markdown incident report.")),
          h("button", { type: "button", class: "btn primary", onclick: () => createCase({ title: "New case" }) }, "New case")),
        h("p", { class: "help" }, "Cases are stored in this browser only (localStorage). Export a report to keep a copy."),
        cs.length ? h("div", { class: "panel scroll-x" }, h("table", { class: "data stack" },
          h("thead", null, h("tr", null, h("th", null, "Case"), h("th", null, "Title"), h("th", null, "Severity"), h("th", null, "Status"), h("th", null, "Phase"), h("th", null, "Progress"), h("th", null, "Updated"))),
          h("tbody", null, cs.map((c) => { const total = PHASES.reduce((n, p) => n + p.items.length, 0); const doneN = Object.values(c.checks || {}).reduce((n, arr) => n + arr.filter(Boolean).length, 0);
            return h("tr", null, h("td", { class: "mono", "data-k": "case" }, h("a", { href: "#/cases/" + c.id }, c.id)), h("td", { class: "full", "data-k": "title" }, h("a", { href: "#/cases/" + c.id }, c.title)),
              h("td", { "data-k": "severity" }, chip(c.severity === "high" ? "bad" : c.severity === "medium" ? "warn" : "neutral", c.severity)),
              h("td", { "data-k": "status" }, chip(c.status === "closed" ? "ok" : c.status === "contained" ? "accent" : "neutral", c.status)),
              h("td", { "data-k": "phase" }, (PHASES.find((p) => p.key === c.phase) || {}).name || ""),
              h("td", { class: "num", "data-k": "progress" }, `${doneN}/${total}`), h("td", { class: "mono", "data-k": "updated" }, (c.updated || "").slice(0, 16).replace("T", " "))); })))) :
          h("div", { class: "panel placeholder" }, h("p", null, "No cases yet. Open one from any alert (Triage or Investigate: \"Open a case\"), or start a blank one."),
            h("p", null, h("a", { href: "#/investigate" }, "Investigate a practice alert first"), " if you want guidance.")),
        h("section", { class: "section" }, h("header", null, h("h2", null, "The incident-response lifecycle ", info("ir-lifecycle"))),
          h("ol", { class: "loop phases" }, PHASES.map((p, i) => h("li", null, h("span", { class: "loop-n mono" }, String(i + 1)), h("b", null, p.name), h("span", { class: "faint" }, p.why))))));
    }

    function renderCase(id) {
      const c = getCase(id);
      if (!c) return h("div", { class: "page" }, h("h1", null, "Case not found"), h("p", null, h("a", { href: "#/cases" }, "Back to cases")));
      const phase = PHASES.find((p) => p.key === (state.casePhase || c.phase)) || PHASES[1];
      const checks = c.checks || {};
      const field = (label, key, rows, help) => h("label", { class: "field" }, label,
        h("textarea", { rows: String(rows), oninput: (e) => updateCase(id, { [key]: e.target.value }) }, c[key] || ""), help ? h("span", { class: "help" }, help) : null);
      const sel = (key, opts) => h("select", { onchange: (e) => { updateCase(id, { [key]: e.target.value }); render(); } }, opts.map((o) => h("option", { value: o, selected: c[key] === o }, o)));
      const tl = (c.timeline || []).slice().sort(byTime);
      const addForm = h("form", { class: "tl-add", onsubmit: (e) => {
        e.preventDefault(); const f = e.target; let time = f.time.value.trim(), text = f.text.value.trim(); const rowId = f.row.value.trim().toUpperCase();
        if (rowId && window.LAB_TABLES) {
          for (const [ds, tables] of Object.entries(window.LAB_TABLES.datasets)) for (const [tname, rows] of Object.entries(tables)) {
            const r = rows.find((x) => x.RowId === rowId);
            if (r) { time = time || r.TimeGenerated || r.Timestamp || ""; text = text || `${tname} ${rowId}: ` + Object.entries(r).filter(([k]) => !["RowId", "TimeGenerated", "Timestamp"].includes(k)).slice(0, 5).map(([k, v]) => `${k}=${Array.isArray(v) ? v.join("|") : v}`).join(", "); }
          }
        }
        if (!text) return;
        updateCase(id, { timeline: [...(c.timeline || []), { id: tid(), time, text, source: rowId ? `row ${rowId}` : "analyst", rowId: rowId || undefined }] }); render();
      } },
        h("input", { type: "text", name: "time", placeholder: "2026-11-16T09:05:00Z", "aria-label": "Time (UTC)" }),
        h("input", { type: "text", name: "row", placeholder: "Row ID, e.g. SI-00591", "aria-label": "Evidence row ID", class: "mono" }),
        h("input", { type: "text", name: "text", placeholder: "What happened", "aria-label": "Timeline entry" }),
        h("button", { type: "submit", class: "btn small" }, "Add"));
      if (!window.LAB_TABLES) loadTables().catch(() => {});

      return h("div", { class: "page" },
        h("p", { class: "crumbs" }, h("a", { href: "#/cases" }, "Cases"), " / ", h("span", { class: "mono" }, c.id)),
        h("div", { class: "case-head" },
          h("input", { type: "text", class: "case-title", value: c.title, "aria-label": "Case title", onchange: (e) => { updateCase(id, { title: e.target.value }); } }),
          h("div", { class: "case-meta" },
            h("label", { class: "field" }, h("span", null, "Severity ", info("severity")), sel("severity", ["low", "medium", "high"])),
            h("label", { class: "field" }, "Status", sel("status", ["open", "contained", "closed"])),
            h("button", { type: "button", class: "btn primary", onclick: () => { ev("case:exported"); download(`${c.id}-incident-report.md`, caseMarkdown(getCase(id)), "text/markdown"); } }, "Export report"),
            h("button", { type: "button", class: "btn small", onclick: () => preserveEvidence(id) }, "Preserve evidence"),
            h("button", { type: "button", class: "btn small reject", onclick: () => { if (confirm(`Delete ${c.id}? This cannot be undone.`)) { saveCases(allCases().filter((x) => x.id !== id)); location.hash = "#/cases"; } } }, "Delete"))),
        h("ol", { class: "phasebar", "aria-label": "Incident-response phases" }, PHASES.map((p, i) => { const arr = checks[p.key] || []; const n = arr.filter(Boolean).length;
          return h("li", null, h("button", { type: "button", class: "phasebtn" + (p.key === phase.key ? " current" : "") + (n === p.items.length ? " done" : ""), "aria-current": p.key === phase.key ? "step" : null,
            onclick: () => { state.casePhase = p.key; updateCase(id, { phase: p.key }); render(); } }, h("span", { class: "mono faint" }, String(i + 1)), h("b", null, p.name), h("span", { class: "faint" }, `${n}/${p.items.length}`))); })),
        h("div", { class: "case-grid" },
          h("section", { class: "panel" },
            h("div", { class: "blockhead" }, h("h3", null, phase.name, " ", info(phase.term)), h("p", null, phase.why)),
            h("ul", { class: "checks case-checks" }, phase.items.map((it, i) => h("li", null, h("label", null,
              h("input", { type: "checkbox", checked: !!(checks[phase.key] || [])[i], onchange: (e) => { const arr = (getCase(id).checks || {})[phase.key] || []; arr[i] = e.target.checked; updateCase(id, { checks: { ...getCase(id).checks, [phase.key]: arr } }); render(); } }), " ", it),
              phase.help && phase.help[i] ? h("p", { class: "help" }, phase.help[i].text, " ", h("a", { href: phase.help[i].href }, "Open the hunt")) : null))),
            preservePanel(c),
            h("div", { class: "case-fields" },
              field("Summary", "summary", 3, "One paragraph a manager could read."),
              field("Indicators of compromise", "iocs", 4, "One per line: IPs, domains, hashes, accounts. Check them in the Toolbox."),
              field("Analyst notes", "notes", 6, "Decisions, open questions, who you contacted."))),
          h("section", { class: "panel" },
            h("div", { class: "blockhead" }, h("h3", null, "Timeline ", info("utc")), h("p", null, "Times in UTC. Add a row ID to pull its time and content from the logs.")),
            h("ol", { class: "timeline" }, tl.length ? tl.map((e) => h("li", null,
              h("span", { class: "mono tl-t" }, (e.time || "time unknown").replace("T", " ").replace("Z", "")),
              h("div", null, h("p", null, e.text), h("p", { class: "faint" }, e.source || "")),
              h("button", { type: "button", class: "x", "aria-label": "Remove entry", onclick: () => { updateCase(id, { timeline: (getCase(id).timeline || []).filter((x) => x.id !== e.id) }); render(); } }, "×"))) : h("li", { class: "faint" }, "No entries yet.")),
            addForm,
            c.alerts && c.alerts.length ? h("div", { class: "case-alerts" }, h("h3", null, "Linked alerts"), h("ul", null, c.alerts.map((al) => h("li", null,
              h("span", { class: "mono" }, al.alertId), " ", al.name, " ", al.verdict ? api.vchip(al.verdict) : null, " ",
              h("a", { href: `#/investigate/${encodeURIComponent(al.run)}/${encodeURIComponent(al.alertId)}/1` }, "investigate"), " · ",
              h("a", { href: `#/triage/${encodeURIComponent(al.run)}/${encodeURIComponent(al.alertId)}` }, "triage"))))) : null)));
    }

    async function sha256Hex(text) {
      if (!(window.crypto && crypto.subtle)) return null; // file:// in some browsers: the export still happens, without a hash
      const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
      return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
    }
    async function preserveEvidence(id) {
      await loadTables().catch(() => {});
      const c = getCase(id); const at = new Date().toISOString().replace(/\.\d+Z$/, "Z");
      const b = evidenceBundle(c, window.LAB_TABLES ? window.LAB_TABLES.datasets : {}, at);
      if (!b.rows.length) { alert("Add log row IDs to the timeline first (for example from Hunt h19); Preserve evidence saves the full rows behind them."); return; }
      const file = `${c.id}-evidence-${at.replace(/[:]/g, "")}.json`;
      const hash = await sha256Hex(b.text);
      download(file, b.text, "application/json");
      const rec = { at, file, rows: b.rows.length, missing: b.missing, sha256: hash };
      const text = `Evidence preserved: ${b.rows.length} log rows saved to ${file}` + (hash ? `, SHA-256 ${hash}` : " (no hash: this browser blocks Web Crypto here)") + (b.missing.length ? `. Not found: ${b.missing.join(", ")}` : "");
      const fresh = getCase(id);
      updateCase(id, { preserved: [...(fresh.preserved || []), rec], timeline: [...(fresh.timeline || []), { id: tid(), time: at, text, source: "analyst (Preserve evidence)" }] });
      ev("case:preserved"); render();
    }
    function preservePanel(c) {
      const ids = [...new Set((c.timeline || []).map((e) => e.rowId).filter(Boolean))];
      return h("div", { class: "preserve" },
        h("h3", null, "Preserve evidence ", info("evidence-preservation")),
        h("p", { class: "faint" }, ids.length ? `${ids.length} log row${ids.length === 1 ? "" : "s"} in the timeline. Preserve evidence saves them whole, as JSON, and writes the file's SHA-256 into this case.` : "No log rows in the timeline yet. Add row IDs (Hunt h19 lists the ones for the lab/cloud story), then preserve them."),
        (c.preserved || []).length ? h("ul", { class: "mono preserved" }, c.preserved.map((p) => h("li", null, `${p.at}  ${p.rows} rows  ${p.sha256 ? p.sha256.slice(0, 16) + "…" : "no hash"}`))) : null);
    }

    function caseMarkdown(c) {
      const tl = (c.timeline || []).slice().sort(byTime);
      const lines = [
        `# ${c.id}: ${c.title}`, "",
        `- Severity: ${c.severity}`, `- Status: ${c.status}`, `- Opened: ${c.created}`, `- Last updated: ${c.updated}`,
        `- Data: synthetic lab data from security-lab-console (no real systems or people)`, "",
        "## Summary", "", c.summary || "_Not written yet._", "",
        "## Linked alerts", "", ...(c.alerts || []).map((a) => `- ${a.alertId} ${a.name} (pipeline verdict: ${a.verdict || "n/a"})`), (c.alerts || []).length ? "" : "_None._", "",
        "## Timeline (UTC)", "", "| Time | Event | Source |", "|---|---|---|",
        ...tl.map((e) => `| ${e.time || "?"} | ${String(e.text).replace(/\|/g, "\\|")} | ${e.source || ""} |`), "",
        "## Indicators of compromise", "", "```", (c.iocs || "").trim(), "```", "",
        "## Response checklist (NIST incident-response lifecycle)", "",
        ...PHASES.flatMap((p) => [`### ${p.name}`, ...p.items.map((it, i) => `- [${((c.checks || {})[p.key] || [])[i] ? "x" : " "}] ${it}`), ""]),
        "## Evidence preserved", "", ...((c.preserved || []).length ? ["| Saved (UTC) | File | Rows | SHA-256 |", "|---|---|---|---|", ...c.preserved.map((p) => `| ${p.at} | ${p.file} | ${p.rows} | ${p.sha256 || "not computed"} |`)] : ["_Nothing preserved yet._"]), "",
        "## Analyst notes", "", c.notes || "_None._", "",
      ];
      return lines.join("\n");
    }

    // ============================================================ TOOLBOX
    const TB = { dec: "", ioc: "", cidr: "203.0.113.0/24", ip: "203.0.113.66", t1: "2026-11-16T09:05:00Z", t2: "2026-11-16T08:53:00Z", hashIn: "", hashOut: "" };
    function decode(input) {
      let s = input.trim(); const steps = [];
      const m = /-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+([A-Za-z0-9+/=]{8,})/i.exec(s);
      if (m) { s = m[1]; steps.push("Found a PowerShell -EncodedCommand argument and took the Base64 after it."); }
      if (/^[A-Za-z0-9+/=\s]+$/.test(s) && s.replace(/\s/g, "").length % 4 === 0) {
        try {
          const bytes = Uint8Array.from(atob(s.replace(/\s/g, "")), (c) => c.charCodeAt(0));
          const utf16 = bytes.length > 1 && bytes.filter((b, i) => i % 2 === 1 && b === 0).length >= bytes.length / 2 * 0.8;
          const out = new TextDecoder(utf16 ? "utf-16le" : "utf-8").decode(bytes);
          steps.push(`Decoded Base64 (${bytes.length} bytes) as ${utf16 ? "UTF-16LE, the encoding PowerShell uses for -EncodedCommand" : "UTF-8"}.`);
          return { out, steps };
        } catch (e) { /* fall through */ }
      }
      if (/%[0-9a-f]{2}/i.test(s)) { try { steps.push("URL-decoded (%xx sequences)."); return { out: decodeURIComponent(s), steps }; } catch (e) { /* ignore */ } }
      if (/^(?:[0-9a-f]{2}\s?)+$/i.test(s) && s.replace(/\s/g, "").length >= 4) { const hex = s.replace(/\s/g, ""); steps.push("Decoded hex bytes as UTF-8."); return { out: new TextDecoder().decode(Uint8Array.from(hex.match(/../g).map((x) => parseInt(x, 16)))), steps }; }
      return { out: "", steps: ["Nothing to decode: paste Base64, a PowerShell command with -enc, URL-encoded text or hex."] };
    }
    const RX = {
      ipv4: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g,
      url: /\bhxxps?:\/\/[^\s"'<>]+|\bhttps?:\/\/[^\s"'<>]+/gi,
      email: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
      sha256: /\b[a-f0-9]{64}\b/gi, sha1: /\b[a-f0-9]{40}\b/gi, md5: /\b[a-f0-9]{32}\b/gi,
      domain: /\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|example|test|local|ru|cn|info|biz|xyz|top|co|uk|de)\b/gi,
      cve: /\bCVE-\d{4}-\d{4,}\b/gi,
    };
    const refang = (s) => s.replace(/\[\.\]|\(\.\)|\{\.\}/g, ".").replace(/hxxp/gi, "http").replace(/\[:\]/g, ":").replace(/\[@\]/g, "@");
    const defang = (s) => s.replace(/\./g, "[.]").replace(/^http/i, "hxxp");
    function extractIocs(text) {
      const t = refang(text); const out = {};
      const add = (k, v) => { (out[k] = out[k] || new Set()).add(v); };
      (t.match(RX.url) || []).forEach((v) => add("url", v));
      (t.match(RX.email) || []).forEach((v) => add("email", v));
      (t.match(RX.ipv4) || []).forEach((v) => add("ip", v));
      (t.match(RX.sha256) || []).forEach((v) => add("sha256", v.toLowerCase()));
      const t2 = t.replace(RX.sha256, ""); (t2.match(RX.sha1) || []).forEach((v) => add("sha1", v.toLowerCase()));
      const t3 = t2.replace(RX.sha1, ""); (t3.match(RX.md5) || []).forEach((v) => add("md5", v.toLowerCase()));
      const emails = out.email ? [...out.email] : [];
      (t.replace(RX.url, " ").match(RX.domain) || []).forEach((v) => { if (!emails.some((e) => e.toLowerCase().endsWith("@" + v.toLowerCase()))) add("domain", v.toLowerCase()); });
      (t.match(RX.cve) || []).forEach((v) => add("cve", v.toUpperCase()));
      return Object.fromEntries(Object.entries(out).map(([k, v]) => [k, [...v]]));
    }
    function labLookup(kind, v) {
      if (!window.LAB_TABLES) return null;
      const d = db("data").tables; const hits = [];
      const host = kind === "url" ? (() => { try { return new URL(v).hostname; } catch (e) { return ""; } })() : v;
      d.ThreatIntelIndicators.forEach((t) => { if (String(t.Indicator).toLowerCase() === String(host).toLowerCase()) hits.push(["bad", `threat intel: ${t.ThreatType}, confidence ${t.Confidence}`]); });
      d.Watchlist.forEach((w) => { if (String(w.Item).toLowerCase() === String(host).toLowerCase()) hits.push(["ok", `watchlist: ${w.Category} (${w.Note})`]); });
      if (kind === "ip") {
        const si = d.SigninLogs.filter((r) => r.IPAddress === v).length, ne = d.DeviceNetworkEvents.filter((r) => r.RemoteIP === v).length;
        if (si) hits.push(["neutral", `${si} sign-ins`]); if (ne) hits.push(["neutral", `${ne} connections from lab machines`]);
        const cls = classifyIp(v); if (cls) hits.push(["neutral", cls]);
      }
      return hits;
    }
    function classifyIp(ip) {
      const R = [["10.0.0.0/8", "private (RFC 1918)"], ["172.16.0.0/12", "private (RFC 1918)"], ["192.168.0.0/16", "private (RFC 1918)"], ["127.0.0.0/8", "loopback"],
        ["169.254.0.0/16", "link-local"], ["100.64.0.0/10", "carrier-grade NAT"], ["192.0.2.0/24", "documentation (RFC 5737)"], ["198.51.100.0/24", "documentation (RFC 5737)"],
        ["203.0.113.0/24", "documentation (RFC 5737)"], ["224.0.0.0/4", "multicast"]];
      const hit = R.find(([c]) => K.inRange(ip, c)); return hit ? hit[1] : (K.ipToInt(ip) === null ? null : "public");
    }
    function subnet(cidr) {
      const [ipS, bitsS] = String(cidr).trim().split("/"); const ip = K.ipToInt(ipS); const bits = bitsS === undefined ? 32 : parseInt(bitsS, 10);
      if (ip === null || !(bits >= 0 && bits <= 32)) return null;
      const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0; const net = (ip & mask) >>> 0; const bc = (net | (~mask >>> 0)) >>> 0;
      const toS = (n) => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
      const total = 2 ** (32 - bits); const usable = bits >= 31 ? total : total - 2;
      return { ip: toS(ip), bits, mask: toS(mask), wildcard: toS(~mask >>> 0), network: toS(net), broadcast: toS(bc), first: toS(bits >= 31 ? net : net + 1), last: toS(bits >= 31 ? bc : bc - 1), total, usable, ipBin: ip.toString(2).padStart(32, "0"), cls: classifyIp(toS(net)) };
    }
    function renderToolbox() {
      if (!window.LAB_TABLES) loadTables().then(() => render()).catch(() => {});
      const dec = decode(TB.dec); if (dec.out) ev("tool:decode"); if (Object.keys(extractIocs(TB.ioc)).length) ev("tool:ioc");
      const iocs = extractIocs(TB.ioc);
      const sn = subnet(TB.cidr);
      const inR = sn && K.ipToInt(TB.ip) !== null ? K.inRange(TB.ip, TB.cidr) : null;
      const t1 = Date.parse(TB.t1), t2 = Date.parse(TB.t2);
      const encRows = window.LAB_TABLES ? db("data").tables.DeviceProcessEvents.filter((r) => /-enc|-encodedcommand/i.test(r.ProcessCommandLine)) : [];
      const live = (key, rows, ph, extra) => h("textarea", { rows: String(rows), placeholder: ph, spellcheck: "false", class: extra || "", oninput: (e) => { TB[key] = e.target.value; rerenderTool(key); } }, TB[key]);
      return h("div", { class: "page" },
        h("div", { class: "pagehead" }, h("div", null, h("h1", null, "Toolbox"), h("p", null, "The small tools an analyst reaches for many times a day. Everything here runs in your browser; nothing is sent anywhere."))),
        h("div", { class: "cards" },
          card({ title: "Decode", term: "base64", wide: true, sub: "Base64, PowerShell -EncodedCommand (UTF-16LE), URL encoding, hex.",
            body: h("div", { class: "tool", id: "tool-dec" },
              encRows.length ? h("p", { class: "faint" }, "Try the encoded commands from the lab: ", encRows.map((r) => h("button", { type: "button", class: "filter", onclick: () => { TB.dec = r.ProcessCommandLine; render(); } }, `${r.DeviceName} (parent ${r.InitiatingProcessFileName})`))) : null,
              live("dec", 3, "powershell.exe -nop -w hidden -enc SQBFAFgA...", "mono"),
              h("div", { class: "tool-out", id: "out-dec" }, decOut(dec))),
            howto: [h("p", null, "Attackers encode PowerShell to hide it from a quick glance. Decoding is step one; then read it: what does it download, run or change?"),
                    h("p", null, "Compare the lab's three: two were started by winword.exe (a document running code), one by agentexecutor.exe, a device-management agent. Same technique, very different stories.")] }),
          card({ title: "Extract indicators", term: "ioc", wide: true, sub: "Paste an email, alert or report. Defanged text (hxxp, [.]) is handled.",
            body: h("div", { class: "tool" },
              h("p", { class: "faint" }, h("button", { type: "button", class: "filter", onclick: () => { TB.ioc = "Email from no-reply@secure-docs.example[.]net to carol.silva@corp.example: hxxps://secure-docs.example[.]net/d/q4-bonus . Sign-in from 203.0.113.66 after 4 MFA denials; host later contacted 203.0.113.88. Hash ef7e5878a256fe0dabe79aa4a7ed4d1873db0c5e28ac99ea32683291925e3c42"; render(); } }, "Load a sample")),
              live("ioc", 4, "Paste text here", ""),
              h("div", { class: "tool-out", id: "out-ioc" }, iocOut(iocs))),
            howto: h("p", null, "Extracting indicators by hand is slow and error-prone. Each one is checked against the lab's threat intel and watchlist, and IPs against its logs. Defang indicators (hxxp, [.]) before pasting them into chat or tickets so nobody clicks them.") }),
          card({ title: "Subnet calculator", term: "ip-address", sub: "CIDR notation: address/prefix length.",
            body: h("div", { class: "tool" },
              h("div", { class: "row2" }, h("label", { class: "field" }, "Range (CIDR)", h("input", { type: "text", value: TB.cidr, class: "mono", onchange: (e) => { TB.cidr = e.target.value; ev("tool:subnet"); render(); } })),
                h("label", { class: "field" }, "Is this IP inside?", h("input", { type: "text", value: TB.ip, class: "mono", onchange: (e) => { TB.ip = e.target.value; render(); } }))),
              sn ? h("div", null,
                h("div", { class: "bits", "aria-label": "Address bits: network part and host part" }, [...sn.ipBin].map((b, i) => h("span", { class: (i < sn.bits ? "net" : "host") + (i % 8 === 7 && i < 31 ? " gap" : "") }, b))),
                h("p", { class: "faint" }, h("span", { class: "key-net" }, "network bits"), ` ${sn.bits}   `, h("span", { class: "key-host" }, "host bits"), ` ${32 - sn.bits}`),
                dataTable({ head: ["", ""], rows: [["Network", sn.network], ["Broadcast", sn.broadcast], ["Usable hosts", `${sn.first} to ${sn.last} (${sn.usable.toLocaleString()})`], ["Mask", sn.mask], ["Wildcard", sn.wildcard], ["Type", sn.cls || ""]] }),
                inR === null ? null : h("p", null, h("span", { class: "mono" }, TB.ip), inR ? " is inside " : " is outside ", h("span", { class: "mono" }, `${sn.network}/${sn.bits}`), ".")) : h("p", { class: "warnbox" }, "Write a range like 192.168.1.0/24.")),
            howto: [h("p", null, "The prefix (/24) says how many leading bits name the network; the rest number the hosts. /24 = 256 addresses, /16 = 65,536, /32 = one address."),
                    h("p", null, "Analysts use ranges to scope: is this IP one of ours, a cloud provider's, or a VPN pool?")] }),
          card({ title: "Time", term: "utc", sub: "Convert and compare timestamps. Logs are in UTC.",
            body: h("div", { class: "tool" },
              h("div", { class: "row2" }, h("label", { class: "field" }, "Time A", h("input", { type: "text", value: TB.t1, class: "mono", onchange: (e) => { TB.t1 = e.target.value; render(); } })),
                h("label", { class: "field" }, "Time B", h("input", { type: "text", value: TB.t2, class: "mono", onchange: (e) => { TB.t2 = e.target.value; render(); } }))),
              Number.isNaN(t1) ? h("p", { class: "warnbox" }, "Time A is not a date. Use 2026-11-16T09:05:00Z or epoch seconds.") :
                dataTable({ head: ["", "Time A"], rows: [["UTC", new Date(t1).toISOString()], ["Your local time", new Date(t1).toString()], ["Epoch seconds", String(Math.floor(t1 / 1000))]] }),
              !Number.isNaN(t1) && !Number.isNaN(t2) ? h("p", null, "A minus B: ", h("b", { class: "mono" }, new K.TS(t1 - t2).toString()), ` (${Math.round((t1 - t2) / 1000)} seconds)`) : null),
            howto: h("p", null, "Mixing time zones is one of the most common investigation mistakes. Keep every timeline in UTC and convert only when talking to people.") }),
          card({ title: "Hash", term: "hash", sub: "SHA-256 of text, checked against the lab's threat intel.",
            body: h("div", { class: "tool" },
              h("textarea", { rows: "2", placeholder: "Text to hash", oninput: async (e) => { TB.hashIn = e.target.value; const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(TB.hashIn)); TB.hashOut = [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join(""); const o = document.getElementById("out-hash"); if (o) o.replaceChildren(hashOut()); } }, TB.hashIn),
              h("div", { class: "tool-out", id: "out-hash" }, hashOut())),
            howto: h("p", null, "A hash identifies exact content. Change one byte and it changes completely, which is why attackers recompile and why behaviour-based detection matters too.") })));
    }
    function hashOut() {
      if (!TB.hashOut) return h("p", { class: "faint" }, "The SHA-256 appears here.");
      const ti = window.LAB_TABLES ? db("data").tables.ThreatIntelIndicators.find((t) => t.Indicator === TB.hashOut) : null;
      return h("div", null, h("p", { class: "mono wrap" }, TB.hashOut), ti ? h("p", { class: "warnbox bad" }, `On the threat-intel list: ${ti.ThreatType}`) : null);
    }
    function decOut(dec) {
      return h("div", null, dec.steps.map((s) => h("p", { class: "faint" }, s)), dec.out ? h("pre", { class: "excerpt" }, dec.out) : null,
        dec.out && /iex|invoke-expression|downloadstring|net\.webclient|invoke-webrequest/i.test(dec.out) ? h("p", { class: "warnbox bad" }, "This downloads and runs code from the internet (a download cradle). Find the URL, check it in the indicator extractor, and look for the connection in DeviceNetworkEvents.") : null);
    }
    function iocOut(iocs) {
      const kinds = Object.keys(iocs);
      if (!kinds.length) return h("p", { class: "faint" }, "Indicators appear here.");
      return h("div", { class: "scroll-x" }, h("table", { class: "data compact" }, h("thead", null, h("tr", null, h("th", null, "Type"), h("th", null, "Indicator"), h("th", null, "Defanged"), h("th", null, "In the lab"))),
        h("tbody", null, kinds.flatMap((k) => iocs[k].map((v) => { const hits = labLookup(k, v) || [];
          return h("tr", null, h("td", null, k), h("td", { class: "mono" }, v), h("td", { class: "mono faint" }, defang(v)), h("td", null, hits.length ? hits.map(([c, t]) => [chip(c, t), " "]) : h("span", { class: "faint" }, "no match"))); })))));
    }
    function rerenderTool(key) {
      if (key === "dec") { const d = decode(TB.dec); if (d.out) ev("tool:decode"); const o = document.getElementById("out-dec"); if (o) o.replaceChildren(decOut(d)); }
      if (key === "ioc") { const x = extractIocs(TB.ioc); if (Object.keys(x).length) ev("tool:ioc"); const o = document.getElementById("out-ioc"); if (o) o.replaceChildren(iocOut(x)); }
    }

    // ============================================================ NETWORK
    const COMMON_PROC = new Set(["msedge.exe", "chrome.exe", "teams.exe", "svchost.exe"]);
    const PORTS = [
      [22, "TCP", "SSH", "Remote shell on Linux and network gear.", "Brute force, stolen keys, lateral movement."],
      [25, "TCP", "SMTP", "Mail between servers.", "Spam, phishing delivery, data sent out by mail."],
      [53, "UDP/TCP", "DNS", "Turns names into addresses.", "Tunnelling data or C2 inside DNS queries."],
      [80, "TCP", "HTTP", "Unencrypted web.", "Payload downloads in clear text; easy to inspect."],
      [88, "TCP/UDP", "Kerberos", "Windows domain sign-in tickets.", "Kerberoasting, ticket forgery."],
      [135, "TCP", "RPC", "Windows remote procedure calls.", "Remote execution (WMI, scheduled tasks)."],
      [389, "TCP/UDP", "LDAP", "Directory queries (Active Directory).", "Enumerating users and groups."],
      [443, "TCP", "HTTPS", "Encrypted web; almost all traffic.", "C2 and exfiltration hiding in normal-looking TLS."],
      [445, "TCP", "SMB", "Windows file sharing.", "Lateral movement, ransomware spreading."],
      [3389, "TCP", "RDP", "Remote desktop.", "Brute force from the internet, lateral movement."],
      [5985, "TCP", "WinRM", "PowerShell remoting.", "Remote command execution between hosts."],
      [8443, "TCP", "HTTPS (alt)", "Web admin panels and alternative HTTPS.", "Unusual port for a workstation: worth a look."],
    ];
    const WEB_STEPS = [
      { t: "You type an address", lanes: ["You", "Browser"], msgs: [["You", "Browser", "secure-docs.example.net"]],
        text: "The browser needs an IP address before it can connect to anything. The name is only for people.",
        sees: "Nothing yet, apart from the browser process starting (EDR process events).", terms: ["domain-name", "process"] },
      { t: "DNS lookup", lanes: ["Browser", "DNS resolver"], msgs: [["Browser", "DNS resolver", "A? secure-docs.example.net  (UDP 53)"], ["DNS resolver", "Browser", "A 203.0.113.70"]],
        text: "The resolver answers with an IP address. This is often the first trace of a phishing click, even before any connection.",
        sees: "DNS logs: which device asked for which name, and the answer. Long random names can mean DNS tunnelling.", terms: ["dns", "port"] },
      { t: "TCP handshake", lanes: ["Browser", "Server"], msgs: [["Browser", "Server", "SYN  (to port 443)"], ["Server", "Browser", "SYN-ACK"], ["Browser", "Server", "ACK"]],
        text: "Three packets open a reliable connection: synchronise, acknowledge, acknowledge. Only now does the connection exist.",
        sees: "Firewall and flow logs record the five-tuple: source IP and port, destination IP and port, protocol. EDR adds the process (DeviceNetworkEvents).", terms: ["tcp", "five-tuple"] },
      { t: "TLS handshake", lanes: ["Browser", "Server"], msgs: [["Browser", "Server", "ClientHello  (SNI: secure-docs.example.net)"], ["Server", "Browser", "ServerHello + certificate"], ["Browser", "Server", "Key exchange, then encrypted"]],
        text: "The browser checks the server's certificate and both sides agree on keys. From here on the content is encrypted.",
        sees: "The server name (SNI) and certificate are still visible to proxies and network sensors; the page content is not.", terms: ["tls", "sni"] },
      { t: "HTTP request and response", lanes: ["Browser", "Server"], msgs: [["Browser", "Server", "GET /d/q4-bonus"], ["Server", "Browser", "200 OK  (the page)"]],
        text: "Inside the encrypted tunnel the browser asks for a path and the server answers. A download or a credential form arrives here.",
        sees: "Only a proxy that decrypts TLS, or the endpoint itself, sees the URL path and content. Click logs (UrlClickEvents) record the URL when mail security wraps links.", terms: ["http", "proxy"] },
      { t: "What the SOC can piece together", lanes: ["Logs"], msgs: [],
        text: "One click leaves traces in several places, at different levels of detail. Joining them on time, device and IP is how you rebuild what happened.",
        sees: "Email events (delivered), click events (clicked), DNS (looked up), firewall or flow logs (connected), EDR network events (which process), proxy logs (which URL).", terms: ["siem", "telemetry"] },
    ];
    function renderNetwork() {
      if (!window.LAB_TABLES) return needTables("Network");
      const d = db("data").tables;
      const ti = new Map(d.ThreatIntelIndicators.filter((t) => t.IndicatorType === "ip").map((t) => [t.Indicator, t]));
      const wl = new Map(d.Watchlist.filter((w) => w.ItemType === "ip").map((w) => [w.Item, w]));
      const hosts = d.DeviceInfo.map((x) => x.DeviceName);
      const edges = new Map(); const everyday = new Set();
      d.DeviceNetworkEvents.forEach((r) => {
        const special = ti.has(r.RemoteIP) || wl.has(r.RemoteIP) || !COMMON_PROC.has(r.InitiatingProcessFileName);
        const dst = special ? r.RemoteIP : "everyday";
        if (!special) everyday.add(r.RemoteIP);
        const k = r.DeviceName + "|" + dst; const e = edges.get(k) || { host: r.DeviceName, dst, n: 0, procs: new Set(), ports: new Set() };
        e.n++; e.procs.add(r.InitiatingProcessFileName); e.ports.add(r.RemotePort); edges.set(k, e);
      });
      const dsts = [...new Set([...edges.values()].map((e) => e.dst))].sort((a, b) => (a === "everyday") - (b === "everyday") || (ti.has(b) - ti.has(a)) || a.localeCompare(b));
      const W = 900, rowH = 30, H = Math.max(hosts.length, dsts.length) * rowH + 40, xL = 170, xR = W - 260;
      const NS = "http://www.w3.org/2000/svg"; const s = (tag, attrs, ...kids) => { const el = document.createElementNS(NS, tag); Object.entries(attrs || {}).forEach(([k, v]) => el.setAttribute(k, v)); kids.forEach((k) => el.append(k instanceof Node ? k : document.createTextNode(String(k)))); return el; };
      const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, width: W, class: "chart netmap", role: "img", "aria-label": "Lab network: internal machines on the left, outside destinations on the right" });
      const yH = (i) => 30 + i * (H - 40) / Math.max(1, hosts.length - 1) * 0.96, yD = (i) => 30 + i * (H - 40) / Math.max(1, dsts.length - 1) * 0.96;
      const maxN = Math.max(...[...edges.values()].map((e) => e.n));
      [...edges.values()].sort((a, b) => a.n - b.n).forEach((e) => {
        const y1 = yH(hosts.indexOf(e.host)), y2 = yD(dsts.indexOf(e.dst));
        const cls = ti.has(e.dst) ? "bad" : wl.has(e.dst) ? "known" : e.dst === "everyday" ? "every" : "odd";
        const path = s("path", { d: `M${xL},${y1} C${(xL + xR) / 2},${y1} ${(xL + xR) / 2},${y2} ${xR},${y2}`, class: "edge " + cls, "stroke-width": (1 + 5 * e.n / maxN).toFixed(1) });
        path.append(s("title", {}, `${e.host} → ${e.dst === "everyday" ? "everyday web traffic" : e.dst}: ${e.n} connections by ${[...e.procs].join(", ")} on port ${[...e.ports].join(", ")}`));
        svg.append(path);
      });
      const info2 = d.DeviceInfo.reduce((m, x) => (m[x.DeviceName] = x, m), {});
      hosts.forEach((hn, i) => { const y = yH(i); svg.append(s("circle", { cx: xL, cy: y, r: 6, class: "node host " + (info2[hn].DeviceType === "DomainController" ? "dc" : info2[hn].DeviceType === "Server" ? "srv" : "ws") }), s("text", { x: xL - 12, y: y + 4, "text-anchor": "end", class: "ch-label" }, hn)); });
      dsts.forEach((dn, i) => { const y = yD(i); const cls = ti.has(dn) ? "bad" : wl.has(dn) ? "known" : dn === "everyday" ? "every" : "odd";
        const label = dn === "everyday" ? `everyday web (${everyday.size} addresses)` : dn + (ti.has(dn) ? `  TI: ${ti.get(dn).ThreatType}` : wl.has(dn) ? `  ${wl.get(dn).Category}` : "  unknown");
        svg.append(s("circle", { cx: xR, cy: y, r: 7, class: "node dst " + cls }), s("text", { x: xR + 14, y: y + 4, class: "ch-label" }, label)); });

      const st = Math.min(Math.max(state.netStep || 0, 0), WEB_STEPS.length - 1); const step = WEB_STEPS[st];
      return h("div", { class: "page" },
        h("div", { class: "pagehead" }, h("div", null, h("h1", null, "Network"),
          h("p", null, "How machines talk, and what that leaves in the logs. The map is drawn from the lab's synthetic connection logs; the walkthrough follows one click from typing an address to the traces a SOC can find."),
          h("p", null, "To see the same kinds of conversation packet by packet (the handshake, the DNS answer, the TLS server name, a beacon's rhythm), open ", h("a", { href: "#/packets" }, "Packets"), "."))),
        h("div", { class: "cards" },
          card({ title: "The lab network", term: "c2", wide: true, sub: "Internal machines (left) and where they connect (right). Line width is the number of connections. Everyday browser traffic is folded into one node.",
            body: h("div", null, svg, h("p", { class: "chart-note" }, h("span", { class: "lg bad" }), " threat intel  ", h("span", { class: "lg odd" }, ""), " unusual process or unknown destination  ", h("span", { class: "lg known" }), " watchlist (VPN, CDN)  ", h("span", { class: "lg every" }), " everyday web")),
            howto: [h("p", null, "Start with the red lines: machines talking to known-bad addresses. Then the black ones: connections made by something other than a browser or Teams (rundll32, powershell, an updater) to an address nobody vouches for. That is where beaconing hides."),
                    h("p", null, "Hover a line for the process and port. Hunt exercises h10 and h11 find the same things with queries.")] }),
          card({ title: "What happens when you open a website", term: "tcp", wide: true, sub: `Step ${st + 1} of ${WEB_STEPS.length}: ${step.t}`,
            body: h("div", { class: "webstep" },
              h("div", { class: "seg" }, WEB_STEPS.map((w, i) => h("button", { type: "button", class: "filter", "aria-pressed": String(i === st), onclick: () => { state.netStep = i; ev("net:step" + i); render(); } }, `${i + 1}. ${w.t}`))),
              seqDiagram(step),
              h("p", null, step.text), h("p", { class: "sees" }, h("b", null, "What the SOC can see: "), step.sees),
              h("p", { class: "faint" }, "Ideas: ", step.terms.map((t) => [term(t), " "]))) }),
          card({ title: "Ports and protocols worth knowing", term: "port", wide: true, sub: "The ones you will meet in alerts. Marked if they appear in this lab's connection logs.",
            body: h("div", { class: "scroll-x" }, h("table", { class: "data compact" }, h("thead", null, h("tr", null, h("th", null, "Port"), h("th", null, "Protocol"), h("th", null, "Service"), h("th", null, "Normal use"), h("th", null, "Why attackers like it"), h("th", null, "In lab"))),
              h("tbody", null, PORTS.map(([p, proto, svc, use, bad]) => { const n = d.DeviceNetworkEvents.filter((r) => r.RemotePort === p).length;
                return h("tr", null, h("td", { class: "mono" }, String(p)), h("td", null, proto), h("td", { class: "b" }, svc), h("td", null, use), h("td", { class: "faint" }, bad), h("td", { class: "num" }, n ? String(n) : "")); })))) }),
          card({ title: "The layers, and what each tool sees", term: "osi-model", wide: true, sub: "The four-layer internet model, with the security data each layer produces.",
            body: h("div", { class: "scroll-x" }, h("table", { class: "data compact" }, h("thead", null, h("tr", null, h("th", null, "Layer"), h("th", null, "What lives there"), h("th", null, "Security data"))),
              h("tbody", null, [["Application", "HTTP, DNS, SMTP, Kerberos, TLS", "Proxy logs, DNS logs, mail logs, sign-in logs, EDR"], ["Transport", "TCP and UDP, ports", "Firewall logs, flow records (five-tuple)"], ["Internet", "IP addresses, routing", "Router and firewall logs, IP reputation"], ["Link", "Ethernet, Wi-Fi, MAC addresses", "Switch and DHCP logs, network access control"]]
                .map((r) => h("tr", null, r.map((c, i) => h("td", { class: i === 0 ? "b" : "" }, c))))))) })));
    }
    function seqDiagram(step) {
      const NS = "http://www.w3.org/2000/svg"; const s = (tag, attrs, ...kids) => { const el = document.createElementNS(NS, tag); Object.entries(attrs || {}).forEach(([k, v]) => el.setAttribute(k, v)); kids.forEach((k) => el.append(k instanceof Node ? k : document.createTextNode(String(k)))); return el; };
      const W = 640, H = 60 + Math.max(1, step.msgs.length) * 42; const lanes = step.lanes; const x = (i) => lanes.length === 1 ? W / 2 : 90 + i * (W - 180) / (lanes.length - 1);
      const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, width: W, class: "chart seq", role: "img", "aria-label": step.t });
      lanes.forEach((l, i) => { svg.append(s("rect", { x: x(i) - 60, y: 6, width: 120, height: 26, rx: 2, class: "lane-box" }), s("text", { x: x(i), y: 24, "text-anchor": "middle", class: "lane-t" }, l), s("line", { x1: x(i), x2: x(i), y1: 32, y2: H - 6, class: "lane-line" })); });
      step.msgs.forEach(([a, b, label], j) => { const ia = lanes.indexOf(a), ib = lanes.indexOf(b); const y = 56 + j * 42; const x1 = x(ia), x2 = x(ib); const dir = x2 > x1 ? 1 : -1;
        svg.append(s("line", { x1, x2: x2 - dir * 8, y1: y, y2: y, class: "msg" }), s("path", { d: `M${x2},${y} l${-dir * 9},-5 v10 z`, class: "arrowhead" }), s("text", { x: (x1 + x2) / 2, y: y - 7, "text-anchor": "middle", class: "msg-t" }, label)); });
      if (!step.msgs.length) svg.append(s("text", { x: W / 2, y: 60, "text-anchor": "middle", class: "msg-t" }, "email → click → DNS → connection → process → URL"));
      return h("div", { class: "scroll-x" }, svg);
    }

    /* Open the Hunt page with a query already in the editor (used by SOP steps). */
    function openHunt(q) { HS.query = q; HS.result = null; HS.error = null; state.huntId = null; if (location.hash !== "#/hunt") location.hash = "#/hunt"; else render(); }
    return { hunt: renderHunt, cases: renderCases, toolbox: renderToolbox, network: renderNetwork, createCaseFromAlert, openHunt, allCases };
  };
})();
