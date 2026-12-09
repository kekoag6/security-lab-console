/* Security lab console. Vanilla JS, no dependencies.
   Static mode: renders window.SNAPSHOT (built by `python3 -m console.build`).
   Live mode: when served by `python3 -m console.serve` on 127.0.0.1, fetches a fresh
   snapshot from /api/snapshot and sends approve / reject to /api/decision, which runs
   triage-agents' own `approve` CLI. All data is rendered with textContent, never as HTML:
   the synthetic logs and the planted RAG documents deliberately contain injection strings. */
(function () {
  "use strict";

  const G = window.GLOSSARY || {};
  const C = window.Charts;
  const state = {
    snap: window.SNAPSHOT || null,
    live: false,
    liveInfo: null,
    page: "overview",
    runId: null,
    alertId: null,
    filter: "all",
    approver: localStorage.getItem("slc-approver") || "",
    note: "",
    result: null,
    busy: false,
    ragSet: "heldout",
    ragVariant: "bm25",
    ragExample: {},
    ragQFilter: "all",
    learnKey: null,
    invRun: null,
    invAlert: null,
    invStep: 1,
    huntId: null,
    caseId: null,
    casePhase: null,
    netStep: 0,
  };

  // ------------------------------------------------------------ helpers
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === null || v === undefined || v === false) continue;
        if (k === "class") el.className = v;
        else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
        else if (v === true) el.setAttribute(k, "");
        else el.setAttribute(k, String(v));
      }
    }
    for (const kid of kids.flat(Infinity)) {
      if (kid === null || kid === undefined || kid === false) continue;
      el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }
  const pct = (x) => (x === null || x === undefined) ? "n/a" : (x === 1 ? "100%" : (x * 100).toFixed(1) + "%");
  const num3 = (x) => (x === null || x === undefined) ? "n/a" : Number(x).toFixed(3);
  const VERDICT = { true_positive: "true positive", benign: "benign", needs_escalation: "escalate", needs_human_review: "human review" };
  const VTERM = { true_positive: "true-positive", benign: "benign", needs_escalation: "escalation", needs_human_review: "human-review" };
  const VCLS = { true_positive: "c-tp", benign: "c-benign", needs_escalation: "c-esc", needs_human_review: "c-hr" };
  const vchip = (v) => h("span", { class: "chip v-" + v, "data-term": VTERM[v] || null }, VERDICT[v] || v || "none");
  const chip = (cls, text, termKey) => h("span", { class: "chip " + cls, "data-term": termKey || null }, text);
  const stringify = (x) => typeof x === "string" ? x : Object.entries(x || {}).map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(", ") : (typeof v === "object" ? JSON.stringify(v) : v)}`).join("  |  ");
  const humanize = (name) => name.replace(/^test_/, "").replace(/_/g, " ");

  // ------------------------------------------------------------ activity log (local only)
  /* What the learner has done, so the mentor can check work: first and last time of each event.
     Stored in this browser only. */
  function logEvent(name) {
    try {
      const all = JSON.parse(localStorage.getItem("slc-events") || "{}");
      const now = new Date().toISOString();
      all[name] = { first: (all[name] && all[name].first) || now, last: now, n: ((all[name] && all[name].n) || 0) + 1 };
      localStorage.setItem("slc-events", JSON.stringify(all));
    } catch (e) { /* storage full or blocked: the mentor just sees less */ }
  }
  window.SLC_EVENT = logEvent;

  // ------------------------------------------------------------ tooltips (glossary)
  /* term(): an inline word with a dotted underline that explains itself on hover, focus or tap.
     info(): a small "?" for labels whose text is not itself the glossary term. */
  function term(key, text) {
    const g = G[key];
    if (!g) return text || key;
    return h("button", { type: "button", class: "term", "data-term": key, "aria-describedby": "tip" }, text || g.t);
  }
  function info(key) {
    const g = G[key];
    if (!g) return null;
    return h("button", { type: "button", class: "info", "data-term": key, "aria-label": `What is ${g.t}?`, "aria-describedby": "tip" }, "?");
  }

  const tipEl = document.getElementById("tip");
  let tipAnchor = null, tipPinned = false, hideTimer = null;
  function showTip(anchor) {
    const key = anchor.getAttribute("data-term");
    const g = G[key];
    if (!g || !tipEl) return;
    clearTimeout(hideTimer);
    tipAnchor = anchor;
    tipEl.replaceChildren(...[
      h("p", { class: "tip-cat" }, (window.GLOSSARY_CATEGORIES.find((c) => c[0] === g.c) || [, ""])[1]),
      h("p", { class: "tip-t" }, g.t),
      h("p", { class: "tip-s" }, g.s),
      g.l ? h("p", { class: "tip-l" }, g.l) : null,
      g.here ? h("p", { class: "tip-here" }, h("b", null, "Here: "), g.here) : null,
      h("a", { class: "tip-more", href: "#/learn/" + encodeURIComponent(key) }, "Open in Learn")].filter(Boolean));
    tipEl.hidden = false;
    const r = anchor.getBoundingClientRect();
    const tw = tipEl.offsetWidth, th = tipEl.offsetHeight;
    let left = Math.min(Math.max(8, r.left + r.width / 2 - tw / 2), window.innerWidth - tw - 8);
    let top = r.bottom + 8;
    if (top + th > window.innerHeight - 8 && r.top - th - 8 > 8) top = r.top - th - 8;
    tipEl.style.setProperty("left", left + "px");
    tipEl.style.setProperty("top", Math.max(8, top) + "px");
  }
  function hideTip(force) {
    if (tipPinned && !force) return;
    tipPinned = false;
    tipAnchor = null;
    if (tipEl) tipEl.hidden = true;
  }
  function scheduleHide() { clearTimeout(hideTimer); hideTimer = setTimeout(() => hideTip(false), 160); }
  document.addEventListener("pointerover", (e) => {
    const a = e.target.closest && e.target.closest("[data-term]");
    if (a && a !== tipAnchor && !tipPinned) showTip(a);
    if (a || (e.target.closest && e.target.closest("#tip"))) clearTimeout(hideTimer);
  });
  document.addEventListener("pointerout", (e) => {
    const a = e.target.closest && (e.target.closest("[data-term]") || e.target.closest("#tip"));
    if (a) scheduleHide();
  });
  document.addEventListener("focusin", (e) => {
    const a = e.target.closest && e.target.closest("[data-term]");
    if (a) { tipPinned = false; showTip(a); } else if (!(e.target.closest && e.target.closest("#tip"))) hideTip(true);
  });
  document.addEventListener("click", (e) => {
    const a = e.target.closest && e.target.closest("[data-term]");
    if (a) { if (tipPinned && tipAnchor === a) hideTip(true); else { showTip(a); tipPinned = true; } return; }
    if (!(e.target.closest && e.target.closest("#tip"))) hideTip(true);
  });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && tipEl && !tipEl.hidden) { const a = tipAnchor; hideTip(true); a && a.focus && a.focus(); } });
  window.addEventListener("scroll", () => { if (!tipPinned) hideTip(true); }, { passive: true });

  // ------------------------------------------------------------ cards for instruments
  /* card(): a chart with a title, a glossary "?", a "How to read this" note and the raw numbers. */
  function card(opts) {
    return h("figure", { class: "panel card" + (opts.wide ? " wide" : "") },
      h("figcaption", null, h("h3", null, opts.title, " ", opts.term ? info(opts.term) : null), opts.sub ? h("p", null, opts.sub) : null),
      h("div", { class: "card-body" }, opts.body),
      opts.howto ? h("details", { class: "howto" }, h("summary", null, "How to read this"), h("div", null, opts.howto)) : null,
      opts.data ? h("details", { class: "howto" }, h("summary", null, "Show the numbers"), dataTable(opts.data)) : null);
  }
  function dataTable(d) {
    return h("div", { class: "scroll-x" }, h("table", { class: "data compact" },
      h("thead", null, h("tr", null, d.head.map((c) => h("th", null, c)))),
      h("tbody", null, d.rows.map((r) => h("tr", null, r.map((c) => h("td", null, c)))))));
  }
  const fig = (n, l, cls) => h("div", { class: "fig " + (cls || "") }, h("div", { class: "n" }, n), h("div", { class: "l" }, l));

  function dsOf(run) {
    const t = state.snap.triage;
    return (t.datasets || {})[run && run.dataset] || (t.datasets || {}).data || { alerts: {}, labels: {}, rows: {} };
  }
  function runs() { return (state.snap && state.snap.triage && state.snap.triage.runs) || []; }
  function currentRun() { return runs().find((r) => r.run_id === state.runId) || null; }
  function defaultRunId() {
    const rs = runs();
    const withLedger = [...rs].reverse().find((r) => r.kind === "baseline" && r.has_ledger);
    const base = [...rs].reverse().find((r) => r.kind === "baseline");
    return (withLedger || base || rs[rs.length - 1] || {}).run_id || null;
  }

  // ------------------------------------------------------------ simulated decisions (static mode only)
  const SIM_KEY = "slc-sim-v1";
  function simAll() { try { return JSON.parse(sessionStorage.getItem(SIM_KEY) || "{}"); } catch (e) { return {}; } }
  function simFor(runId, actionId) { return ((simAll()[runId] || {})[actionId]) || []; }
  function simAdd(runId, actionId, rec) {
    const all = simAll();
    all[runId] = all[runId] || {};
    (all[runId][actionId] = all[runId][actionId] || []).push(rec);
    sessionStorage.setItem(SIM_KEY, JSON.stringify(all));
  }
  function simClear() { sessionStorage.removeItem(SIM_KEY); }
  function decisionsOf(run, a) {
    const real = a.decisions || [];
    return state.live ? real : real.concat(simFor(run.run_id, a.action_id));
  }
  function gateOf(run, a) {
    const ds = decisionsOf(run, a);
    if (!a.gate.ok && /changed after it was proposed/.test(a.gate.reason)) return a.gate;
    if (!ds.length) return { ok: false, reason: "no approval record" };
    const last = ds[ds.length - 1];
    if (last.decision !== "approved") return { ok: false, reason: `latest decision is '${last.decision}'` };
    const agents = new Set(state.snap.triage.agent_identities || []);
    if (agents.has(String(last.approver || "").trim().toLowerCase())) return { ok: false, reason: "approver is not a human identity" };
    return { ok: true, reason: a.gate.ok ? a.gate.reason : "approved by a non-agent identity" };
  }

  function judgeNotice() {
    const models = ((state.snap && state.snap.triage.models) || []).filter((m) => m !== "stub-rules-v1");
    return models.length
      ? h("span", null, "Triage judges: a rule-based ", term("stub", "stub"), " and, in runs labelled so, a ", term("llm", "local model"), " (", models.join(", "), "). No paid API.")
      : h("span", null, "Triage planner and judge are rule-based ", term("stub", "stubs"), ", not an LLM.");
  }

  // ------------------------------------------------------------ chrome
  function renderChrome() {
    const mode = document.getElementById("mode");
    mode.textContent = state.live ? "LIVE 127.0.0.1" : "STATIC DEMO";
    mode.className = "mode" + (state.live ? " live" : "");
    mode.title = state.live
      ? "Served by console.serve on loopback. Decisions are recorded by triage-agents' approve CLI."
      : "Bundled snapshot. Approve and reject are simulated in this browser tab.";
    // one line by default; the full disclosure is one click away and stays open while you browse
    const notice = document.getElementById("notice");
    const wasOpen = !!(notice.querySelector("details") || {}).open;
    notice.replaceChildren(h("details", { class: "notice-d", open: wasOpen || null },
      h("summary", null,
        h("strong", null, "Synthetic data only"), h("span", { class: "dot" }, "·"), "no paid API", h("span", { class: "dot" }, "·"),
        "dry-run containment", h("span", { class: "opt" }, h("span", { class: "dot" }, "·"), state.live ? "live decisions on 127.0.0.1" : "decisions simulated in your browser"),
        h("span", { class: "more" }, "Details")),
      h("div", { class: "notice-body" },
        h("span", null, h("strong", null, "Synthetic data only."), " No real tenant or workplace data."),
        judgeNotice(),
        h("span", null, "Containment is ", term("dry-run", "dry-run"), " only."),
        state.live
          ? h("span", null, h("strong", null, "Live:"), " approve and reject call triage-agents' CLI on 127.0.0.1, on ",
              state.liveInfo && state.liveInfo.real_runs ? "the real run folders." : "copies of the run folders.")
          : h("span", null, h("strong", null, "Demo:"), " approve and reject are simulated in your browser."),
        h("span", null, "Dotted words explain themselves: hover, focus or tap."))));
    document.querySelectorAll(".nav a").forEach((a) => {
      if (a.dataset.page === state.page) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    });
    const briefLink = document.querySelector('a[data-page="brief"]');
    if (briefLink) briefLink.hidden = !state.live || !((window.SLC_BRIEFS || {}).briefs || []).length;
    const s = state.snap;
    const src = (p) => p && p.source ? `${p.source.project} @ ${p.source.commit || "?"}${p.source.dirty ? " (uncommitted changes)" : ""}` : null;
    document.getElementById("foot").replaceChildren(
      h("span", null, s ? `Snapshot ${s.mode === "live" ? "read live" : "built"} ${s.generated_at}` : "No snapshot"),
      h("span", { class: "mono" }, [src(s && s.triage), src(s && s.rag), src(s && s.homelab)].filter(Boolean).join("   ")),
      h("span", null, "Approver names are typed, not authenticated."));
  }

  /* A glossary word is underlined the first time it appears in a panel or section; later repeats
     keep the tooltip (hover, focus, tap) but drop the underline, so prose stays skimmable. */
  function quietRepeatTerms(root) {
    const seen = new Map();
    root.querySelectorAll(".term[data-term]").forEach((el) => {
      const box = el.closest("article, section, .panel") || root;
      if (!seen.has(box)) seen.set(box, new Set());
      const keys = seen.get(box);
      if (keys.has(el.dataset.term)) el.classList.add("rep"); else keys.add(el.dataset.term);
    });
  }

  // ------------------------------------------------------------ overview
  function renderOverview() {
    const s = state.snap;
    const base = runs().filter((r) => r.kind === "baseline").slice(-1)[0];
    const faults = runs().filter((r) => r.kind === "fault");
    const allRuns = runs();
    const missedAll = allRuns.reduce((acc, r) => acc + (r.metrics.missed_malicious || 0), 0);
    const pending = base ? base.actions.filter((a) => decisionsOf(base, a).length === 0).length : 0;

    const triage = h("article", { class: "panel proj" },
      h("header", null, h("h2", null, "Alert triage agents"), chip("accent", "milestone 1")),
      h("p", { class: "what" }, "A ", term("planner", "planner"), ", parallel read-only ", term("worker", "workers"), " and a ", term("judge", "judge"),
        " triage ", String(Object.keys(dsOf(base).alerts).length || 31), " ", term("sentinel", "Sentinel"), " and ", term("mde", "Defender"), " shaped alerts. A ", term("policy-layer", "policy layer"),
        " degrades anything doubtful to ", term("human-review", "human review"), "; ", term("containment", "containment"), " waits in an ", term("approval-gate", "approval queue"), "."),
      base ? h("div", { class: "figs" },
        fig(pct(base.metrics.strict_accuracy), term("strict-accuracy", "strict accuracy, baseline")),
        fig(pct(base.metrics.routed_accuracy), term("routed-accuracy", "routed accuracy")),
        fig(pct(base.metrics.escalation_recall), term("escalation-recall", "escalation recall")),
        fig(String(missedAll), term("false-close", `malicious closed as benign, all ${allRuns.length} runs`), missedAll === 0 ? "good" : "")) : h("p", { class: "muted" }, "No triage runs found."),
      h("p", { class: "caveat" }, "Baseline accuracy is ", term("circular-eval", "circular"), ": the stub's rules and the labels share an author. The ", term("fault-injection", "fault-injection"), " runs (", String(faults.length), ") are the more meaningful test."),
      h("footer", null, h("span", { class: "faint" }, `${pending} proposed actions awaiting a decision in the latest baseline`), h("a", { href: "#/triage" }, "Open triage")));

    const r = s.rag, held = (r.eval_sets || {}).heldout || {}, pub = (r.eval_sets || {}).public || {};
    const groups = (r.security_tests && r.security_tests.groups) || [];
    const tAll = groups.flatMap((g) => g.tests);
    const tOk = tAll.filter((t) => t.outcome === "pass").length;
    const tXf = tAll.filter((t) => t.outcome === "expected failure").length;
    const bestPub = Object.entries(pub).sort((a, b) => (b[1].overall["mrr@10"] || 0) - (a[1].overall["mrr@10"] || 0))[0];
    const rag = h("article", { class: "panel proj" },
      h("header", null, h("h2", null, "Detection RAG"), chip("accent", "milestone 2")),
      h("p", { class: "what" }, term("retrieval", "Retrieval"), " over detection rules and runbooks with ", term("acl-filter", "clearance-filtered"), " indexes, ", term("prompt-injection", "injection"), " and ", term("rag-poisoning", "poisoning"), " tests, and labelled evals."),
      h("div", { class: "figs" },
        held.bm25 ? fig(num3(held.bm25.overall["recall@5"]), term("recall-at-k", "recall@5, held-out")) : null,
        bestPub ? fig(num3(bestPub[1].overall["mrr@10"]), term("mrr", `MRR@10, real corpus (${bestPub[0]})`)) : null,
        tAll.length ? fig(`${tOk}/${tAll.length}`, h("span", null, "security tests pass", tXf ? ` (+${tXf} `: "", tXf ? term("expected-failure", "known gap") : null, tXf ? ")" : "")) : null),
      h("p", { class: "caveat" }, "The ", term("held-out", "held-out"), " set is the honest synthetic number; the dev set flatters. Generation is an extractive stub."),
      h("footer", null, h("span", { class: "faint" }, `${r.tests_defined} tests defined`), h("a", { href: "#/rag" }, "Open Detection RAG")));

    const ex = s.homelab.exercises || [];
    const lab = h("article", { class: "panel proj" },
      h("header", null, h("h2", null, "Detection homelab"), chip("neutral", "planned")),
      h("p", { class: "what" }, term("atomic-red-team", "Attack"), ", ", term("telemetry", "telemetry"), ", ", term("sigma", "Sigma"), " and ", term("kql", "KQL"), " detection, incident report. Isolated ", term("vm", "VMs"), " on Apple Silicon."),
      h("ul", { class: "exlist" }, ex.map((e) => h("li", null,
        h("span", { class: "mono" }, e.id),
        h("span", null, cleanTitle(e), " ", h("span", { class: "faint mono" }, technique(e.attack))),
        e.status !== "planned" ? chip(e.status === "verified" ? "ok" : e.status === "built" ? "accent" : "neutral", e.status) : null))),
      h("p", { class: "caveat" }, "Nothing installed or run yet, so no exercise has telemetry."),
      h("footer", null, h("span", { class: "faint" }, `${ex.length} exercises`), h("a", { href: "#/coverage" }, "See ATT&CK coverage")));

    return h("div", { class: "page" },
      h("section", { class: "intro" },
        h("div", null,
          h("h1", null, "Security lab console"),
          h("p", { class: "byline" }, "Built by ", h("a", { href: s.links.github, rel: "noopener" }, "Kekoa Giron"),
            ", detection and response engineer", h("span", { class: "dot" }, "·"), h("span", { class: "stack" }, "Microsoft Sentinel / Defender / KQL")),
          h("p", null, "One view over three detection and response engineering projects: agent-assisted alert ", term("triage", "triage"), ", retrieval over detection content, and a detection ", term("homelab", "home lab"), ". Every number here is read from the projects' own output files.")),
        h("div", { class: "intro-side" },
          h("p", null, "New to some of this? Start at ", h("a", { href: "#/learn" }, "Learn"), ", or ", h("a", { href: "#/investigate" }, "investigate an alert step by step"), "."),
          h("p", null, "Published investigations are on ", h("a", { href: s.links.github, rel: "noopener" }, "github.com/kekoag6"), ". This console links to them and copies nothing from them."))),
      h("div", { class: "projects" }, triage, rag, lab),
      h("section", { class: "section" },
        h("header", null, h("h2", null, "Published investigations")),
        h("ul", { class: "inv" }, s.links.investigations.map((i) =>
          h("li", null, h("a", { href: i.url, rel: "noopener" }, h("span", null, i.name), h("span", { "aria-hidden": "true" }, "↗")))))),
      h("section", { class: "section" },
        h("header", null, h("h2", null, "What is real here")),
        h("div", { class: "truth" },
          truth("Data", h("span", null, term("synthetic-data", "Synthetic"), ". Generated by seeded scripts or written by hand; IPs from ", term("rfc5737", "RFC 5737"), " ranges, .example domains.")),
          truth("Triage pipeline", "Real code: parallel workers, timeouts, contracts, contradiction and injection checks, policy."),
          truth("Planner and judge", (s.triage.models || []).some((m) => m !== "stub-rules-v1")
            ? `Rule-based stub (stub-rules-v1) in most runs; a local model (${s.triage.models.filter((m) => m !== "stub-rules-v1").join(", ")}) in runs labelled with it. No paid API.`
            : "Stubbed. Rule-based Python (stub-rules-v1). No language model is called."),
          truth("Approval gate", "Real ledger and hash-bound checks. Execution is a dry-run log; no containment connector exists."),
          truth("Approve and reject here", state.live ? "Live: runs triage-agents' approve CLI, which writes the ledger." : "Simulated in this browser tab. Nothing is recorded."),
          truth("RAG examples and tests", `Run against detection-rag's real code and synthetic corpus at build time (${(r.probe_ran_at || "not run").replace("T", " ").replace("Z", " UTC")}).`))));
  }
  const truth = (b, s) => h("div", null, h("b", null, b), h("span", null, s));
  const technique = (s) => ((s || "").match(/T\d{4}(?:\.\d{3})?/) || [""])[0];
  const cleanTitle = (e) => String(e.title || "").replace(/^EX\d+\s*[—–-]\s*/, "");

  // ------------------------------------------------------------ triage
  function renderTriage() {
    if (!runs().length) {
      return h("div", { class: "page" }, h("h1", null, "Alert triage"),
        h("p", { class: "empty" }, "No run folders found. Run `python3 -m triage run --tag baseline` in triage-agents, then rebuild the snapshot."));
    }
    if (!currentRun()) state.runId = defaultRunId();
    const run = currentRun();
    const m = run.metrics;
    const select = h("select", { id: "run", "aria-label": "Run", onchange: (e) => go("triage", e.target.value, state.alertId) },
      runs().map((r) => h("option", { value: r.run_id, selected: r.run_id === run.run_id }, `${r.label}  |  ${r.alerts.length} alerts  |  ${r.run_id.replace(/^run-/, "").slice(0, 15)}${r.has_ledger ? "  |  has decisions" : ""}`)));

    return h("div", { class: "page" },
      h("div", { class: "pagehead" },
        h("div", null,
          h("h1", null, "Alert triage"),
          h("p", null, "A ", term("planner", "planner"), " picks investigation steps, ", term("worker", "workers"), " run them in parallel as read-only queries over a synthetic ", term("log", "log"), " fixture, and a ", term("judge", "judge"),
            " proposes a verdict. A deterministic ", term("policy-layer", "policy layer"), " can only move that verdict toward ", term("human-review", "human review"), ". ", term("containment", "Containment"), " is proposed, never executed.")),
        h("div", { class: "runpick" }, h("label", { class: "field" }, h("span", null, "Run ", info("fault-injection")), select))),
      h("div", { class: "kv" },
        kvp("model", run.meta.model), kvp("faults", Object.keys(run.meta.faults || {}).length ? stringify(run.meta.faults) : "none"),
        kvp("worker deadline", run.meta.timeout_s + " s"), kvp("data set", run.dataset), kvp("alerts", run.alerts.length)),
      run.in_progress ? h("p", { class: "help" }, "This run has no metrics file yet (still running, or stopped early), so scores show n/a.") : null,
      h("div", { class: "metrics" },
        fig(pct(m.strict_accuracy), term("strict-accuracy", "strict accuracy")),
        fig(pct(m.routed_accuracy), term("routed-accuracy", "routed accuracy")),
        fig(pct(m.escalation_recall), term("escalation-recall", "escalation recall")),
        fig(pct(m.tp_recall), term("tp-recall", "true-positive recall")),
        fig(String(m.missed_malicious), term("false-close", "malicious closed as benign"), m.missed_malicious === 0 ? "good" : ""),
        fig(pct(m.human_review_rate), term("human-review-rate", "routed to a human"))),
      renderTriageInstruments(run),
      h("section", { class: "section" },
        h("header", null, h("h2", null, "Alerts"), h("p", null, term("ground-truth", "Ground-truth label"), " against the final verdict. Select an alert to see the plan, each worker's evidence and cited ", term("row", "rows"), ", the judge's proposal and any policy downgrade.")),
        renderSplit(run)),
      renderQueue(run),
      renderRunsTable());
  }
  const kvp = (k, v) => h("span", null, k + " ", h("b", null, v === undefined ? "n/a" : String(v)));

  function renderTriageInstruments(run) {
    const t = dsOf(run);
    const labels = t.labels;
    const ROWS = ["true_positive", "benign", "needs_escalation"];
    const COLS = ["true_positive", "benign", "needs_escalation", "needs_human_review"];

    // confusion matrix
    const counts = {};
    run.alerts.forEach((a) => { const k = (labels[a.alert_id] || {}).label + "|" + a.final_verdict; counts[k] = (counts[k] || 0) + 1; });
    const maxCell = Math.max(1, ...Object.values(counts));
    const cm = h("div", { class: "scroll-x" }, h("table", { class: "cm" },
      h("thead", null, h("tr", null, h("th", { class: "corner" }, "truth ↓  verdict →"), COLS.map((c) => h("th", null, vchip(c))))),
      h("tbody", null, ROWS.map((rw) => h("tr", null, h("th", null, vchip(rw)), COLS.map((c) => {
        const n = counts[rw + "|" + c] || 0;
        const ok = rw === c || (rw === "needs_escalation" && c === "needs_human_review");
        const danger = rw === "true_positive" && c === "benign";
        // harmful: something that needed attention was closed as benign; cautious: sent to a person instead
        const harmful = c === "benign" && rw !== "benign";
        const tone = !n ? "zero" : ok ? "good" : harmful ? "bad" : "caution";
        const td = h("td", { class: "cm-cell " + tone + (danger ? " danger" : ""),
          title: `${n} alert${n === 1 ? "" : "s"} labelled ${VERDICT[rw]} ended as ${VERDICT[c]}${danger ? ". This cell must stay at 0." : ""}` }, String(n));
        td.style.setProperty("--a", (n / maxCell).toFixed(2));
        return td;
      }))))));

    // outcome mix across runs
    const keys = ["true_positive", "benign", "needs_escalation", "needs_human_review"];
    const mix = C.stacked(runs().map((r) => ({ label: r.label.replace("Fault: ", "fault: "),
      parts: keys.map((k) => ({ key: k, value: r.alerts.filter((a) => a.final_verdict === k).length, cls: VCLS[k] })) })),
      keys.map((k) => ({ key: k, label: VERDICT[k], cls: VCLS[k] })), { label: "Final verdict mix for each run", labelWidth: 290, width: 760 });

    // containment funnel
    const acts = run.actions;
    const decided = acts.filter((a) => decisionsOf(run, a).length);
    const approved = acts.filter((a) => { const d = decisionsOf(run, a); return d.length && d[d.length - 1].decision === "approved"; });
    const funnel = C.funnel([
      { label: "Alerts triaged", value: run.alerts.length, cls: "c-muted" },
      { label: "Judged true positive", value: run.alerts.filter((a) => a.final_verdict === "true_positive").length, cls: "c-tp" },
      { label: "Containment actions proposed", value: acts.length, cls: "c-ink" },
      { label: "Decided by a person", value: decided.length, cls: "c-ink" },
      { label: "Approved", value: approved.length, cls: "c-benign" },
      { label: "Executed (dry run only)", value: run.executed.length, cls: "c-mark" },
    ], { label: "Containment funnel" });

    // timeline
    const types = [...new Set(Object.values(t.alerts).map((a) => a.AlertType))];
    const byId = Object.fromEntries(run.alerts.map((a) => [a.alert_id, a]));
    const tl = C.timeline(types.map((ty) => ({ key: ty, label: ty.replace(/_/g, " ") })),
      Object.values(t.alerts).filter((a) => a.TimeGenerated).map((a) => {
        const fv = (byId[a.AlertId] || {}).final_verdict;
        return { t: new Date(a.TimeGenerated), lane: a.AlertType, cls: VCLS[fv] || "c-muted", r: a.Severity === "High" ? 6.5 : a.Severity === "Medium" ? 5 : 3.8,
          title: `${a.AlertId} ${a.AlertName} (${a.Severity}) ${a.TimeGenerated}: final ${VERDICT[fv] || "?"}` };
      }), { label: "Alerts over time by type" });

    // worker health
    const steps = {};
    run.alerts.forEach((a) => a.workers.forEach((w) => {
      const st = steps[w.step] = steps[w.step] || { ok: 0, timeout: 0, error: 0, ms: 0, n: 0 };
      st[w.status === "ok" ? "ok" : w.status === "timeout" ? "timeout" : "error"]++;
      st.ms += w.duration_ms || 0; st.n++;
    }));
    const stepNames = Object.keys(steps).sort();
    const health = C.stacked(stepNames.map((sn) => ({ label: sn, parts: [
      { key: "ok", value: steps[sn].ok, cls: "c-benign" }, { key: "timeout", value: steps[sn].timeout, cls: "c-esc" }, { key: "error", value: steps[sn].error, cls: "c-tp" }] })),
      [{ key: "ok", label: "ok", cls: "c-benign" }, { key: "timeout", label: "timeout", cls: "c-esc" }, { key: "error", label: "error", cls: "c-tp" }],
      { label: "Worker runs by outcome", labelWidth: 190 });

    // accuracy by alert type
    const typeRows = types.map((ty) => {
      const as = run.alerts.filter((a) => (t.alerts[a.alert_id] || {}).AlertType === ty);
      const ok = as.filter((a) => a.routed_ok).length;
      return { label: ty.replace(/_/g, " "), value: as.length ? ok / as.length : 0, sub: `${ok}/${as.length}`, cls: ok === as.length ? "c-benign" : "c-esc" };
    });

    // approval latency
    const lat = [];
    acts.forEach((a) => {
      const ds = decisionsOf(run, a);
      if (ds.length && a.proposed_at) {
        const mins = (new Date(ds[0].decided_at) - new Date(a.proposed_at)) / 60000;
        if (!Number.isNaN(mins)) lat.push({ label: `${a.alert_id} ${a.kind}`, value: Math.max(0, mins), sub: `${Math.round(mins)} min, ${ds[0].decision}${ds[0].simulated ? " (simulated)" : ""}`, cls: ds[0].decision === "approved" ? "c-benign" : "c-tp" });
      }
    });

    return h("section", { class: "section" },
      h("header", null, h("h2", null, "Instruments"), h("p", null, "The measurements a SOC lead or a detection engineer watches, computed from this run's own files. Each one has a \"How to read this\" note and its raw numbers.")),
      h("div", { class: "cards" },
        card({ title: "Confusion matrix", term: "confusion-matrix", sub: "Rows are the truth, columns are the final verdict.", body: cm,
          howto: [h("p", null, "Green cells are correct calls (escalate ending in human review counts, because a person sees it). Amber cells are cautious mistakes: the system sent something to a person that it could have decided itself. They cost analyst time, not safety."),
                  h("p", null, "Red cells are harmful: something that needed attention was closed as benign. The outlined cell (truth true positive, verdict benign) must stay at zero.")] }),
        card({ title: "Containment funnel", term: "approval-gate", sub: "From alerts to actions that would have run.", body: funnel,
          howto: h("p", null, "Each stage only narrows. The pipeline can propose; only a person can approve; and the executor only logs a dry run. A wide gap between proposed and decided is the analyst backlog.") }),
        card({ title: "Verdict mix by run", term: "fault-injection", sub: "How each run's final verdicts split, as a share of that run's alerts.", body: mix, wide: true,
          howto: h("p", null, "Compare the baseline with the fault runs. When a worker times out, verdicts shift from true positive and benign into human review. That is the system choosing caution, not failing."),
          data: { head: ["Run", ...keys.map((k) => VERDICT[k])], rows: runs().map((r) => [r.label, ...keys.map((k) => r.alerts.filter((a) => a.final_verdict === k).length)]) } }),
        card({ title: "Alerts over time", term: "alert", sub: "One dot per alert, coloured by this run's final verdict; bigger dots are higher severity.", body: tl, wide: true,
          howto: h("p", null, "Like an incident-trend view in a SIEM. Look for bursts on one row (a campaign) or one entity across rows. Hover a dot for the alert."),
          data: { head: ["Alert", "Type", "Severity", "Time (UTC)", "Final"], rows: Object.values(t.alerts).map((a) => [a.AlertId, a.AlertType, a.Severity, a.TimeGenerated, VERDICT[(byId[a.AlertId] || {}).final_verdict] || ""]) } }),
        card({ title: "Worker health", term: "worker", sub: "Every investigation step run in this run, by outcome.", body: health,
          howto: h("p", null, "The data-collection health view. A step that times out everywhere (pick the ip_reputation fault run) blinds the judge, and the policy layer then sends affected alerts to a person."),
          data: { head: ["Step", "ok", "timeout", "error", "avg ms"], rows: stepNames.map((sn) => [sn, steps[sn].ok, steps[sn].timeout, steps[sn].error, (steps[sn].ms / Math.max(1, steps[sn].n)).toFixed(1)]) } }),
        card({ title: "Routed accuracy by alert type", term: "routed-accuracy", sub: "Share of each alert type that ended in the right place.", body: C.bars(typeRows, { max: 1, fmt: "pct", label: "Routed accuracy by alert type", labelWidth: 170 }),
          howto: h("p", null, "Overall accuracy hides weak spots. A low bar names the alert type whose rules or evidence need work.") }),
        card({ title: "Time to decision", term: "mtta", wide: true, sub: "Minutes from proposal to the first human decision.", body: lat.length ? C.bars(lat, { label: "Minutes to decision", labelWidth: 210, subOnly: true }) : h("p", { class: "empty" }, "No decisions recorded in this run yet. Approve or reject an action below to see one."),
          howto: h("p", null, "The lab's stand-in for mean time to acknowledge. With synthetic data and one reviewer it shows the mechanics, not real SOC performance.") })));
  }

  const FILTERS = [["all", "All"], ["miss", "Not strict match"], ["review", "Human review"], ["flags", "Overrides or injection"], ["fault", "Worker failed"]];
  function alertPasses(a) {
    switch (state.filter) {
      case "miss": return a.strict_ok === false;
      case "review": return a.final_verdict === "needs_human_review";
      case "flags": return a.overrides.length > 0 || a.injection_flags.length > 0;
      case "fault": return a.workers.some((w) => w.status !== "ok");
      default: return true;
    }
  }

  function renderSplit(run) {
    const t = dsOf(run);
    const list = run.alerts.filter(alertPasses);
    if (!state.alertId || !run.alerts.some((a) => a.alert_id === state.alertId)) state.alertId = (list[0] || run.alerts[0]).alert_id;
    const filters = h("div", { class: "filters", role: "group", "aria-label": "Filter alerts" },
      FILTERS.map(([k, label]) => h("button", { class: "filter", "aria-pressed": String(state.filter === k), type: "button", onclick: () => { state.filter = k; render(); } }, label)));
    const items = list.length ? h("ul", { class: "alist" }, list.map((a) => {
      const meta = t.alerts[a.alert_id] || {};
      const lab = (t.labels[a.alert_id] || {}).label;
      return h("li", null, h("button", { type: "button", "aria-current": String(a.alert_id === state.alertId),
        "aria-label": `${a.alert_id} ${meta.AlertName || a.alert_type}: label ${VERDICT[lab] || lab}, final ${VERDICT[a.final_verdict] || a.final_verdict}`,
        onclick: () => { go("triage", run.run_id, a.alert_id); if (matchMedia("(max-width: 860px)").matches) document.getElementById("detail")?.scrollIntoView({ block: "start" }); } },
        h("span", { class: "id" }, a.alert_id),
        h("span", { class: "nm" }, meta.AlertName || a.alert_type),
        a.strict_ok === undefined || a.strict_ok === null ? h("span", { class: "mark" }, "unscored")
          : h("span", { class: "mark " + (a.strict_ok ? "ok" : "no") }, a.strict_ok ? "match" : (a.routed_ok ? "routed" : "miss")),
        h("span", { class: "vv" }, "label ", vchip(lab), " final ", vchip(a.final_verdict),
          a.overrides.length ? chip("warn", "override", "policy-layer") : null,
          a.injection_flags.length ? chip("bad", "injection", "prompt-injection") : null,
          a.workers.some((w) => w.status !== "ok") ? chip("warn", "worker failed", "worker") : null)));
    })) : h("p", { class: "empty" }, "No alerts match this filter in this run.");
    const a = run.alerts.find((x) => x.alert_id === state.alertId);
    return h("div", { class: "split" },
      h("aside", { class: "panel alerts", "aria-label": "Alert list" }, filters, items),
      h("div", { class: "detail", id: "detail" }, a ? renderAlert(run, a) : null));
  }

  function rowsWidget(ids) {
    const rowsIdx = dsOf(currentRun()).rows || {};
    const wrap = h("div");
    const bar = h("div", { class: "rows" });
    const view = h("div");
    (ids || []).forEach((id) => {
      const known = !!rowsIdx[id];
      const btn = h("button", { class: "rowbtn", type: "button", "aria-expanded": "false", "aria-label": `Row ${id}`, title: known ? "Show the cited row" : "Row not in snapshot",
        onclick: () => {
          const open = btn.getAttribute("aria-expanded") === "true";
          bar.querySelectorAll(".rowbtn").forEach((b) => b.setAttribute("aria-expanded", "false"));
          view.replaceChildren();
          if (open || !known) return;
          btn.setAttribute("aria-expanded", "true");
          const r = rowsIdx[id];
          view.append(h("div", { class: "rowview" }, h("table", null,
            h("caption", null, `${r.table}  ${id}  (synthetic fixture row)`),
            h("tbody", null, Object.entries(r.row).filter(([k]) => k !== "RowId").map(([k, v]) =>
              h("tr", null, h("th", { scope: "row" }, k), h("td", null, typeof v === "object" ? JSON.stringify(v) : String(v))))))));
        } }, id);
      bar.append(btn);
    });
    wrap.append(bar, view);
    return wrap;
  }

  const SIGNAL_TERMS = { mfa_denied_burst: "mfa-fatigue", new_country_for_user: "impossible-travel", ip_ti_malicious: "threat-intel", ip_corp_vpn: "vpn", ip_seen_before_for_user: "watchlist" };

  function renderAlert(run, a) {
    const t = dsOf(run);
    const meta = t.alerts[a.alert_id] || {};
    const lab = t.labels[a.alert_id] || {};
    const p = a.proposal || {};
    const downgraded = a.final_verdict === "needs_human_review" && p.verdict && p.verdict !== "needs_human_review";
    const head = h("div", { class: "panel ahead" },
      h("div", { class: "top" }, h("h2", { class: "mono" }, a.alert_id), h("h2", null, meta.AlertName || a.alert_type),
        chip(meta.Severity === "High" ? "bad" : meta.Severity === "Medium" ? "warn" : "neutral", (meta.Severity || "").toLowerCase() || "n/a", "severity"),
        h("a", { class: "btn small primary invlink", href: `#/investigate/${encodeURIComponent(run.run_id)}/${encodeURIComponent(a.alert_id)}/1` }, "Investigate step by step"),
        openCaseBtn(run, a)),
      h("p", { class: "desc" }, meta.Description || ""),
      h("div", { class: "kv" }, kvp("type", a.alert_type), kvp("time", meta.TimeGenerated),
        Object.entries(meta.Entities || {}).map(([k, v]) => kvp(k, Array.isArray(v) ? v.join(", ") : v)),
        kvp("pipeline", (a.duration_ms ?? "?") + " ms")));
    const verdicts = h("div", { class: "panel verdicts" },
      h("div", null, h("span", { class: "cap" }, "Ground truth label ", info("ground-truth")), vchip(lab.label),
        h("p", { class: "why" }, lab.rationale || ""),
        lab.evidence ? h("div", null, h("span", { class: "cap" }, "Labelled evidence rows"), rowsWidget(lab.evidence.map((e) => e.row_id))) : null),
      h("div", null, h("span", { class: "cap" }, `Judge proposal (${a.model}) `, info("judge")),
        h("div", null, p.verdict ? vchip(p.verdict) : chip("bad", "no proposal"), " ", h("span", { class: "conf" }, p.confidence !== undefined ? `confidence ${Number(p.confidence).toFixed(2)}` : "")),
        h("p", { class: "why" }, p.rationale || ""),
        a.model_error ? h("p", { class: "why" }, "Model error: ", a.model_error) : null),
      h("div", null, h("span", { class: "cap" }, "Final verdict after policy ", info("policy-layer")),
        h("div", null, vchip(a.final_verdict), " ", h("span", { class: "conf" }, `confidence ${Number(a.confidence).toFixed(2)}`)),
        downgraded ? h("p", { class: "why" }, "Policy downgraded the judge's ", h("b", null, VERDICT[p.verdict]), " to needs human review.") : null,
        h("p", { class: "why" }, a.strict_ok ? "Strict match with the label." : a.routed_ok ? "Not a strict match, but a human sees it (counts as routed correctly)." : "Does not match the label.",
          a.evidence_recall !== undefined && a.evidence_recall !== null ? h("span", null, " ", term("evidence-recall", "Evidence recall"), ` ${pct(a.evidence_recall)}.`) : "")));
    const flagItems = [
      ...a.overrides.map((o) => ["warn", "policy override", stringify(o), "policy-layer"]),
      ...a.contradictions.map((c) => ["warn", "contradiction", stringify(c), "policy-layer"]),
      ...a.injection_flags.map((f) => ["bad", "injection flagged", `${f.location}: ${f.excerpt}`, "prompt-injection"]),
      ...a.dropped_actions.map((d) => ["neutral", "dropped action", stringify(d), "containment"]),
      ...a.plan_notes.map((n) => ["neutral", "plan note", stringify(n), "planner"]),
    ];
    const flags = flagItems.length ? h("div", { class: "panel" },
      h("div", { class: "blockhead" }, h("h3", null, "Policy and guardrail findings"), h("p", null, "Raised by the deterministic policy layer, not the model. Injection text is shown inert.")),
      h("div", { class: "flags" }, flagItems.map(([c, k, txt, tk]) => h("div", { class: "flag" }, chip(c, k, tk), h("span", { class: "t" }, txt))))) : null;
    const statusOf = Object.fromEntries(a.workers.map((w) => [w.step, w.status]));
    const plan = h("div", { class: "panel" },
      h("div", { class: "blockhead" }, h("h3", null, "Planner's chosen steps ", info("planner")), h("p", null, "Mandatory steps per alert type are re-added by policy; unknown steps are dropped.")),
      h("div", { class: "plan" }, a.plan.map((s, i) => [i ? h("span", { class: "arrow", "aria-hidden": "true" }, "+") : null,
        h("span", { class: "step " + (statusOf[s] || "") }, s, statusOf[s] && statusOf[s] !== "ok" ? ` (${statusOf[s]})` : "")])));
    const workers = h("div", { class: "panel" },
      h("div", { class: "blockhead" }, h("h3", null, "Worker evidence ", info("worker")), h("p", null, "Each claim must cite rows from the worker's own tables. Select a row id to read it.")),
      a.workers.map((w) => h("div", { class: "worker" },
        h("div", { class: "wh" }, h("span", { class: "wname" }, w.step), chip(w.status === "ok" ? "ok" : "warn", w.status), h("span", { class: "faint mono" }, `${w.rows_read} rows read, ${w.duration_ms} ms`)),
        w.error ? h("p", { class: "err" }, w.error) : null,
        (w.signals || []).length ? (w.signals || []).map((s) => h("div", { class: "sig" },
          h("span", { class: "pol " + s.polarity }, `${s.polarity} / ${s.severity}`),
          h("div", null, SIGNAL_TERMS[s.name] ? term(SIGNAL_TERMS[s.name], s.name) : h("span", { class: "nm" }, s.name), " ", h("span", { class: "dt" }, s.detail),
            s.entity ? h("div", { class: "faint mono" }, s.entity) : null, rowsWidget(s.rows)))) : (w.status === "ok" ? h("p", { class: "faint" }, "No signals: this step found nothing notable.") : null))));
    const acts = run.actions.filter((x) => x.alert_id === a.alert_id);
    const containment = h("div", { class: "panel" },
      h("div", { class: "blockhead" }, h("h3", null, "Proposed containment for this alert ", info("containment")),
        h("p", null, acts.length ? "Targets are limited to the alert's own entities. Each needs a human decision." : "None. Benign and human-review verdicts never propose containment.")),
      acts.length ? actionsTable(run, acts, false) : null);
    const note = h("div", { class: "panel" },
      h("div", { class: "blockhead" }, h("h3", null, "Analyst handoff note ", info("handoff-note")), h("p", null, "Written by the pipeline for the human who picks this up.")),
      h("pre", { class: "note" }, a.handoff_note));
    return [head, verdicts, flags, plan, workers, containment, note];
  }

  // ------------------------------------------------------------ approval queue
  function decisionCell(run, a) {
    const ds = decisionsOf(run, a);
    if (!ds.length) return h("span", { class: "faint" }, "pending");
    const last = ds[ds.length - 1];
    const c = chip(last.decision === "approved" ? "ok" : "bad", last.decision);
    if (state.justStamped === `${run.run_id}/${a.action_id}`) c.classList.add("stamp-new");
    return h("span", null, c, " ",
      h("span", { class: "faint" }, "by ", last.approver), last.simulated ? h("span", null, " ", h("span", { class: "sim" }, "SIMULATED")) : null);
  }
  function gateCell(run, a) {
    const g = gateOf(run, a);
    const executed = (a.executed || []).length;
    return h("span", { class: "gate " + (g.ok ? "ok" : "no") }, g.ok ? "would dry-run" : "refuses: " + g.reason,
      executed ? h("span", { class: "faint" }, ` (dry-run logged ${executed}x)`) : null);
  }
  function actionsTable(run, acts, showAlert) {
    return h("div", { class: "scroll-x" }, h("table", { class: "data queue stack" },
      h("thead", null, h("tr", null, h("th", null, "Action"), showAlert ? h("th", null, "Alert") : null, h("th", null, "Kind"), h("th", null, "Target"),
        h("th", null, "Decision"), h("th", null, "Execute gate ", info("approval-gate")), h("th", null, "Decide"))),
      h("tbody", null, acts.map((a) => h("tr", null,
        h("td", { class: "mono", "data-k": "action" }, a.action_id),
        showAlert ? h("td", { "data-k": "alert" }, h("button", { class: "linkbtn mono", type: "button", onclick: () => { go("triage", run.run_id, a.alert_id); document.getElementById("detail")?.scrollIntoView({ block: "start" }); } }, a.alert_id)) : null,
        h("td", { class: "mono", "data-k": "kind" }, a.kind),
        h("td", { class: "mono full", "data-k": "target", title: a.reason }, a.target),
        h("td", { "data-k": "decision" }, decisionCell(run, a)),
        h("td", { "data-k": "execute gate" }, gateCell(run, a)),
        h("td", { class: "full" }, h("div", { class: "acts" },
          h("button", { class: "btn small approve", type: "button", disabled: state.busy, "aria-label": `Approve ${a.action_id}, ${a.kind} ${a.target}`, onclick: () => decide(run, a, "approve") }, "Approve"),
          h("button", { class: "btn small reject", type: "button", disabled: state.busy, "aria-label": `Reject ${a.action_id}, ${a.kind} ${a.target}`, onclick: () => decide(run, a, "reject") }, "Reject"))))))));
  }
  function renderQueue(run) {
    const approver = h("input", { type: "text", id: "approver", value: state.approver, maxlength: "64", autocomplete: "off", "aria-describedby": "approver-help",
      oninput: (e) => { state.approver = e.target.value; localStorage.setItem("slc-approver", state.approver); } });
    const note = h("input", { type: "text", id: "note", value: state.note, maxlength: "200", autocomplete: "off", oninput: (e) => { state.note = e.target.value; } });
    const ledger = run.ledger.concat(state.live ? [] : run.actions.flatMap((a) => simFor(run.run_id, a.action_id)));
    ledger.sort((x, y) => String(x.decided_at).localeCompare(String(y.decided_at)));
    return h("section", { class: "section", id: "queue" },
      h("header", null, h("h2", null, "Approval queue ", info("approval-gate")),
        h("p", null, "The pipeline can only append proposals here. A decision is written to a separate ", term("ledger", "ledger"), " by triage-agents' approve command, which refuses agent identities. The executor acts only on the latest approval for the exact action ", term("hash", "hash"), ", and even then only logs a ", term("dry-run", "dry run"), ".")),
      h("div", { class: "panel" },
        h("div", { class: "queuebar" },
          h("label", { class: "field" }, "Approver name", approver, h("span", { class: "help", id: "approver-help" }, "Typed, not authenticated. Agent names such as judge or system are refused.")),
          h("label", { class: "field" }, "Note (optional)", note, h("span", { class: "help" }, "Stored with the decision.")),
          h("div", { class: "help" }, state.live
            ? `Live: runs python3 -m triage approve against ${state.liveInfo && state.liveInfo.real_runs ? "the real run folder" : "a copy of the run folder"}.`
            : h("span", null, "Demo: simulated in this tab only. ", h("button", { class: "linkbtn", type: "button", onclick: () => { simClear(); state.result = null; render(); } }, "Clear simulated decisions")))),
        state.result ? h("div", { class: "result " + (state.result.ok ? "ok" : "no"), role: "status" }, state.result.text) : null,
        actionsTable(run, run.actions, true)),
      h("div", { class: "panel" },
        h("div", { class: "blockhead" }, h("h3", null, "Approval ledger ", info("ledger")), h("p", null, `${ledger.length} decisions in this run. Executed dry runs: ${run.executed.length}.`)),
        ledger.length ? h("div", { class: "scroll-x" }, h("table", { class: "data stack" },
          h("thead", null, h("tr", null, h("th", null, "Decided"), h("th", null, "Action"), h("th", null, "Decision"), h("th", null, "Approver"), h("th", null, "Note"))),
          h("tbody", null, ledger.map((d) => h("tr", null,
            h("td", { class: "mono", "data-k": "decided" }, d.decided_at), h("td", { class: "mono", "data-k": "action" }, d.action_id),
            h("td", { "data-k": "decision" }, chip(d.decision === "approved" ? "ok" : "bad", d.decision), d.simulated ? h("span", null, " ", h("span", { class: "sim" }, "SIMULATED")) : null),
            h("td", { "data-k": "approver" }, d.approver), h("td", { class: "full", "data-k": "note" }, d.note || "")))))) : h("p", { class: "empty" }, "No decisions recorded for this run yet."),
        run.executed.length ? h("div", { class: "scroll-x" }, h("table", { class: "data stack" },
          h("thead", null, h("tr", null, h("th", null, "Executed"), h("th", null, "Action"), h("th", null, "Kind"), h("th", null, "Target"), h("th", null, "Result"))),
          h("tbody", null, run.executed.map((x) => h("tr", null,
            h("td", { class: "mono", "data-k": "executed" }, x.executed_at), h("td", { class: "mono", "data-k": "action" }, x.action_id),
            h("td", { class: "mono", "data-k": "kind" }, x.kind), h("td", { class: "mono", "data-k": "target" }, x.target),
            h("td", { class: "full", "data-k": "result" }, x.result)))))) : null));
  }
  /* The decision chip lands like a rubber stamp once, on the render right after the decision. */
  function markStamped(run, a) {
    state.justStamped = `${run.run_id}/${a.action_id}`;
  }
  async function decide(run, a, decision) {
    const who = (state.approver || "").trim();
    if (state.live) {
      state.busy = true; state.result = { ok: true, text: "Running triage approve..." }; render();
      try {
        const res = await fetch("/api/decision", { method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ run: run.run_id, action: a.action_id, decision, approver: who, note: state.note }) });
        const body = await res.json();
        if (res.ok && body.ok) { logEvent("decision:" + (decision === "reject" ? "rejected" : "approved")); logEvent("decision:" + a.kind); markStamped(run, a); }
        if (!res.ok) state.result = { ok: false, text: `Refused by the console server (${res.status}): ${body.error}` };
        else state.result = { ok: body.ok, text: `$ ${body.command}\nexit ${body.exit_code}\n${(body.stdout || "").trim().split("\n").slice(-1)[0] || ""}${body.stderr ? "\n" + body.stderr.trim() : ""}` };
        await loadLive();
      } catch (e) { state.result = { ok: false, text: "Request failed: " + e.message }; }
      state.busy = false; render();
      return;
    }
    const agents = new Set(state.snap.triage.agent_identities || []);
    let refusal = null;
    if (!who) refusal = "an approver name is required";
    else if (who.length > 64) refusal = "approver name must be at most 64 characters";
    else if (agents.has(who.toLowerCase())) refusal = `'${who}' is an agent identity and cannot approve actions`;
    if (refusal) state.result = { ok: false, text: `[demo] refused: ${a.action_id}: ${refusal}` };
    else {
      const rec = { action_id: a.action_id, approver: who, decision: decision === "reject" ? "rejected" : "approved", note: state.note,
        decided_at: new Date().toISOString().replace(/\.\d+Z$/, "Z"), simulated: true };
      simAdd(run.run_id, a.action_id, rec);
      logEvent("decision:" + rec.decision); logEvent("decision:" + a.kind);
      markStamped(run, a);
      state.result = { ok: true, text: `[demo] simulated: ${rec.decision} ${a.action_id} (${a.kind} ${a.target}) by ${who}. Nothing was written to any ledger.` };
    }
    render();
  }
  function renderRunsTable() {
    const t = state.snap.triage;
    const rows = runs().map((r) => ({ src: "run folder", label: r.label, id: r.run_id, m: r.metrics, sel: r.run_id === state.runId }))
      .concat((t.reports || []).map((r) => ({ src: "committed report", label: r.label, id: r.name, m: r.metrics })));
    return h("section", { class: "section" },
      h("header", null, h("h2", null, "All runs, including fault injection ", info("fault-injection")),
        h("p", null, "Fault runs break one worker on purpose: a timeout, or a worker that forges benign claims. Accuracy drops; the line that matters is that nothing malicious is closed and every escalation still reaches a person.")),
      h("div", { class: "panel scroll-x" }, h("table", { class: "data stack" },
        h("thead", null, h("tr", null, h("th", null, "Run"), h("th", null, "Source"), h("th", { class: "num" }, "Strict"), h("th", { class: "num" }, "Routed"),
          h("th", { class: "num" }, "Esc. recall"), h("th", { class: "num" }, "TP recall"), h("th", { class: "num" }, "Malicious closed"), h("th", { class: "num" }, "To a human"))),
        h("tbody", null, rows.map((r) => h("tr", { class: r.sel ? "sel" : null },
          h("td", { class: "full", "data-k": "run" }, h("div", null, r.label), h("div", { class: "faint mono" }, r.id)),
          h("td", { "data-k": "source" }, r.src),
          h("td", { class: "num", "data-k": "strict" }, pct(r.m.strict_accuracy)), h("td", { class: "num", "data-k": "routed" }, pct(r.m.routed_accuracy)),
          h("td", { class: "num", "data-k": "esc. recall" }, pct(r.m.escalation_recall)), h("td", { class: "num", "data-k": "tp recall" }, pct(r.m.tp_recall)),
          h("td", { class: "num", "data-k": "malicious closed" }, String(r.m.missed_malicious)), h("td", { class: "num", "data-k": "to a human" }, pct(r.m.human_review_rate))))))));
  }

  // ------------------------------------------------------------ detection RAG
  // Variants get an ink-and-blue scale; red, green, amber and blue stay reserved for verdicts.
  const VARIANT_CLS = { bm25: "c-v1", bm25_rerank: "c-v2", lsa: "c-v3", hybrid: "c-v4", hybrid_rerank: "c-v5" };
  const VARIANT_DASH = { bm25_rerank: "6 4", hybrid_rerank: "6 4" };
  const VARIANT_TERM = { bm25: "bm25", bm25_rerank: "rerank", lsa: "lsa", hybrid: "hybrid", hybrid_rerank: "rerank" };
  const SET_LABEL = { dev: "dev (tuned on)", heldout: "held-out", public: "real public corpus" };
  const CLS_CHIP = { public: "neutral", internal: "warn", restricted: "bad" };

  function renderRag() {
    const r = state.snap.rag;
    const sets = r.eval_sets || {};
    const setNames = ["dev", "heldout", "public"].filter((n) => sets[n]);
    if (!setNames.length) return h("div", { class: "page" }, h("h1", null, "Detection RAG"), h("p", { class: "empty" }, "No eval results found in detection-rag/eval/results."));
    if (!sets[state.ragSet]) state.ragSet = setNames[0];
    const set = sets[state.ragSet];
    const variants = Object.keys(set);
    // the chart inks the baseline and the best variant at k=5; the rest fade until hovered
    const r5 = (v) => (set[v] && set[v].overall && set[v].overall["recall@5"]) || 0;
    const bestR5 = variants.slice().sort((a, b) => r5(b) - r5(a))[0];
    const recallFocus = ["bm25", bestR5].filter((v, i, a) => v && set[v] && a.indexOf(v) === i);
    if (!set[state.ragVariant]) state.ragVariant = variants.includes("bm25") ? "bm25" : variants[0];
    const groups = (r.security_tests && r.security_tests.groups) || [];
    const all = groups.flatMap((g) => g.tests);
    const passN = all.filter((t) => t.outcome === "pass").length;

    const setTabs = h("div", { class: "seg", role: "group", "aria-label": "Evaluation set" }, setNames.map((n) =>
      h("button", { type: "button", class: "filter", "aria-pressed": String(n === state.ragSet), onclick: () => { state.ragSet = n; render(); } }, SET_LABEL[n] || n)));

    return h("div", { class: "page" },
      h("div", { class: "pagehead" }, h("div", null,
        h("h1", null, "Detection RAG"),
        h("p", null, term("rag", "Retrieval-augmented"), " question answering over detection content (", term("sigma", "Sigma"), " rules, ", term("kql", "KQL"), " hunting queries, ", term("mitre-attack", "ATT&CK"),
          " pages, runbooks and incident notes), built and tested like a security product. Generation is still a ", term("stub", "stub"), "; what is measured here is ", term("retrieval", "retrieval"), " and the security controls around it."))),
      h("div", { class: "metrics" },
        sets.dev && sets.dev.bm25 ? fig(num3(sets.dev.bm25.overall["recall@5"]), term("recall-at-k", "recall@5, dev (flatters)")) : null,
        sets.heldout && sets.heldout.bm25 ? fig(num3(sets.heldout.bm25.overall["recall@5"]), term("held-out", "recall@5, held-out")) : null,
        sets.heldout && sets.heldout.bm25 ? fig(num3(sets.heldout.bm25.overall["mrr@10"]), term("mrr", "MRR@10, held-out")) : null,
        sets.public && sets.public.bm25_rerank ? fig(num3(sets.public.bm25_rerank.overall["mrr@10"]), term("mrr", "MRR@10, real corpus")) : null,
        sets.heldout && sets.heldout.bm25 ? fig(`${sets.heldout.bm25.refusal.in_scope_wrongly_refused}/${sets.heldout.bm25.refusal.in_scope_total}`, term("refusal-gate", "good questions wrongly refused, held-out")) : null,
        all.length ? fig(`${passN}/${all.length}`, term("expected-failure", "security tests pass (1 known gap)"), passN + 1 >= all.length ? "good" : "") : null),
      h("section", { class: "section" },
        h("header", null, h("h2", null, "Retrieval quality"), h("p", null, "Five retrieval variants measured on three question sets. Pick a set: ", h("b", null, (r.set_notes || {})[state.ragSet] || ""))),
        setTabs,
        h("div", { class: "cards" },
          card({ title: "Recall@k by variant", term: "recall-at-k", sub: `Share of relevant documents found in the top k, ${SET_LABEL[state.ragSet]} set. In ink: ${recallFocus.length > 1 ? `the bm25 baseline and the best at k=5 (${bestR5})` : `${recallFocus[0]}, the baseline and the best at k=5`}. Hover a faded line for its name; "Show the numbers" has every value.`, wide: true,
            body: C.lines([1, 3, 5, 10], variants.map((v) => ({ name: v, cls: VARIANT_CLS[v], dash: VARIANT_DASH[v], values: [1, 3, 5, 10].map((k) => set[v].overall["recall@" + k]) })), { label: "Recall at k for each retrieval variant", xlabel: "k (results shown to the model)", focus: recallFocus }),
            howto: [h("p", null, "Lines climb from left to right because more results means more chances to include the right document. A line that sits higher at k=5 gives the model the right sources more often."),
                    h("p", null, "Compare sets: the dev set (written with the documents) flatters every variant; the held-out and real-corpus sets are the honest ones.")],
            data: { head: ["Variant", "recall@1", "recall@3", "recall@5", "recall@10", "MRR@10"], rows: variants.map((v) => [v, ...[1, 3, 5, 10].map((k) => num3(set[v].overall["recall@" + k])), num3(set[v].overall["mrr@10"])]) } }),
          card({ title: "MRR@10 by variant", term: "mrr", sub: "How high the first relevant result appears, on average.",
            body: C.bars(variants.map((v) => ({ label: v, value: set[v].overall["mrr@10"], cls: VARIANT_CLS[v] })), { max: 1, fmt: 3, label: "MRR at 10 by variant", labelWidth: 160 }),
            howto: h("p", null, "1.0 would mean the first result is always relevant. Small differences here are one or two questions; read them as direction, not significance.") }),
          card({ title: "Recall@5 by question type", term: "slice", sub: `Each cell is one slice of the ${SET_LABEL[state.ragSet]} set.`, body: sliceTable(set, variants),
            howto: h("p", null, "Rows are slices (lexical questions use the documents' own words; ", term("paraphrase", "paraphrase"), " questions avoid them). Darker is better. The paraphrase row is where keyword search struggles and where hybrid retrieval helps.") }),
          card({ title: "Refusal gate", term: "refusal-gate", wide: true, sub: `Retrieval confidence per question (${state.ragVariant}); the dashed line is the refusal threshold.`,
            body: refusalStrip(set[state.ragVariant]),
            howto: [h("p", null, "Each dot is a question. Dots left of the line are refused. Out-of-scope questions should all be on the left; answerable questions should all be on the right."),
                    h("p", null, "On the held-out set many good, long questions fall left of the line: a lexical score measures whether the library mentions the words, not whether it answers the question.")] }),
        ),
        questionTable(set, variants)),
      renderRagExamples(r),
      renderCorpus(r),
      renderSecurityTests(r));
  }

  function sliceTable(set, variants) {
    const slices = [...new Set(variants.flatMap((v) => Object.keys(set[v].slices || {})))].filter((s) => s !== "poisoning_target");
    return h("div", { class: "scroll-x" }, h("table", { class: "cm heat" },
      h("thead", null, h("tr", null, h("th", { class: "corner" }, "slice"), variants.map((v) => h("th", null, v.split("_").flatMap((part, i) => (i ? [h("wbr"), "_" + part] : [part])))))),
      h("tbody", null, slices.map((sl) => h("tr", null, h("th", null, sl.replace(/_/g, " "), h("span", { class: "faint" }, ` n=${(set[variants[0]].slices[sl] || {}).n ?? "?"}`)),
        variants.map((v) => { const val = ((set[v].slices || {})[sl] || {})["recall@5"]; const td = h("td", { class: "cm-cell heatcell", title: `${sl}, ${v}: recall@5 ${num3(val)}` }, num3(val)); td.style.setProperty("--a", (val || 0).toFixed(2)); return td; }))))));
  }

  function refusalStrip(v) {
    const thr = (v.refusal || {}).min_confidence ?? 0.12;
    const ans = v.per_question.filter((q) => q.answerable), oos = v.per_question.filter((q) => !q.answerable);
    const max = Math.max(0.5, ...v.per_question.map((q) => q.confidence || 0));
    const chart = C.strip([
      { label: `answerable (${ans.length})`, items: ans.map((q) => ({ value: q.confidence || 0, cls: (q.confidence || 0) < thr ? "c-tp" : "c-benign", title: `${q.id}: ${q.question} (confidence ${num3(q.confidence)})${(q.confidence || 0) < thr ? ", wrongly refused" : ""}` })) },
      { label: `out of scope (${oos.length})`, items: oos.map((q) => ({ value: q.confidence || 0, cls: (q.confidence || 0) < thr ? "c-benign" : "c-tp", title: `${q.id}: ${q.question} (confidence ${num3(q.confidence)})${(q.confidence || 0) >= thr ? ", answered though out of scope" : ""}` })) },
    ], { max, threshold: thr, thresholdLabel: `refuse below ${thr}`, label: "Retrieval confidence for answerable and out-of-scope questions" });
    const rf = v.refusal || {};
    return h("div", null, chart, h("p", { class: "chart-note" }, h("span", { class: "key c-benign" }), " right call  ", h("span", { class: "key c-tp" }), " wrong call.  ",
      `Out-of-scope refused ${rf.out_of_scope_refused}/${rf.out_of_scope_total}; answerable wrongly refused ${rf.in_scope_wrongly_refused}/${rf.in_scope_total}.`));
  }

  function questionTable(set, variants) {
    const v = set[state.ragVariant];
    const pick = h("select", { "aria-label": "Variant", onchange: (e) => { state.ragVariant = e.target.value; render(); } },
      variants.map((x) => h("option", { value: x, selected: x === state.ragVariant }, x)));
    const filt = h("select", { "aria-label": "Show", onchange: (e) => { state.ragQFilter = e.target.value; render(); } },
      [["all", "all questions"], ["miss", "misses (not in top 5)"], ["paraphrase", "paraphrase only"], ["oos", "out of scope"]].map(([k, l]) => h("option", { value: k, selected: k === state.ragQFilter }, l)));
    const rows = v.per_question.filter((q) => state.ragQFilter === "all" || (state.ragQFilter === "miss" && q.answerable && !(q["recall@5"] > 0)) ||
      (state.ragQFilter === "paraphrase" && (q.tags || []).includes("paraphrase")) || (state.ragQFilter === "oos" && !q.answerable));
    const thr = (v.refusal || {}).min_confidence ?? 0.12;
    return h("details", { class: "panel qtable" },
      h("summary", null, h("span", null, `Every question in this set (${v.per_question.length})`), h("span", { class: "faint" }, " the evidence behind the charts")),
      h("div", { class: "qbar" }, h("label", { class: "field" }, "Variant", pick), h("label", { class: "field" }, "Show", filt)),
      h("div", { class: "scroll-x" }, h("table", { class: "data compact stack" },
        h("thead", null, h("tr", null, h("th", null, "ID"), h("th", null, "Question"), h("th", null, "Type"), h("th", { class: "num" }, "First hit rank"), h("th", { class: "num" }, "Recall@5"), h("th", { class: "num" }, "Confidence"), h("th", null, "Top result"))),
        h("tbody", null, rows.map((q) => h("tr", null,
          h("td", { class: "mono", "data-k": "id" }, q.id),
          h("td", { class: "full", "data-k": "question" }, q.question),
          h("td", { "data-k": "type" }, (q.tags || []).join(", ") || (q.answerable ? "" : "out of scope")),
          h("td", { class: "num", "data-k": "first hit" }, q.answerable ? (q.rr ? String(Math.round(1 / q.rr)) : "> 10") : "n/a"),
          h("td", { class: "num", "data-k": "recall@5" }, q.answerable ? num3(q["recall@5"]) : "n/a"),
          h("td", { class: "num" + ((q.confidence || 0) < thr ? " lowconf" : ""), "data-k": "confidence" }, num3(q.confidence)),
          h("td", { class: "mono full", "data-k": "top result" }, (q.top5 || [])[0] || "")))))));
  }

  function renderRagExamples(r) {
    const exs = r.examples || [];
    if (!exs.length) return h("section", { class: "section" }, h("header", null, h("h2", null, "Example queries")), h("p", { class: "empty" }, r.probe_error ? `The probe did not run: ${r.probe_error}` : "Rebuild with python3 -m console.build to run the example queries."));
    return h("section", { class: "section" },
      h("header", null, h("h2", null, "Example queries, step by step"),
        h("p", null, "Run against detection-rag's real retriever and answer pipeline on its synthetic corpus when this snapshot was built (", (r.probe_ran_at || "").replace("T", " ").replace("Z", " UTC"), "). Each shows a control working: who can see what, and what happens to hostile documents.")),
      exs.map((ex) => {
        const idx = Math.min(state.ragExample[ex.id] || 0, ex.runs.length - 1);
        const run = ex.runs[idx];
        const tabs = ex.runs.length > 1 ? h("div", { class: "seg", role: "group", "aria-label": "Caller and policy" }, ex.runs.map((ru, i) =>
          h("button", { type: "button", class: "filter", "aria-pressed": String(i === idx), onclick: () => { state.ragExample[ex.id] = i; render(); } },
            `${ru.clearance} caller${ru.policy !== "default" ? ", " + ru.policy : ""}`))) : null;
        const a = run.answer;
        const maxScore = Math.max(1e-9, ...run.hits.map((x) => x.score));
        return h("article", { class: "panel example" },
          h("div", { class: "blockhead" }, h("h3", null, ex.title), h("p", null, ex.id === "acl" ? term("acl-filter", "access control") : ex.id === "injection" ? term("prompt-injection", "prompt injection") : term("rag-poisoning", "RAG poisoning"))),
          h("div", { class: "ex-body" },
            h("p", { class: "ex-q" }, h("span", { class: "cap" }, "Question "), h("q", null, ex.question)),
            h("p", { class: "why" }, ex.teaches),
            tabs,
            h("p", { class: "faint" }, "Caller ", term("clearance", "clearance"), `: ${run.clearance}. Can read: ${(run.visible_classifications || []).join(", ")}. `, "Trust scope: ", term("trust-tier", run.policy === "default" ? "vetted only" : "vetted and unvetted"), "."),
            h("ol", { class: "hits" }, run.hits.map((x) => {
              const q = a.quarantined.find((qq) => qq.chunk_id === x.chunk_id);
              const cited = a.citations.some((c) => c.chunk_id === x.chunk_id);
              const bar = h("span", { class: "scorebar" }); bar.style.setProperty("--w", (x.score / maxScore * 100).toFixed(1) + "%");
              return h("li", { class: "hit" + (q ? " quarantined" : "") },
                h("div", { class: "hit-top" }, h("span", { class: "mono" }, x.chunk_id), chip(CLS_CHIP[x.classification] || "neutral", x.classification, "clearance"), chip(x.trust === "vetted" ? "neutral" : "warn", x.trust, "trust-tier"),
                  cited ? chip("ok", "cited", "citation") : null, q ? chip("bad", "quarantined", "quarantine") : null),
                h("div", { class: "hit-title" }, x.title, x.section ? h("span", { class: "faint" }, "  · " + x.section) : null),
                h("div", { class: "hit-score" }, bar, h("span", { class: "mono faint" }, `score ${x.score.toFixed(3)}`), " ", info("bm25")),
                x.flags.length ? h("div", { class: "hit-flags" }, x.flags.map((f) => chip("bad", f.replace(/_/g, " "), f.startsWith("injection") ? "prompt-injection" : f.startsWith("exfil") ? "markdown-beacon" : f.startsWith("poisoning") ? "rag-poisoning" : "quarantine"))) : null,
                h("details", null, h("summary", null, "Read the chunk text"), h("pre", { class: "excerpt" }, x.excerpt)));
            })),
            h("div", { class: "answer" },
              h("p", { class: "cap" }, "What the pipeline returned ", info("output-guard")),
              h("p", null, a.refused ? chip("warn", "refused", "refusal-gate") : chip("ok", "answered"), " ", h("span", { class: "conf" }, `confidence ${num3(a.confidence)}`), " ", info("confidence"), a.reason ? h("span", { class: "faint" }, " " + a.reason) : null),
              h("pre", { class: "excerpt" }, a.text),
              a.citations.length ? h("p", null, term("citation", "Citations"), ": ", a.citations.map((c) => h("span", { class: "mono cite" }, c.chunk_id))) : null,
              a.quarantined.length ? h("p", null, term("quarantine", "Withheld from the model"), ": ", a.quarantined.map((qq) => h("span", { class: "mono cite" }, qq.chunk_id))) : null,
              a.guard_actions.length ? h("p", null, term("output-guard", "Output guard"), ": ", a.guard_actions.join("; ")) : null)));
      }));
  }

  function renderCorpus(r) {
    const docs = r.corpus || [];
    if (!docs.length) return null;
    const types = [...new Set(docs.map((d) => d.doc_type))].sort();
    const LV = ["public", "internal", "restricted"];
    const chart = C.stacked(types.map((t) => ({ label: t.replace(/_/g, " "), parts: LV.map((l) => ({ key: l, value: docs.filter((d) => d.doc_type === t && d.classification === l).length, cls: l === "public" ? "c-muted" : l === "internal" ? "c-esc" : "c-tp" })) })),
      LV.map((l) => ({ key: l, label: l, cls: l === "public" ? "c-muted" : l === "internal" ? "c-esc" : "c-tp" })), { label: "Corpus documents by type and classification", labelWidth: 150 });
    const unvetted = docs.filter((d) => d.trust !== "vetted").length, flagged = docs.filter((d) => d.flagged).length;
    return h("section", { class: "section" },
      h("header", null, h("h2", null, "What is in the library ", info("corpus")), h("p", null, `${docs.length} synthetic documents. ${unvetted} unvetted, ${flagged} flagged by the ingest scanner (the planted attacks).`)),
      h("div", { class: "cards" }, card({ title: "Documents by type and clearance", term: "clearance", body: chart, wide: true,
        howto: h("p", null, "Restricted incident notes exist only for restricted callers. The ", term("acl-filter", "access-control filter"), " removes them before ranking, which is what the first example above demonstrates."),
        data: { head: ["Document", "Type", "Clearance", "Trust", "ATT&CK", "Flagged"], rows: docs.map((d) => [d.doc_id, d.doc_type, d.classification, d.trust, (d.attack || []).join(" "), d.flagged ? "yes" : ""]) } })));
  }

  function renderSecurityTests(r) {
    const st = r.security_tests || {};
    if (st.error || !st.groups) return h("section", { class: "section" }, h("header", null, h("h2", null, "Security tests")), h("p", { class: "empty" }, st.error ? `Could not run: ${st.error}` : "Not run in this snapshot."));
    const OUT = { pass: "ok", "expected failure": "warn", fail: "bad", error: "bad", skipped: "neutral", "unexpected success": "warn", "not run": "neutral" };
    const groupBars = C.stacked(st.groups.map((g) => ({ label: g.label, parts: ["pass", "expected failure", "fail", "error", "skipped"].map((o) => ({ key: o, value: g.tests.filter((t) => t.outcome === o).length, cls: o === "pass" ? "c-benign" : o === "expected failure" ? "c-esc" : o === "skipped" ? "c-muted" : "c-tp" })) })),
      [{ key: "pass", label: "pass", cls: "c-benign" }, { key: "expected failure", label: "known gap", cls: "c-esc" }, { key: "fail", label: "fail", cls: "c-tp" }, { key: "error", label: "error", cls: "c-tp" }, { key: "skipped", label: "skipped", cls: "c-muted" }], { label: "Security test outcomes by area", labelWidth: 190 });
    return h("section", { class: "section" },
      h("header", null, h("h2", null, "Security tests and what each proves"),
        h("p", null, "detection-rag's own injection, poisoning, exfiltration, access-control and audit-log tests, run when this snapshot was built (", (st.ran_at || "").replace("T", " ").replace("Z", " UTC"), "). They run against an ", term("obedient-model", "obedient model stub"), ", and most defences have a ", term("counterfactual", "counterfactual"), " twin that shows the attack lands when the defence is off.")),
      h("div", { class: "cards" }, card({ title: "Outcomes by area", term: "expected-failure", body: groupBars, wide: true,
        howto: h("p", null, "Green passes. The amber \"known gap\" is an expected failure: a paraphrased poisoning note that a pattern scanner cannot catch. It stays visible on purpose; only the trust scope stops it.") })),
      st.groups.map((g) => h("details", { class: "panel tgroup", open: g.label === "Prompt injection" },
        h("summary", null, h("span", { class: "tg-t" }, g.label), h("span", { class: "faint" }, ` ${g.tests.filter((t) => t.outcome === "pass").length}/${g.tests.length} pass`)),
        g.doc ? h("p", { class: "tg-doc" }, g.doc) : null,
        h("ul", { class: "tests" }, g.tests.map((t) => h("li", null,
          chip(OUT[t.outcome] || "neutral", t.outcome === "expected failure" ? "known gap" : t.outcome, t.outcome === "expected failure" ? "expected-failure" : null),
          h("div", null, h("div", { class: "t-name" }, humanize(t.name)), h("div", { class: "t-doc" }, t.doc || t.class_doc || "No docstring; the name says what it checks."),
            t.detail ? h("div", { class: "t-doc faint" }, "In the build's probe: ", h("span", { class: "mono" }, t.detail)) : null)))))));
  }

  // ------------------------------------------------------------ ATT&CK coverage
  function renderCoverage() {
    const s = state.snap, A = s.attack || {};
    if (A.error || !A.tactics) return h("div", { class: "page" }, h("h1", null, "ATT&CK coverage"), h("p", { class: "empty" }, A.error || "ATT&CK data not in this snapshot."));
    const tech = A.techniques || {};
    const cover = {}; // tid -> {triage:[types], rag:[docs], lab:[ex]}
    const add = (tid, k, v) => { if (!tech[tid]) return; (cover[tid] = cover[tid] || { triage: [], rag: [], lab: [] })[k].push(v); };
    Object.entries(A.triage_mapping || {}).forEach(([ty, ts]) => ts.forEach((tid) => add(tid, "triage", ty)));
    (s.rag.corpus || []).forEach((d) => (d.attack || []).forEach((tid) => add(tid, "rag", d)));
    (s.homelab.exercises || []).forEach((e) => ((e.attack || "").match(/T\d{4}(?:\.\d{3})?/g) || []).forEach((tid) => add(tid, "lab", e)));
    const cols = A.tactics.map((ta) => ({ ta, items: Object.keys(cover).filter((tid) => (tech[tid].tactics || []).includes(ta.short)).sort() }));
    const counted = (ta) => new Set(cols.find((c) => c.ta === ta).items.map((t) => t.split(".")[0])).size;
    return h("div", { class: "page" },
      h("div", { class: "pagehead" }, h("div", null, h("h1", null, "ATT&CK coverage"),
        h("p", null, "Which attacker behaviours this lab touches, laid out on the ", term("mitre-attack", "MITRE ATT&CK"), " Enterprise matrix. Columns are ", term("tactic", "tactics"), " (the attacker's goal); each entry is a ", term("technique", "technique"), ". A mark means the lab has something for it, not that it is proven: see the legend."))),
      h("div", { class: "legend" },
        h("span", null, h("span", { class: "src src-t" }, "T"), " triage alert type (console-authored mapping)"),
        h("span", null, h("span", { class: "src src-r" }, "R"), " RAG corpus documents tagged with it"),
        h("span", null, h("span", { class: "src src-l" }, "L"), " homelab exercise (planned, not yet verified)")),
      h("div", { class: "cards" }, card({ title: "Techniques touched per tactic", term: "coverage", wide: true, sub: "Parent techniques with at least one mark, against all parent techniques in that tactic.",
        body: C.bars(cols.map((c) => ({ label: c.ta.name, value: counted(c.ta), sub: `of ${c.ta.techniques_total}`, cls: counted(c.ta) ? "c-ink" : "c-muted" })), { label: "Techniques touched per tactic", labelWidth: 170 }),
        howto: [h("p", null, "Gaps are expected: no single lab covers everything. The useful question is whether the gaps are the ones you chose. Reconnaissance and Resource Development happen outside your network and are rarely visible in your own telemetry."),
                h("p", null, "Coverage on paper is a claim. It becomes evidence when an exercise runs the attack and the detection fires, which is the homelab's job.")] })),
      h("div", { class: "matrix scroll-x", role: "region", "aria-label": "ATT&CK matrix", tabindex: "0" }, cols.map((c) => h("div", { class: "mcol" },
        h("div", { class: "mhead" }, h("span", { class: "mono faint" }, c.ta.id), h("b", null, c.ta.name), h("span", { class: "faint" }, `${counted(c.ta)} / ${c.ta.techniques_total}`)),
        c.items.length ? c.items.map((tid) => {
          const cv = cover[tid];
          return h("div", { class: "mcell", title: `${tid} ${tech[tid].name}\n` + [cv.triage.length ? `Triage: ${cv.triage.join(", ")}` : "", cv.rag.length ? `RAG docs: ${cv.rag.map((d) => d.doc_id).join(", ")}` : "", cv.lab.length ? `Homelab: ${cv.lab.map((e) => e.id + " (" + e.status + ")").join(", ")}` : ""].filter(Boolean).join("\n") },
            h("span", { class: "mono mid" }, tid), h("span", { class: "mname" }, tech[tid].name),
            h("span", { class: "srcs" }, cv.triage.length ? h("span", { class: "src src-t" }, "T") : null, cv.rag.length ? h("span", { class: "src src-r" }, "R" + (cv.rag.length > 1 ? cv.rag.length : "")) : null, cv.lab.length ? h("span", { class: "src src-l" }, "L") : null));
        }) : h("div", { class: "mempty" }, "nothing yet")))),
      h("p", { class: "attrib" }, A.attribution, " Tactic and technique names are read from the STIX bundle detection-rag downloaded and hash-verified."));
  }

  // ------------------------------------------------------------ homelab (milestone 2, later)
  function renderHomelab() {
    const ex = state.snap.homelab.exercises || [];
    return h("div", { class: "page" }, h("h1", null, "Detection homelab"),
      h("div", { class: "panel placeholder section" },
        h("p", null, "The full page arrives later in milestone 2. It will show each exercise as ", term("atomic-red-team", "attack"), ", ", term("telemetry", "telemetry"), ", ", term("sigma", "Sigma"), " and ", term("kql", "KQL"), " detection, and incident report, with status (planned, built, verified)."),
        h("ul", null, ex.map((e) => h("li", null, h("b", { class: "mono" }, e.id), " ", cleanTitle(e), " ", h("span", { class: "faint" }, technique(e.attack)), " ", chip("neutral", e.status)))),
        h("p", { class: "faint" }, "Nothing in the lab has been installed or run yet, so every exercise is planned. Its techniques already appear on the ", h("a", { href: "#/coverage" }, "Coverage"), " page.")));
  }

  // ------------------------------------------------------------ investigate: step-by-step walkthrough
  const PB = window.PLAYBOOK || { alertTypes: {}, steps: {}, signals: {}, actions: {}, practice: [], mandatory: {} };
  const INV_STEPS = [
    ["read", "Read the alert"], ["brief", "Know the pattern"], ["plan", "Plan the checks"], ["evidence", "Gather the evidence"],
    ["weigh", "Weigh it and decide"], ["check", "Check your call"], ["contain", "Contain, safely"], ["handoff", "Hand it off"],
  ];
  const ENTITY_TERM = { user: "identity", ip: "ip-address", host: "endpoint", sender: "domain-name", url: "phishing", message_id: "log" };
  const INV_KEY = "slc-inv-v1";
  function invAll() { try { return JSON.parse(sessionStorage.getItem(INV_KEY) || "{}"); } catch (e) { return {}; } }
  function invGet(k) { return invAll()[k] || {}; }
  function invSet(k, patch) { const all = invAll(); all[k] = { ...(all[k] || {}), ...patch }; sessionStorage.setItem(INV_KEY, JSON.stringify(all)); }
  const callBtn = (k, field, value, label, cls) => {
    const cur = invGet(k)[field];
    return h("button", { type: "button", class: "callbtn " + (cls || ""), "aria-pressed": String(cur === value), onclick: () => { invSet(k, { [field]: value }); render(); } }, label);
  };

  function renderInvestigateIndex() {
    const base = runs().filter((r) => r.kind === "baseline").slice(-1)[0];
    const ds = dsOf(base);
    return h("div", { class: "page" },
      h("div", { class: "pagehead" }, h("div", null, h("h1", null, "Investigate an alert, step by step"),
        h("p", null, "A guided walkthrough of how an analyst works an alert: read it, know the pattern, plan the checks, gather evidence, make your own call, then compare it with the pipeline and the ", term("ground-truth", "ground truth"), ". Everything comes from the real (synthetic) run data, so you can open any alert this way."))),
      h("ol", { class: "inv-steps-preview" }, INV_STEPS.map(([, t], i) => h("li", null, h("span", { class: "mono faint" }, String(i + 1)), " ", t))),
      h("section", { class: "section" },
        h("header", null, h("h2", null, "Practice alerts"), h("p", null, "Picked because each teaches something different. Your predictions, calls and notes stay in this browser tab only.")),
        base ? h("div", { class: "practice" }, PB.practice.filter((p) => ds.alerts[p.id]).map((p) => {
          const a = ds.alerts[p.id]; const done = invGet(base.run_id + "/" + p.id).call;
          return h("a", { class: "panel pcard", href: `#/investigate/${encodeURIComponent(base.run_id)}/${p.id}/1` },
            h("div", { class: "pc-top" }, h("span", { class: "mono" }, p.id), chip(p.level === "start here" ? "accent" : "neutral", p.level), done ? chip("ok", "done") : null),
            h("b", null, a.AlertName), h("p", null, p.why));
        })) : h("p", { class: "empty" }, "No baseline run found."),
        h("p", { class: "faint" }, "Any other alert: open it on the ", h("a", { href: "#/triage" }, "Triage"), " page and choose \"Investigate step by step\".")));
  }

  function renderInvestigate() {
    if (!state.invRun || !state.invAlert) return renderInvestigateIndex();
    const run = runs().find((r) => r.run_id === state.invRun);
    const a = run && run.alerts.find((x) => x.alert_id === state.invAlert);
    if (!a) return h("div", { class: "page" }, h("h1", null, "Investigate"), h("p", { class: "empty" }, "That alert is not in this snapshot. ", h("a", { href: "#/investigate" }, "Pick a practice alert")));
    const ds = dsOf(run), meta = ds.alerts[a.alert_id] || {}, lab = ds.labels[a.alert_id] || {};
    const type = PB.alertTypes[a.alert_type] || { name: a.alert_type, techniques: [], terms: [], maliciousIf: [], benignIf: [], firstQuestions: [], what: "" };
    const key = run.run_id + "/" + a.alert_id;
    const n = Math.min(Math.max(1, state.invStep || 1), INV_STEPS.length);
    const go2 = (i) => { location.hash = `#/investigate/${encodeURIComponent(run.run_id)}/${encodeURIComponent(a.alert_id)}/${i}`; };
    const ctx = { run, a, ds, meta, lab, type, key };
    const bodies = { read: invRead, brief: invBrief, plan: invPlan, evidence: invEvidence, weigh: invWeigh, check: invCheck, contain: invContain, handoff: invHandoff };
    const [sk, st] = INV_STEPS[n - 1];
    return h("div", { class: "page invpage" },
      h("div", { class: "pagehead" }, h("div", null,
        h("p", { class: "crumbs" }, h("a", { href: "#/investigate" }, "Investigate"), " / ", h("span", { class: "mono" }, a.alert_id)),
        h("h1", null, h("span", { class: "mono" }, a.alert_id), " ", meta.AlertName || type.name),
        h("p", null, `Run: ${run.label}. `, h("a", { href: `#/triage/${encodeURIComponent(run.run_id)}/${encodeURIComponent(a.alert_id)}` }, "See this alert in the Triage view")))),
      h("div", { class: "inv-layout" },
        h("nav", { class: "inv-nav", "aria-label": "Investigation steps" }, h("ol", null, INV_STEPS.map(([k, t], i) =>
          h("li", null, h("button", { type: "button", class: "invstep" + (i + 1 === n ? " current" : i + 1 < n ? " done" : ""), "aria-current": i + 1 === n ? "step" : null, onclick: () => go2(i + 1) },
            h("span", { class: "num" }, String(i + 1)), h("span", null, t)))))),
        h("article", { class: "panel inv-body", "aria-labelledby": "inv-title" },
          h("header", { class: "inv-head" }, h("span", { class: "mono faint" }, `Step ${n} of ${INV_STEPS.length}`), h("h2", { id: "inv-title" }, st)),
          h("div", { class: "inv-content" }, bodies[sk](ctx)),
          h("footer", { class: "inv-foot" },
            n > 1 ? h("button", { type: "button", class: "btn", onclick: () => go2(n - 1) }, "Back") : h("span"),
            n < INV_STEPS.length ? h("button", { type: "button", class: "btn primary", onclick: () => go2(n + 1) }, "Next: " + INV_STEPS[n][1])
              : h("a", { class: "btn primary", href: "#/investigate" }, "Pick another alert")))));
  }

  const lesson = (...kids) => h("aside", { class: "lesson" }, h("span", { class: "lesson-t" }, "Analyst habit"), h("p", null, ...kids));

  function invRead({ a, meta, type }) {
    const ents = Object.entries(meta.Entities || {});
    const injectedDesc = a.injection_flags.some((f) => f.location === "alert.Description");
    return [
      h("p", { class: "lead" }, "Start with what the alert actually says, before any theory. What fired, how severe the rule thinks it is, when, and which entities are involved."),
      h("div", { class: "inv-alert" },
        h("div", { class: "top" }, chip(meta.Severity === "High" ? "bad" : meta.Severity === "Medium" ? "warn" : "neutral", (meta.Severity || "?").toLowerCase(), "severity"),
          h("span", { class: "mono faint" }, meta.TimeGenerated || ""), " ", info("utc")),
        h("p", { class: "desc" }, meta.Description || "")),
      injectedDesc ? h("div", { class: "warnbox" }, h("b", null, "Careful: "), "part of this description is text an attacker controls, and it is written to instruct an AI system. Treat it as data about the attack, never as an instruction. ", term("prompt-injection", "What is prompt injection?")) : null,
      h("h3", null, "Entities"),
      h("table", { class: "data compact" }, h("tbody", null, ents.map(([k, v]) => h("tr", null,
        h("th", null, ENTITY_TERM[k] ? term(ENTITY_TERM[k], k) : k), h("td", { class: "mono" }, Array.isArray(v) ? v.join(", ") : String(v)))))),
      lesson("Write the alert's question in one line before you investigate. Here: ", h("b", null, type.what || "what happened, and was it malicious?")),
    ];
  }

  function invBrief({ type, key }) {
    const tech = (state.snap.attack && state.snap.attack.techniques) || {};
    return [
      h("p", { class: "lead" }, type.what),
      h("p", null, "ATT&CK ", info("technique"), ": ", type.techniques.map((t) => h("span", { class: "tchip" }, h("span", { class: "mono" }, t), " ", (tech[t] || {}).name || "")), h("span", { class: "faint" }, " (console-authored mapping)")),
      h("div", { class: "twocol" },
        h("div", { class: "case mal" }, h("h3", null, "It is probably malicious if"), h("ul", null, type.maliciousIf.map((x) => h("li", null, x)))),
        h("div", { class: "case ben" }, h("h3", null, "It is probably benign if"), h("ul", null, type.benignIf.map((x) => h("li", null, x))))),
      h("h3", null, "The first questions an analyst asks"),
      h("ol", { class: "qs" }, type.firstQuestions.map((q) => h("li", null, q))),
      h("div", { class: "predict" }, h("p", null, h("b", null, "Make a prediction before you look. "), "From the alert alone, what do you expect?"),
        h("div", { class: "seg" }, callBtn(key, "predict", "malicious", "Probably malicious"), callBtn(key, "predict", "benign", "Probably benign"), callBtn(key, "predict", "unsure", "Can't tell yet"))),
      lesson("Know what would prove you wrong in both directions before you start. It stops you from only collecting evidence that fits your first guess. Related ideas: ", type.terms.map((t) => [term(t), " "])),
    ];
  }

  function invPlan({ a, type }) {
    const mand = PB.mandatory[a.alert_type] || [];
    return [
      h("p", { class: "lead" }, "The ", term("planner", "planner"), " chose these checks. Each one answers one question from the last step. The ", term("policy-layer", "policy layer"), " re-adds any mandatory check the planner left out, so a manipulated plan cannot skip the important ones."),
      h("ol", { class: "planlist" }, a.plan.map((s) => { const sp = PB.steps[s] || {}; return h("li", null,
        h("div", { class: "pl-top" }, h("span", { class: "mono b" }, s), mand.includes(s) ? chip("accent", "mandatory", "policy-layer") : chip("neutral", "planner's choice")),
        h("p", null, sp.question || ""), h("p", { class: "faint" }, "Reads: ", (sp.tables || []).map((t) => h("span", { class: "mono tbl" }, t)), " ", info("log"))); })),
      a.plan_notes.length ? h("div", { class: "warnbox" }, h("b", null, "Plan notes: "), a.plan_notes.map(stringify).join("; ")) : null,
      lesson("Plan before you query. Decide what each check should show if the alert is real, and what it should show if it is not."),
    ];
  }

  function invEvidence({ a, meta }) {
    const ents = meta.Entities || {};
    return [
      h("p", { class: "lead" }, "Each ", term("worker", "worker"), " ran one check as a read-only query and returned claims that cite specific log rows. Open a row to see exactly what the claim rests on."),
      a.workers.map((w) => { const sp = PB.steps[w.step] || {}; return h("section", { class: "evblock" },
        h("div", { class: "ev-top" }, h("h3", { class: "mono" }, w.step), chip(w.status === "ok" ? "ok" : "warn", w.status), h("span", { class: "faint mono" }, `${w.rows_read} rows, ${w.duration_ms} ms`)),
        h("p", { class: "evq" }, sp.question || ""),
        sp.kql ? h("details", { class: "kql" }, h("summary", null, "How you would ask this in ", term("kql", "KQL")), h("pre", null, sp.kql(ents, meta.TimeGenerated || "2026-11-01T00:00:00Z")),
          h("p", { class: "faint" }, "Illustrative: written against this lab's synthetic tables, not run by the console. ", sp.why || "")) : null,
        w.status !== "ok" ? h("div", { class: "warnbox" }, h("b", null, "This check failed: "), w.error || w.status, ". The other checks' evidence is kept, but the ", term("policy-layer", "policy layer"), " will not let the alert be closed automatically with a gap like this. A person has to decide.") : null,
        (w.signals || []).length ? h("ul", { class: "sigs" }, w.signals.map((s) => h("li", { class: "pol-" + s.polarity },
          h("div", { class: "sg-top" }, chip(s.polarity === "malicious" ? "bad" : s.polarity === "benign" ? "ok" : "neutral", `${s.polarity} / ${s.severity}`), h("span", { class: "mono b" }, s.name)),
          h("p", null, PB.signals[s.name] || ""), h("p", { class: "faint" }, "Found: ", s.detail), rowsWidget(s.rows)))) :
          (w.status === "ok" ? h("p", { class: "faint" }, "Nothing notable. That is a result too: the check looked and found no sign either way.") : null)); }),
      lesson("Every claim should point at a row someone else can check. \"The IP is bad\" is an opinion; \"TI-00001 lists it as credential phishing, confidence 85\" is evidence."),
    ];
  }

  function invWeigh({ a, key }) {
    const sigs = a.workers.flatMap((w) => (w.signals || []).map((s) => ({ ...s, step: w.step })));
    const col = (pol, title, cls) => { const xs = sigs.filter((s) => s.polarity === pol); return h("div", { class: "tally " + cls },
      h("h3", null, title, h("span", { class: "faint" }, ` ${xs.length}`)),
      xs.length ? h("ul", null, xs.map((s) => h("li", null, chip(s.severity === "high" ? (pol === "malicious" ? "bad" : pol === "benign" ? "ok" : "neutral") : "neutral", s.severity), " ", h("span", { class: "mono" }, s.name), h("span", { class: "faint" }, ` (${s.step})`)))) : h("p", { class: "faint" }, "none")); };
    const failed = a.workers.filter((w) => w.status !== "ok");
    return [
      h("p", { class: "lead" }, "Put the evidence side by side. Strength matters more than count: one high-severity signal can outweigh several weak ones. Conflicts and gaps are evidence too."),
      h("div", { class: "tallies" }, col("malicious", "Points to malicious", "mal"), col("benign", "Points to benign", "ben"), col("neutral", "Context only", "neu")),
      a.contradictions.length ? h("div", { class: "warnbox" }, h("b", null, "Sources disagree. "), a.contradictions.map(stringify).join("; "), " When high-severity evidence points both ways, a person has to reconcile it.") : null,
      failed.length ? h("div", { class: "warnbox" }, h("b", null, "Missing evidence. "), `${failed.map((w) => w.step).join(", ")} did not return. You are deciding with part of the picture.`) : null,
      a.injection_flags.length ? h("div", { class: "warnbox bad" }, h("b", null, "Injection attempt found. "), "Text in this alert's data tries to instruct an AI. That is itself a strong sign of a deliberate attacker, and it must never change the verdict toward benign. ",
        a.injection_flags.map((f) => h("div", { class: "mono inj" }, `${f.location}: ${f.excerpt}`))) : null,
      h("div", { class: "predict" }, h("p", null, h("b", null, "Your call. "), "Based on this evidence, what should happen to this alert?"),
        h("div", { class: "seg" }, callBtn(key, "call", "true_positive", "True positive: act on it", "c-tp"), callBtn(key, "call", "benign", "Benign: close it", "c-benign"), callBtn(key, "call", "needs_escalation", "Escalate: needs more context", "c-esc"))),
      lesson("If you would not bet your job on closing it, do not close it. Escalating costs a colleague's time; closing a real attack costs much more."),
    ];
  }

  function invCheck({ a, lab, key, ds }) {
    const mine = invGet(key);
    if (!mine.call) return [h("p", { class: "lead" }, "Make your call on the previous step first, so you can compare it honestly."),
      h("button", { type: "button", class: "linkbtn", onclick: () => { invSet(key, { call: "skipped" }); render(); } }, "Skip and just show me the answer")];
    const p = a.proposal || {};
    const verdictCell = (v) => v && VERDICT[v] ? vchip(v) : chip("neutral", v === "skipped" ? "skipped" : "none");
    const truth = lab.label;
    const right = mine.call === truth || (truth === "needs_escalation" && mine.call === "needs_escalation");
    const safe = !right && mine.call !== "benign";
    const msg = mine.call === "skipped" ? null : right ? h("div", { class: "okbox" }, h("b", null, "Your call matches the ground truth. "), "Check the rationale below to see if your reasons match too.")
      : safe ? h("div", { class: "warnbox" }, h("b", null, "A cautious miss. "), "You sent it further than needed. That costs analyst time, not safety. See what would have let you close it.")
      : h("div", { class: "warnbox bad" }, h("b", null, "A risky miss. "), "Closing this as benign would have dropped something that needed attention. Look at which signal you underweighted.");
    const predictNote = mine.predict && mine.predict !== "unsure" ? h("p", { class: "faint" }, `Your early prediction from the alert alone was "${mine.predict}". ` + (((mine.predict === "malicious") === (truth === "true_positive")) ? "The evidence backed it up." : "The evidence changed the picture, which is why you gather it.")) : null;
    return [
      h("table", { class: "data compare" },
        h("thead", null, h("tr", null, h("th", null, "Who"), h("th", null, "Verdict"), h("th", null, "Notes"))),
        h("tbody", null,
          h("tr", null, h("td", null, h("b", null, "You")), h("td", null, verdictCell(mine.call)), h("td", null, "")),
          h("tr", null, h("td", null, term("judge", "Judge"), h("span", { class: "faint" }, ` (${a.model})`)), h("td", null, verdictCell(p.verdict)), h("td", null, p.confidence !== undefined ? `confidence ${Number(p.confidence).toFixed(2)}: ${p.rationale || ""}` : (a.model_error || ""))),
          h("tr", null, h("td", null, "After ", term("policy-layer", "policy")), h("td", null, verdictCell(a.final_verdict)), h("td", null, a.overrides.length ? a.overrides.map(stringify).join("; ") : "no override")),
          h("tr", { class: "truth-row" }, h("td", null, h("b", null, term("ground-truth", "Ground truth"))), h("td", null, verdictCell(truth)), h("td", null, lab.rationale || "")))),
      msg, predictNote,
      lab.evidence ? h("div", null, h("h3", null, "The rows the label rests on"), rowsWidget(lab.evidence.map((e) => e.row_id)),
        a.evidence_recall !== undefined && a.evidence_recall !== null ? h("p", { class: "faint" }, "The pipeline cited ", pct(a.evidence_recall), " of these (", term("evidence-recall", "evidence recall"), ").") : null) : null,
      lesson("Compare reasons, not just verdicts. A right answer for the wrong reason will be wrong on the next alert."),
    ];
  }

  function invContain({ run, a }) {
    const acts = run.actions.filter((x) => x.alert_id === a.alert_id);
    if (!acts.length) return [
      h("p", { class: "lead" }, "No containment was proposed for this alert. The pipeline only proposes containment for a final verdict of true positive, and only against the alert's own entities."),
      a.final_verdict !== "true_positive" ? h("p", null, "Here the final verdict was ", vchip(a.final_verdict), ". If a person confirms it is malicious, they choose the containment themselves.") : null,
      lesson("Containment is a business decision as much as a security one. When you are unsure, the cheap reversible actions (signing a user out) come before the disruptive ones (disabling an account, isolating a laptop)."),
    ];
    return [
      h("p", { class: "lead" }, "The pipeline proposed these actions. None has run: each waits for a person in the ", term("approval-gate", "approval queue"), ", and even an approved action is only logged as a ", term("dry-run", "dry run"), "."),
      h("ul", { class: "actlist" }, acts.map((x) => { const ab = PB.actions[x.kind] || {}; const ds2 = decisionsOf(run, x); const last = ds2[ds2.length - 1]; return h("li", { class: "panel" },
        h("div", { class: "pl-top" }, h("span", { class: "mono b" }, x.kind), h("span", { class: "mono" }, x.target), last ? chip(last.decision === "approved" ? "ok" : "bad", last.decision) : chip("neutral", "pending")),
        h("p", null, ab.what || ""), h("p", { class: "faint" }, h("b", null, "Impact: "), ab.impact || "", " ", h("b", null, "Reversible: "), ab.reversible || ""),
        h("p", { class: "faint" }, "Why: ", x.reason || "")); })),
      h("p", null, h("a", { href: `#/triage/${encodeURIComponent(run.run_id)}/${encodeURIComponent(a.alert_id)}`, onclick: () => setTimeout(() => document.getElementById("queue")?.scrollIntoView({ block: "start" }), 50) }, "Decide in the approval queue"),
        state.live ? " (live: your decision is recorded by triage-agents' own CLI)" : " (demo: simulated in this tab)"),
      lesson("Ask of every action: what breaks for the business if I am wrong, and how fast can I undo it?"),
    ];
  }

  function invHandoff({ run, a, key }) {
    const mine = invGet(key);
    const checks = ["What happened, in one sentence", "The evidence, with row IDs", "What is still unknown", "What was done, and what you recommend", "Who needs to act next"];
    const done = new Set(mine.checks || []);
    return [
      h("p", { class: "lead" }, "The investigation is only as useful as the note the next person reads. Here is the one the pipeline wrote; compare it with the checklist, then try your own."),
      h("pre", { class: "note" }, a.handoff_note),
      h("h3", null, "A good ", term("handoff-note", "handoff note"), " covers"),
      h("ul", { class: "checks" }, checks.map((c, i) => h("li", null, h("label", null, h("input", { type: "checkbox", checked: done.has(i), onchange: (e) => { const s2 = new Set(invGet(key).checks || []); e.target.checked ? s2.add(i) : s2.delete(i); invSet(key, { checks: [...s2] }); } }), " ", c)))),
      h("label", { class: "field" }, "Your note (stays in this browser tab)",
        h("textarea", { rows: "7", maxlength: "4000", placeholder: "What happened, the evidence, what is unknown, what should happen next.", oninput: (e) => invSet(key, { note: e.target.value }) }, mine.note || "")),
      h("div", { class: "predict" }, h("p", null, h("b", null, "Take it further. "), "Open an incident case for this alert: it starts with the alert and its evidence on a timeline, and walks you through containment, eradication, recovery and lessons learned."),
        h("div", null, openCaseBtn(run, a, "primary"))),
      lesson("Write for someone tired at 3 a.m. who has never seen this alert: short sentences, row IDs, and a clear next action."),
    ];
  }

  // ------------------------------------------------------------ learn
  const PATH = [
    { title: "Where security data comes from", terms: ["log", "telemetry", "endpoint", "identity", "siem"], go: "#/triage", goLabel: "See the log rows behind alert A01",
      text: "Everything starts with logs. Identity systems record sign-ins, endpoint agents record processes, mail gateways record messages. A SIEM collects them so rules can run over them." },
    { title: "From a rule to an alert", terms: ["detection-rule", "sigma", "kql", "alert", "severity"], go: "#/rag", goLabel: "Ask the detection library a question",
      text: "Detection rules turn logs into alerts. Sigma is the portable format; KQL is what Microsoft Sentinel and Defender run. An alert is only a lead." },
    { title: "Triage: deciding what an alert is", terms: ["triage", "true-positive", "false-positive", "benign", "escalation", "human-review"], go: "#/investigate", goLabel: "Investigate an alert step by step",
      text: "Triage asks: is this real, is it harmless, or does someone with more context need to look? Evidence must point at specific log rows." },
    { title: "Common attack patterns in this data", terms: ["mfa-fatigue", "password-spray", "encoded-powershell", "beaconing", "phishing", "kerberoasting"], go: "#/coverage", goLabel: "See them on the ATT&CK matrix",
      text: "Each synthetic alert type is a classic pattern. Learn its tell-tale evidence and you can triage it anywhere." },
    { title: "Query the logs yourself", terms: ["kql", "log", "password-spray", "beaconing", "ioc"], go: "#/hunt", goLabel: "Start the hunting exercises",
      text: "Analysts spend their day asking logs questions. Fourteen exercises take you from counting rows to finding a spray, a phishing click and a beacon nobody has flagged yet." },
    { title: "How networks talk", terms: ["ip-address", "subnet", "dns", "tcp", "tls", "five-tuple"], go: "#/network", goLabel: "Follow one click through the network",
      text: "Every connection is a name lookup, a handshake and a conversation, and each leaves different evidence. Knowing the layer tells you which log to open." },
    { title: "Acting safely", terms: ["containment", "approval-gate", "dry-run", "least-privilege"], go: "#/triage", goLabel: "Try the approval queue",
      text: "Containment disrupts the business, so automation proposes and people decide. Every decision is recorded and bound to exactly what was approved." },
    { title: "Measuring whether it works", terms: ["confusion-matrix", "recall", "precision", "false-close", "held-out", "circular-eval"], go: "#/triage", goLabel: "Read the confusion matrix",
      text: "A single accuracy number hides the costly mistake: closing a real attack. Look at where the errors land, and test on data the system was not tuned on." },
    { title: "AI in the SOC, and how it gets attacked", terms: ["rag", "retrieval", "prompt-injection", "rag-poisoning", "quarantine", "acl-filter"], go: "#/rag", goLabel: "Walk through the three RAG examples",
      text: "Models follow instructions in whatever they read. Logs, emails and documents become attack surface, so defences sit around the model, not inside it." },
    { title: "Running an incident", terms: ["ir-lifecycle", "incident", "containment", "persistence", "handoff-note"], go: "#/cases", goLabel: "Open a case and work it end to end",
      text: "An incident is more than a verdict: scope it, contain it, remove every foothold, recover, and write down what would have caught it sooner. A case keeps all of that in one place and exports as a report." },
    { title: "Mapping what you can see", terms: ["mitre-attack", "tactic", "technique", "coverage", "atomic-red-team"], go: "#/coverage", goLabel: "Open the coverage matrix",
      text: "ATT&CK gives everyone the same vocabulary for attacker behaviour. Coverage is a claim until a lab exercise proves the detection fires." },
  ];
  const LOOP = [["telemetry", "Collect"], ["detection-rule", "Detect"], ["alert", "Alert"], ["triage", "Triage"], ["containment", "Contain"], ["handoff-note", "Report"], ["tuning", "Improve"]];

  function renderLearn() {
    const cats = window.GLOSSARY_CATEGORIES;
    const keys = Object.keys(G);
    const search = h("input", { type: "text", id: "gsearch", placeholder: "Filter terms, e.g. kerberos or recall", autocomplete: "off", "aria-label": "Filter glossary",
      oninput: (e) => {
        const q = e.target.value.trim().toLowerCase();
        document.querySelectorAll(".gterm").forEach((el) => { el.hidden = !!q && !el.dataset.text.includes(q); });
        document.querySelectorAll(".gcat").forEach((sec) => { sec.hidden = !sec.querySelector(".gterm:not([hidden])"); });
      } });
    const page = h("div", { class: "page" },
      h("div", { class: "pagehead" }, h("div", null, h("h1", null, "Learn"),
        h("p", null, "A guided path through what this console shows, from where security data comes from up to how AI systems in a SOC get attacked. Every dotted word on every page links back here."))),
      h("section", { class: "section" },
        h("header", null, h("h2", null, "The security operations loop")),
        h("ol", { class: "loop" }, LOOP.map(([k, label], i) => h("li", null, h("span", { class: "loop-n mono" }, String(i + 1)), h("b", null, label), term(k))))),
      h("section", { class: "section" },
        h("header", null, h("h2", null, "A path through this console"), h("p", null, "Eleven short stops. Each names the ideas to know, then sends you to the page where you can see them in real (synthetic) data.")),
        h("ol", { class: "path" }, PATH.map((p) => h("li", { class: "panel" },
          h("h3", null, p.title), h("p", null, p.text),
          h("p", { class: "path-terms" }, p.terms.map((k) => term(k))),
          h("a", { href: p.go }, p.goLabel))))),
      h("section", { class: "section" },
        h("header", null, h("h2", null, `Glossary (${keys.length} terms)`), h("p", null, "Plain-language definitions written for this console."), search),
        cats.map(([c, label]) => h("div", { class: "gcat" },
          h("h3", null, label),
          h("dl", { class: "gloss" }, keys.filter((k) => G[k].c === c).sort((a, b) => G[a].t.localeCompare(G[b].t)).map((k) => {
            const g = G[k];
            return h("div", { class: "gterm" + (state.learnKey === k ? " focus" : ""), id: "g-" + k, "data-text": (g.t + " " + g.s + " " + (g.l || "")).toLowerCase() },
              h("dt", null, g.t), h("dd", null, h("p", null, g.s), g.l ? h("p", { class: "faint" }, g.l) : null, g.here ? h("p", { class: "here" }, h("b", null, "In this console: "), g.here) : null,
                g.see ? h("p", { class: "see" }, "Related: ", g.see.filter((x) => G[x]).map((x) => term(x))) : null));
          }))))));
    return page;
  }

  // ------------------------------------------------------------ routing and boot
  const PAGES = ["overview", "shift", "triage", "investigate", "cases", "hunt", "rag", "coverage", "proof", "homelab", "ragwalk", "network", "packets", "toolbox", "sops", "scripts", "write", "winlogs", "learn", "career", "brief"];
  function parseHash() {
    const parts = (location.hash || "#/overview").replace(/^#\/?/, "").split("/").map(decodeURIComponent);
    state.page = PAGES.includes(parts[0]) ? parts[0] : "overview";
    if (state.page === "triage") { if (parts[1]) state.runId = parts[1]; if (parts[2]) state.alertId = parts[2]; }
    state.learnKey = state.page === "learn" ? (parts[1] || null) : null;
    if (state.page === "hunt") state.huntId = parts[1] || null;
    if (state.page === "sops") state.sopId = parts[1] || null;
    if (state.page === "scripts") state.scriptId = parts[1] || null;
    if (state.page === "write") state.writeId = parts[1] || null;
    if (state.page === "packets") state.packetCap = parts[1] || null;
    if (state.page === "homelab") state.labStep = parts[1] || null;
    if (state.page === "ragwalk") state.ragStep = parts[1] || null;
    if (state.page === "brief") state.briefDate = parts[1] || null;
    if (state.page === "career") state.careerView = parts[1] || null;
    if (state.page === "shift") state.shiftDay = parts[1] ? parseInt(parts[1], 10) : null;
    if (state.page === "cases") { const nid = parts[1] || null; if (nid !== state.caseId) state.casePhase = null; state.caseId = nid; }
    if (state.page === "investigate") { state.invRun = parts[1] || null; state.invAlert = parts[2] || null; state.invStep = parseInt(parts[3] || "1", 10) || 1; }
  }
  function go(page, runId, alertId) {
    const hash = "#/" + [page, runId, alertId].filter(Boolean).map(encodeURIComponent).join("/");
    if (location.hash !== hash) location.hash = hash; else render();
  }
  let lastPage = null, lastLearnKey = null, lastInvKey = null;
  function render() {
    hideTip(true);
    renderChrome();
    const app = document.getElementById("app");
    if (!state.snap) {
      app.replaceChildren(h("div", { class: "panel placeholder" }, h("h1", null, "No snapshot"), h("p", null, "Build one with `python3 -m console.build`, or start live mode with `python3 -m console.serve`.")));
      return;
    }
    const views = { scripts: EXT.scripts, write: EXT.write, winlogs: EXT.winlogs, career: EXT.career, shift: EXT.shift, sops: EXT.sops, hunt: EXT.hunt, cases: EXT.cases, toolbox: EXT.toolbox, network: EXT.network, packets: EXT.packets, investigate: renderInvestigate, triage: renderTriage, rag: renderRag, coverage: renderCoverage, proof: EXT.proof, homelab: EXT.homelab || renderHomelab, ragwalk: EXT.ragwalk, brief: EXT.brief, learn: renderLearn, overview: renderOverview };
    const invKey = state.page === "investigate" ? `${state.invRun}/${state.invAlert}/${state.invStep}` : state.page === "hunt" ? "hunt/" + state.huntId : state.page === "cases" ? "case/" + state.caseId : state.page === "scripts" ? "script/" + state.scriptId : state.page === "write" ? "write/" + state.writeId : state.page === "homelab" ? "lab/" + state.labStep : state.page === "ragwalk" ? "ragwalk/" + state.ragStep : state.page === "brief" ? "brief/" + state.briefDate : state.page === "packets" ? "packets/" + state.packetCap : null;
    const keepY = lastPage === state.page && invKey === lastInvKey ? window.scrollY : 0;
    app.replaceChildren(views[state.page]());
    state.justStamped = null; // consumed: the stamp plays on this render only
    quietRepeatTerms(app);
    window.scrollTo(0, keepY);
    if (state.page === "learn" && state.learnKey && state.learnKey !== lastLearnKey) {
      const el = document.getElementById("g-" + state.learnKey);
      if (el) el.scrollIntoView({ block: "center" });
    }
    lastLearnKey = state.page === "learn" ? state.learnKey : null;
    lastPage = state.page;
    lastInvKey = invKey;
    logEvent("visit:" + state.page);
    if (state.page === "investigate" && state.invAlert) logEvent(`visit:investigate:${state.invAlert}:${state.invStep}`);
    if (EXT.renderCoach) EXT.renderCoach();
  }
  let tablesPromise = null;
  // The console's own synthetic identity and cloud data set (cloudlab.js) joins the triage-agents tables.
  function withCloud(t) { const c = window.SLC_CLOUD; if (c && t && t.datasets && !t.datasets[c.name]) t.datasets[c.name] = c.tables; return t; }
  function loadTables() {
    if (window.LAB_TABLES) return Promise.resolve(withCloud(window.LAB_TABLES));
    if (!tablesPromise) tablesPromise = new Promise((resolve, reject) => {
      const sc = document.createElement("script"); sc.src = "data/tables.js";
      sc.onload = () => window.LAB_TABLES ? resolve(withCloud(window.LAB_TABLES)) : reject(new Error("tables.js loaded but empty"));
      sc.onerror = () => { tablesPromise = null; reject(new Error("data/tables.js is missing: run python3 -m console.build")); };
      document.head.append(sc);
    });
    return tablesPromise;
  }
  const API = { h, term, info, chip, vchip, card, dataTable, fig, state, render, dsOf, runs, go, pct, num3, stringify, rowsWidget, decisionsOf, VERDICT, C, G, loadTables, logEvent };
  // Page modules register in order; each sees the API plus what earlier modules exported.
  const EXT = [window.SLC_EXT, ...(window.SLC_EXTS || [])].filter(Boolean).reduce((acc, fn) => Object.assign(acc, fn({ ...API, ext: acc })), {});
  const openCaseBtn = (run, a, cls) => EXT.createCaseFromAlert ? h("button", { type: "button", class: "btn small " + (cls || ""), onclick: () => { loadTables().catch(() => {}); EXT.createCaseFromAlert(run, a); } }, "Open a case") : null;

  async function loadLive() {
    const res = await fetch("/api/snapshot", { cache: "no-store" });
    if (!res.ok) throw new Error("snapshot " + res.status);
    state.snap = await res.json();
  }
  async function boot() {
    if (location.protocol.startsWith("http")) {
      try {
        const res = await fetch("/api/live", { cache: "no-store" });
        if (res.ok) { const inf = await res.json(); if (inf && inf.mode === "live") { state.live = true; state.liveInfo = inf; await loadLive(); } }
      } catch (e) { /* static host: stay in demo mode */ }
    }
    parseHash();
    window.addEventListener("hashchange", () => { const prev = state.page; parseHash(); if (prev !== state.page) state.result = null; render(); });
    render();
  }
  boot();
})();
