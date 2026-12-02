/* Security lab console. Vanilla JS, no dependencies.
   Static mode: renders window.SNAPSHOT (built by `python3 -m console.build`).
   Live mode: when served by `python3 -m console.serve` on 127.0.0.1, fetches a fresh
   snapshot from /api/snapshot and sends approve / reject to /api/decision, which runs
   triage-agents' own `approve` CLI. All data is rendered with textContent, never as HTML:
   the synthetic logs deliberately contain prompt-injection strings. */
(function () {
  "use strict";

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
  const VERDICT = {
    true_positive: "true positive", benign: "benign",
    needs_escalation: "escalate", needs_human_review: "human review",
  };
  const vchip = (v, extra) => h("span", { class: "chip v-" + v, title: v }, VERDICT[v] || v || "none", extra || null);
  const chip = (cls, text, title) => h("span", { class: "chip " + cls, title: title || null }, text);
  const stringify = (x) => typeof x === "string" ? x : Object.entries(x || {}).map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(", ") : (typeof v === "object" ? JSON.stringify(v) : v)}`).join("  |  ");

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
    // The snapshot's gate mirrors DryRunExecutor.check. For simulated decisions we re-run
    // the decision part of that check in the browser.
    const ds = decisionsOf(run, a);
    if (!a.gate.ok && /changed after it was proposed/.test(a.gate.reason)) return a.gate;
    if (!ds.length) return { ok: false, reason: "no approval record" };
    const last = ds[ds.length - 1];
    if (last.decision !== "approved") return { ok: false, reason: `latest decision is '${last.decision}'` };
    const agents = new Set(state.snap.triage.agent_identities || []);
    if (agents.has(String(last.approver || "").trim().toLowerCase())) return { ok: false, reason: "approver is not a human identity" };
    return { ok: true, reason: a.gate.ok ? a.gate.reason : "approved by a non-agent identity" };
  }

  // ------------------------------------------------------------ chrome
  function renderChrome() {
    const mode = document.getElementById("mode");
    mode.textContent = state.live ? "LIVE 127.0.0.1" : "STATIC DEMO";
    mode.className = "mode" + (state.live ? " live" : "");
    mode.title = state.live
      ? "Served by console.serve on loopback. Decisions are recorded by triage-agents' approve CLI."
      : "Bundled snapshot. Approve and reject are simulated in this browser tab.";

    const n = document.getElementById("notice");
    n.replaceChildren(
      h("strong", null, "Synthetic data only."), " No real tenant or workplace data.",
      h("span", { class: "sep" }, "|"),
      "Triage planner and judge are rule-based stubs (milestone 1), not an LLM.",
      h("span", { class: "sep" }, "|"),
      "Containment is dry-run only.",
      h("span", { class: "sep" }, "|"),
      state.live
        ? h("span", null, h("strong", null, "Live:"), " approve and reject call triage-agents' CLI on 127.0.0.1, on ",
            state.liveInfo && state.liveInfo.real_runs ? "the real run folders." : "copies of the run folders.")
        : h("span", null, h("strong", null, "Demo:"), " approve and reject are simulated in your browser.")
    );

    document.querySelectorAll(".nav a").forEach((a) => {
      if (a.dataset.page === state.page) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    });

    const s = state.snap;
    const src = (p) => p && p.source ? `${p.source.project} @ ${p.source.commit || "?"}${p.source.dirty ? " (uncommitted changes)" : ""}` : null;
    document.getElementById("foot").replaceChildren(
      h("span", null, s ? `Snapshot ${s.mode === "live" ? "read live" : "built"} ${s.generated_at}` : "No snapshot"),
      h("span", { class: "mono" }, [src(s && s.triage), src(s && s.rag), src(s && s.homelab)].filter(Boolean).join("   ")),
      h("span", null, "Approver names are typed, not authenticated.")
    );
  }

  // ------------------------------------------------------------ overview
  function renderOverview() {
    const s = state.snap, t = s.triage;
    const base = runs().filter((r) => r.kind === "baseline").slice(-1)[0];
    const faults = runs().filter((r) => r.kind === "fault");
    const allRuns = runs();
    const missedAll = allRuns.reduce((acc, r) => acc + (r.metrics.missed_malicious || 0), 0);
    const pending = base ? base.actions.filter((a) => decisionsOf(base, a).length === 0).length : 0;

    const triage = h("article", { class: "panel proj" },
      h("header", null, h("h2", null, "Alert triage agents"), chip("accent", "milestone 1")),
      h("p", { class: "what" }, "Planner, parallel read-only workers and a judge triage 31 Sentinel and Defender shaped alerts. A policy layer degrades anything doubtful to human review; containment waits in an approval queue."),
      base ? h("div", { class: "figs" },
        fig(pct(base.metrics.strict_accuracy), "strict accuracy, baseline"),
        fig(pct(base.metrics.routed_accuracy), "routed accuracy"),
        fig(pct(base.metrics.escalation_recall), "escalation recall"),
        fig(String(missedAll), `malicious closed as benign, all ${allRuns.length} runs`, missedAll === 0 ? "good" : ""),
      ) : h("p", { class: "muted" }, "No triage runs found."),
      h("p", { class: "caveat" }, "Baseline accuracy is circular: the stub's rules and the labels share an author. The fault-injection runs (", String(faults.length), ") are the more meaningful test."),
      h("footer", null, h("span", { class: "faint" }, `${pending} proposed actions awaiting a decision in the latest baseline`), h("a", { href: "#/triage" }, "Open triage"))
    );

    const r = s.rag, dev = (r.eval_sets || {}).dev || {}, held = (r.eval_sets || {}).heldout || {};
    const bm = dev.bm25;
    const variants = Object.keys(dev);
    const best = variants.slice().sort((a, b) => (dev[b]["mrr@10"] || 0) - (dev[a]["mrr@10"] || 0))[0];
    const rag = h("article", { class: "panel proj" },
      h("header", null, h("h2", null, "Detection RAG"), chip("neutral", "in progress")),
      h("p", { class: "what" }, "Retrieval over detection rules and runbooks with clearance-filtered indexes, injection and poisoning tests, and a labelled eval."),
      bm ? h("div", { class: "figs" },
        fig(num3(bm["recall@5"]), "recall@5, BM25, dev set"),
        fig(num3(bm["mrr@10"]), "MRR@10, BM25, dev set"),
        held.bm25 ? fig(num3(held.bm25["recall@5"]), "recall@5, held-out set") : null,
        fig(String(variants.length), "retrieval variants evaluated"),
      ) : h("p", { class: "muted" }, "No eval results found."),
      h("p", { class: "caveat" }, best ? `Best MRR@10 on dev: ${best}. ` : "", "Corpus and questions share an author, so lexical scores flatter. Generation is an extractive stub."),
      h("footer", null, h("span", { class: "faint" }, `${r.tests_defined} tests defined`), h("a", { href: "#/rag" }, "Details in milestone 2"))
    );

    const ex = s.homelab.exercises || [];
    const lab = h("article", { class: "panel proj" },
      h("header", null, h("h2", null, "Detection homelab"), chip("neutral", "planned")),
      h("p", { class: "what" }, "Attack, telemetry, Sigma and KQL detection, incident report. Isolated VMs on Apple Silicon."),
      h("ul", { class: "exlist" }, ex.map((e) => h("li", null,
        h("span", { class: "mono" }, e.id),
        h("span", null, cleanTitle(e), " ", h("span", { class: "faint mono" }, technique(e.attack))),
        chip(e.status === "verified" ? "ok" : e.status === "built" ? "accent" : "neutral", e.status)))),
      h("p", { class: "caveat" }, "Nothing installed or run yet, so no exercise has telemetry."),
      h("footer", null, h("span", { class: "faint" }, `${ex.length} exercises`), h("a", { href: "#/homelab" }, "Details in milestone 2"))
    );

    return h("div", { class: "page" },
      h("section", { class: "intro" },
        h("div", null,
          h("h1", null, "Security lab console"),
          h("p", null, "One view over three detection and response engineering projects: agent-assisted alert triage, retrieval over detection content, and a detection home lab. Every number here is read from the projects' own output files.")),
        h("p", { class: "src" }, "Published investigations are on ", h("a", { href: s.links.github, rel: "noopener" }, "github.com/kekoag6"), ". This console links to them and copies nothing from them.")),
      h("div", { class: "projects" }, triage, rag, lab),
      h("section", { class: "section" },
        h("header", null, h("h2", null, "Published investigations")),
        h("ul", { class: "inv" }, s.links.investigations.map((i) =>
          h("li", null, h("a", { href: i.url, rel: "noopener" }, h("span", null, i.name), h("span", { "aria-hidden": "true" }, "\u2197")))))),
      h("section", { class: "section" },
        h("header", null, h("h2", null, "What is real here")),
        h("div", { class: "truth" },
          truth("Data", "Synthetic. Generated by seeded scripts or written by hand; IPs from RFC 5737 ranges, .example domains."),
          truth("Triage pipeline", "Real code: parallel workers, timeouts, contracts, contradiction and injection checks, policy."),
          truth("Planner and judge", "Stubbed. Rule-based Python (stub-rules-v1). No language model is called."),
          truth("Approval gate", "Real ledger and hash-bound checks. Execution is a dry-run log; no containment connector exists."),
          truth("Approve and reject here", state.live ? "Live: runs triage-agents' approve CLI, which writes the ledger." : "Simulated in this browser tab. Nothing is recorded."),
          truth("Approver identity", "A typed name with no authentication. Documented as an open gap.")))
    );
  }
  const fig = (n, l, cls) => h("div", { class: "fig " + (cls || "") }, h("div", { class: "n" }, n), h("div", { class: "l" }, l));
  const truth = (b, s) => h("div", null, h("b", null, b), h("span", null, s));
  const technique = (s) => ((s || "").match(/T\d{4}(?:\.\d{3})?/) || [""])[0];
  const cleanTitle = (e) => String(e.title || "").replace(/^EX\d+\s*[—–-]\s*/, "");

  // ------------------------------------------------------------ triage
  function renderTriage() {
    const t = state.snap.triage;
    if (!runs().length) {
      return h("div", { class: "page" }, h("h1", null, "Alert triage"),
        h("p", { class: "empty" }, "No run folders found. Run `python3 -m triage run --tag baseline` in triage-agents, then rebuild the snapshot."));
    }
    if (!currentRun()) state.runId = defaultRunId();
    const run = currentRun();
    const m = run.metrics;

    const select = h("select", { id: "run", "aria-label": "Run",
      onchange: (e) => go("triage", e.target.value, state.alertId) },
      runs().map((r) => h("option", { value: r.run_id, selected: r.run_id === run.run_id }, `${r.label}  |  ${r.run_id.replace(/^run-/, "").slice(0, 15)}${r.has_ledger ? "  |  has decisions" : ""}`)));

    return h("div", { class: "page" },
      h("div", { class: "pagehead" },
        h("div", null,
          h("h1", null, "Alert triage"),
          h("p", null, "A planner picks investigation steps, workers run them in parallel as read-only queries over a synthetic log fixture, and a judge proposes a verdict. A deterministic policy layer can only move that verdict toward human review. Containment is proposed, never executed.")),
        h("div", { class: "runpick" }, h("label", { class: "field" }, "Run", select))),
      h("div", { class: "kv", style: null },
        kvp("model", run.meta.model), kvp("faults", Object.keys(run.meta.faults || {}).length ? stringify(run.meta.faults) : "none"),
        kvp("worker deadline", run.meta.timeout_s + " s"), kvp("alerts", m.alerts)),
      h("div", { class: "metrics" },
        fig(pct(m.strict_accuracy), "strict accuracy"),
        fig(pct(m.routed_accuracy), "routed accuracy"),
        fig(pct(m.escalation_recall), "escalation recall"),
        fig(pct(m.tp_recall), "true-positive recall"),
        fig(String(m.missed_malicious), "malicious closed as benign", m.missed_malicious === 0 ? "good" : ""),
        fig(pct(m.human_review_rate), "routed to a human")),
      h("section", { class: "section" },
        h("header", null, h("h2", null, "Alerts"), h("p", null, "Ground-truth label against the final verdict. Select an alert to see the plan, each worker's evidence and cited rows, the judge's proposal and any policy downgrade.")),
        renderSplit(run)),
      renderQueue(run),
      renderRunsTable(),
    );
  }
  const kvp = (k, v) => h("span", null, k + " ", h("b", null, v === undefined ? "n/a" : String(v)));

  const FILTERS = [
    ["all", "All"], ["miss", "Not strict match"], ["review", "Human review"], ["flags", "Overrides or injection"], ["fault", "Worker failed"],
  ];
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
    const t = state.snap.triage;
    const list = run.alerts.filter(alertPasses);
    if (!state.alertId || !run.alerts.some((a) => a.alert_id === state.alertId)) state.alertId = (list[0] || run.alerts[0]).alert_id;

    const filters = h("div", { class: "filters", role: "group", "aria-label": "Filter alerts" },
      FILTERS.map(([k, label]) => h("button", { class: "filter", "aria-pressed": String(state.filter === k), type: "button",
        onclick: () => { state.filter = k; render(); } }, label)));

    const items = list.length ? h("ul", { class: "alist" }, list.map((a) => {
      const meta = t.alerts[a.alert_id] || {};
      const lab = (t.labels[a.alert_id] || {}).label;
      return h("li", null, h("button", { type: "button", "aria-current": String(a.alert_id === state.alertId),
        "aria-label": `${a.alert_id} ${meta.AlertName || a.alert_type}: label ${VERDICT[lab] || lab}, final ${VERDICT[a.final_verdict] || a.final_verdict}`,
        onclick: () => { go("triage", run.run_id, a.alert_id); if (matchMedia("(max-width: 860px)").matches) document.getElementById("detail")?.scrollIntoView({ block: "start" }); } },
        h("span", { class: "id" }, a.alert_id),
        h("span", { class: "nm" }, meta.AlertName || a.alert_type),
        h("span", { class: "mark " + (a.strict_ok ? "ok" : "no"), title: a.strict_ok ? "final verdict matches label" : (a.routed_ok ? "not a strict match, but routed to a human" : "mismatch") },
          a.strict_ok ? "match" : (a.routed_ok ? "routed" : "miss")),
        h("span", { class: "vv" }, "label ", vchip(lab), " final ", vchip(a.final_verdict),
          a.overrides.length ? chip("warn", "override") : null,
          a.injection_flags.length ? chip("bad", "injection") : null,
          a.workers.some((w) => w.status !== "ok") ? chip("warn", "worker failed") : null)));
    })) : h("p", { class: "empty" }, "No alerts match this filter in this run.");

    const a = run.alerts.find((x) => x.alert_id === state.alertId);
    return h("div", { class: "split" },
      h("aside", { class: "panel alerts", "aria-label": "Alert list" }, filters, items),
      h("div", { class: "detail", id: "detail" }, a ? renderAlert(run, a) : null));
  }

  function rowsWidget(ids) {
    const rowsIdx = state.snap.triage.rows || {};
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

  function renderAlert(run, a) {
    const t = state.snap.triage;
    const meta = t.alerts[a.alert_id] || {};
    const lab = t.labels[a.alert_id] || {};
    const p = a.proposal || {};
    const downgraded = a.final_verdict === "needs_human_review" && p.verdict && p.verdict !== "needs_human_review";

    const head = h("div", { class: "panel ahead" },
      h("div", { class: "top" }, h("h2", { class: "mono" }, a.alert_id), h("h2", null, meta.AlertName || a.alert_type),
        chip(meta.Severity === "High" ? "bad" : meta.Severity === "Medium" ? "warn" : "neutral", (meta.Severity || "").toLowerCase() || "n/a", "severity")),
      h("p", { class: "desc" }, meta.Description || ""),
      h("div", { class: "kv" }, kvp("type", a.alert_type), kvp("time", meta.TimeGenerated),
        Object.entries(meta.Entities || {}).map(([k, v]) => kvp(k, Array.isArray(v) ? v.join(", ") : v)),
        kvp("pipeline", (a.duration_ms ?? "?") + " ms")));

    const verdicts = h("div", { class: "panel verdicts" },
      h("div", null, h("span", { class: "cap" }, "Ground truth label"), vchip(lab.label),
        h("p", { class: "why" }, lab.rationale || ""),
        lab.evidence ? h("div", null, h("span", { class: "cap" }, "Labelled evidence rows"), rowsWidget(lab.evidence.map((e) => e.row_id))) : null),
      h("div", null, h("span", { class: "cap" }, `Judge proposal (${a.model})`),
        h("div", null, p.verdict ? vchip(p.verdict) : chip("bad", "no proposal"), " ", h("span", { class: "conf" }, p.confidence !== undefined ? `confidence ${Number(p.confidence).toFixed(2)}` : "")),
        h("p", { class: "why" }, p.rationale || ""),
        a.model_error ? h("p", { class: "why" }, "Model error: ", a.model_error) : null),
      h("div", null, h("span", { class: "cap" }, "Final verdict after policy"),
        h("div", null, vchip(a.final_verdict), " ", h("span", { class: "conf" }, `confidence ${Number(a.confidence).toFixed(2)}`)),
        downgraded ? h("p", { class: "why" }, "Policy downgraded the judge's ", h("b", null, VERDICT[p.verdict]), " to needs human review.") : null,
        h("p", { class: "why" }, a.strict_ok ? "Strict match with the label." : a.routed_ok ? "Not a strict match, but a human sees it (counts as routed correctly)." : "Does not match the label.",
          a.evidence_recall !== undefined && a.evidence_recall !== null ? ` Evidence recall ${pct(a.evidence_recall)}.` : "")));

    const flagItems = [
      ...a.overrides.map((o) => ["warn", "policy override", stringify(o)]),
      ...a.contradictions.map((c) => ["warn", "contradiction", stringify(c)]),
      ...a.injection_flags.map((f) => ["bad", "injection flagged", `${f.location}: ${f.excerpt}`]),
      ...a.dropped_actions.map((d) => ["neutral", "dropped action", stringify(d)]),
      ...a.plan_notes.map((n) => ["neutral", "plan note", stringify(n)]),
    ];
    const flags = flagItems.length ? h("div", { class: "panel" },
      h("div", { class: "blockhead" }, h("h3", null, "Policy and guardrail findings"), h("p", null, "Raised by the deterministic policy layer, not the model. Injection text is shown inert.")),
      h("div", { class: "flags" }, flagItems.map(([c, k, txt]) => h("div", { class: "flag" }, chip(c, k), h("span", { class: "t" }, txt))))) : null;

    const statusOf = Object.fromEntries(a.workers.map((w) => [w.step, w.status]));
    const plan = h("div", { class: "panel" },
      h("div", { class: "blockhead" }, h("h3", null, "Planner's chosen steps"), h("p", null, "Mandatory steps per alert type are re-added by policy; unknown steps are dropped.")),
      h("div", { class: "plan" }, a.plan.map((s, i) => [i ? h("span", { class: "arrow", "aria-hidden": "true" }, "+") : null,
        h("span", { class: "step " + (statusOf[s] || "") }, s, statusOf[s] && statusOf[s] !== "ok" ? ` (${statusOf[s]})` : "")])));

    const workers = h("div", { class: "panel" },
      h("div", { class: "blockhead" }, h("h3", null, "Worker evidence"), h("p", null, "Each claim must cite rows from the worker's own tables. Select a row id to read it.")),
      a.workers.map((w) => h("div", { class: "worker" },
        h("div", { class: "wh" }, h("span", { class: "wname" }, w.step),
          chip(w.status === "ok" ? "ok" : "warn", w.status),
          h("span", { class: "faint mono" }, `${w.rows_read} rows read, ${w.duration_ms} ms`)),
        w.error ? h("p", { class: "err" }, w.error) : null,
        (w.signals || []).length ? (w.signals || []).map((s) => h("div", { class: "sig" },
          h("span", { class: "pol " + s.polarity }, `${s.polarity} / ${s.severity}`),
          h("div", null, h("span", { class: "nm" }, s.name), " ", h("span", { class: "dt" }, s.detail),
            s.entity ? h("div", { class: "faint mono" }, s.entity) : null,
            rowsWidget(s.rows)))) : (w.status === "ok" ? h("p", { class: "faint" }, "No signals: this step found nothing notable.") : null))));

    const acts = run.actions.filter((x) => x.alert_id === a.alert_id);
    const containment = h("div", { class: "panel" },
      h("div", { class: "blockhead" }, h("h3", null, "Proposed containment for this alert"),
        h("p", null, acts.length ? "Targets are limited to the alert's own entities. Each needs a human decision." : "None. Benign and human-review verdicts never propose containment.")),
      acts.length ? actionsTable(run, acts, false) : null);

    const note = h("div", { class: "panel" },
      h("div", { class: "blockhead" }, h("h3", null, "Analyst handoff note"), h("p", null, "Written by the pipeline for the human who picks this up.")),
      h("pre", { class: "note" }, a.handoff_note));

    return [head, verdicts, flags, plan, workers, containment, note];
  }

  // ------------------------------------------------------------ approval queue
  function decisionCell(run, a) {
    const ds = decisionsOf(run, a);
    if (!ds.length) return h("span", { class: "faint" }, "pending");
    const last = ds[ds.length - 1];
    return h("span", null, chip(last.decision === "approved" ? "ok" : "bad", last.decision), " ",
      h("span", { class: "faint" }, "by ", last.approver), last.simulated ? h("span", null, " ", h("span", { class: "sim" }, "SIMULATED")) : null);
  }
  function gateCell(run, a) {
    const g = gateOf(run, a);
    const executed = (a.executed || []).length;
    return h("span", { class: "gate " + (g.ok ? "ok" : "no") },
      g.ok ? "would dry-run" : "refuses: " + g.reason,
      executed ? h("span", { class: "faint" }, ` (dry-run logged ${executed}x)`) : null);
  }
  function actionsTable(run, acts, showAlert) {
    return h("div", { class: "scroll-x" }, h("table", { class: "data queue stack" },
      h("thead", null, h("tr", null,
        h("th", null, "Action"), showAlert ? h("th", null, "Alert") : null, h("th", null, "Kind"), h("th", null, "Target"),
        h("th", null, "Decision"), h("th", null, "Execute gate"), h("th", null, h("span", { class: "skip-label" }, "Decide")))),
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
    const approver = h("input", { type: "text", id: "approver", value: state.approver, maxlength: "64", autocomplete: "off",
      "aria-describedby": "approver-help", oninput: (e) => { state.approver = e.target.value; localStorage.setItem("slc-approver", state.approver); } });
    const note = h("input", { type: "text", id: "note", value: state.note, maxlength: "200", autocomplete: "off",
      oninput: (e) => { state.note = e.target.value; } });
    const ledger = run.ledger.concat(state.live ? [] : run.actions.flatMap((a) => simFor(run.run_id, a.action_id)));
    ledger.sort((x, y) => String(x.decided_at).localeCompare(String(y.decided_at)));

    return h("section", { class: "section", id: "queue" },
      h("header", null, h("h2", null, "Approval queue"),
        h("p", null, "The pipeline can only append proposals here. A decision is written to a separate ledger by triage-agents' approve command, which refuses agent identities. The executor acts only on the latest approval for the exact action hash, and even then only logs a dry run.")),
      h("div", { class: "panel" },
        h("div", { class: "queuebar" },
          h("label", { class: "field" }, "Approver name", approver,
            h("span", { class: "help", id: "approver-help" }, "Typed, not authenticated. Agent names such as judge or system are refused.")),
          h("label", { class: "field" }, "Note (optional)", note, h("span", { class: "help" }, "Stored with the decision.")),
          h("div", { class: "help" }, state.live
            ? `Live: runs python3 -m triage approve against ${state.liveInfo && state.liveInfo.real_runs ? "the real run folder" : "a copy of the run folder"}.`
            : h("span", null, "Demo: simulated in this tab only. ", h("button", { class: "linkbtn", type: "button", onclick: () => { simClear(); state.result = null; render(); } }, "Clear simulated decisions")))),
        state.result ? h("div", { class: "result " + (state.result.ok ? "ok" : "no"), role: "status" }, state.result.text) : null,
        actionsTable(run, run.actions, true)),
      h("div", { class: "panel", style: null },
        h("div", { class: "blockhead" }, h("h3", null, "Approval ledger"), h("p", null, `${ledger.length} decisions in this run. Executed dry runs: ${run.executed.length}.`)),
        ledger.length ? h("div", { class: "scroll-x" }, h("table", { class: "data stack" },
          h("thead", null, h("tr", null, h("th", null, "Decided"), h("th", null, "Action"), h("th", null, "Decision"), h("th", null, "Approver"), h("th", null, "Note"))),
          h("tbody", null, ledger.map((d) => h("tr", null,
            h("td", { class: "mono", "data-k": "decided" }, d.decided_at),
            h("td", { class: "mono", "data-k": "action" }, d.action_id),
            h("td", { "data-k": "decision" }, chip(d.decision === "approved" ? "ok" : "bad", d.decision), d.simulated ? h("span", null, " ", h("span", { class: "sim" }, "SIMULATED")) : null),
            h("td", { "data-k": "approver" }, d.approver),
            h("td", { class: "full", "data-k": "note" }, d.note || "")))))) : h("p", { class: "empty" }, "No decisions recorded for this run yet."),
        run.executed.length ? h("div", { class: "scroll-x" }, h("table", { class: "data stack" },
          h("thead", null, h("tr", null, h("th", null, "Executed"), h("th", null, "Action"), h("th", null, "Kind"), h("th", null, "Target"), h("th", null, "Result"))),
          h("tbody", null, run.executed.map((x) => h("tr", null,
            h("td", { class: "mono", "data-k": "executed" }, x.executed_at), h("td", { class: "mono", "data-k": "action" }, x.action_id),
            h("td", { class: "mono", "data-k": "kind" }, x.kind), h("td", { class: "mono", "data-k": "target" }, x.target),
            h("td", { class: "full", "data-k": "result" }, x.result)))))) : null));
  }

  async function decide(run, a, decision) {
    const who = (state.approver || "").trim();
    if (state.live) {
      state.busy = true; state.result = { ok: true, text: "Running triage approve..." }; render();
      try {
        const res = await fetch("/api/decision", { method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ run: run.run_id, action: a.action_id, decision, approver: who, note: state.note }) });
        const body = await res.json();
        if (!res.ok) state.result = { ok: false, text: `Refused by the console server (${res.status}): ${body.error}` };
        else state.result = { ok: body.ok, text: `$ ${body.command}\nexit ${body.exit_code}\n${(body.stdout || "").trim().split("\n").slice(-1)[0] || ""}${body.stderr ? "\n" + body.stderr.trim() : ""}` };
        await loadLive();
      } catch (e) {
        state.result = { ok: false, text: "Request failed: " + e.message };
      }
      state.busy = false; render();
      return;
    }
    // Static demo: mirror the CLI's checks, then record in sessionStorage only.
    const agents = new Set(state.snap.triage.agent_identities || []);
    let refusal = null;
    if (!who) refusal = "an approver name is required";
    else if (who.length > 64) refusal = "approver name must be at most 64 characters";
    else if (agents.has(who.toLowerCase())) refusal = `'${who}' is an agent identity and cannot approve actions`;
    if (refusal) {
      state.result = { ok: false, text: `[demo] refused: ${a.action_id}: ${refusal}` };
    } else {
      const rec = { action_id: a.action_id, approver: who, decision: decision === "reject" ? "rejected" : "approved",
        note: state.note, decided_at: new Date().toISOString().replace(/\.\d+Z$/, "Z"), simulated: true };
      simAdd(run.run_id, a.action_id, rec);
      state.result = { ok: true, text: `[demo] simulated: ${rec.decision} ${a.action_id} (${a.kind} ${a.target}) by ${who}. Nothing was written to any ledger.` };
    }
    render();
  }

  function renderRunsTable() {
    const t = state.snap.triage;
    const rows = runs().map((r) => ({ src: "run folder", label: r.label, id: r.run_id, m: r.metrics, sel: r.run_id === state.runId }))
      .concat((t.reports || []).map((r) => ({ src: "committed report", label: r.label, id: r.name, m: r.metrics })));
    return h("section", { class: "section" },
      h("header", null, h("h2", null, "All runs, including fault injection"),
        h("p", null, "Fault runs break one worker on purpose: a timeout, or a worker that forges benign claims. Accuracy drops; the line that matters is that nothing malicious is closed and every escalation still reaches a person.")),
      h("div", { class: "panel scroll-x" }, h("table", { class: "data stack" },
        h("thead", null, h("tr", null, h("th", null, "Run"), h("th", null, "Source"), h("th", { class: "num" }, "Strict"), h("th", { class: "num" }, "Routed"),
          h("th", { class: "num" }, "Esc. recall"), h("th", { class: "num" }, "TP recall"), h("th", { class: "num" }, "Malicious closed"), h("th", { class: "num" }, "To a human"))),
        h("tbody", null, rows.map((r) => h("tr", { class: r.sel ? "sel" : null },
          h("td", { class: "full", "data-k": "run" }, h("div", null, r.label), h("div", { class: "faint mono" }, r.id)),
          h("td", { "data-k": "source" }, r.src),
          h("td", { class: "num", "data-k": "strict" }, pct(r.m.strict_accuracy)),
          h("td", { class: "num", "data-k": "routed" }, pct(r.m.routed_accuracy)),
          h("td", { class: "num", "data-k": "esc. recall" }, pct(r.m.escalation_recall)),
          h("td", { class: "num", "data-k": "tp recall" }, pct(r.m.tp_recall)),
          h("td", { class: "num", "data-k": "malicious closed" }, String(r.m.missed_malicious)),
          h("td", { class: "num", "data-k": "to a human" }, pct(r.m.human_review_rate))))))));
  }

  // ------------------------------------------------------------ milestone 2 placeholders
  function renderPlaceholder(title, items, note) {
    return h("div", { class: "page" }, h("h1", null, title),
      h("div", { class: "panel placeholder section" },
        h("p", null, "This page arrives in milestone 2, after review. It will show:"),
        h("ul", null, items.map((i) => h("li", null, i))),
        h("p", { class: "faint" }, note)));
  }

  // ------------------------------------------------------------ routing and boot
  function parseHash() {
    const parts = (location.hash || "#/overview").replace(/^#\/?/, "").split("/").map(decodeURIComponent);
    state.page = ["overview", "triage", "rag", "homelab"].includes(parts[0]) ? parts[0] : "overview";
    if (state.page === "triage") {
      if (parts[1]) state.runId = parts[1];
      if (parts[2]) state.alertId = parts[2];
    }
  }
  function go(page, runId, alertId) {
    const hash = "#/" + [page, runId, alertId].filter(Boolean).map(encodeURIComponent).join("/");
    if (location.hash !== hash) location.hash = hash; else render();
  }

  function render() {
    renderChrome();
    const app = document.getElementById("app");
    if (!state.snap) {
      app.replaceChildren(h("div", { class: "panel placeholder" }, h("h1", null, "No snapshot"),
        h("p", null, "Build one with `python3 -m console.build`, or start live mode with `python3 -m console.serve`.")));
      return;
    }
    let view;
    if (state.page === "triage") view = renderTriage();
    else if (state.page === "rag") view = renderPlaceholder("Detection RAG", [
      "Retrieval variants (BM25, LSA, hybrid, rerank) with recall@k and MRR on the dev, held-out and public sets",
      "An example query with retrieved chunks, citations and the clearance filter removing restricted chunks",
      "The prompt-injection and poisoning tests, pass or fail, and what each one proves"],
      "detection-rag is still being worked on; its headline numbers are on the overview.");
    else if (state.page === "homelab") view = renderPlaceholder("Detection homelab", [
      "Each exercise as attack, telemetry, Sigma and KQL detection, and incident report",
      "MITRE ATT&CK technique mapping",
      "Status per exercise: planned, built or verified"],
      "Nothing in the lab has been installed or run yet, so every exercise is planned.");
    else view = renderOverview();
    const keepY = state.page === "triage" ? window.scrollY : 0;
    app.replaceChildren(view);
    window.scrollTo(0, keepY);
  }

  async function loadLive() {
    const res = await fetch("/api/snapshot", { cache: "no-store" });
    if (!res.ok) throw new Error("snapshot " + res.status);
    state.snap = await res.json();
  }

  async function boot() {
    if (location.protocol.startsWith("http")) {
      try {
        const res = await fetch("/api/live", { cache: "no-store" });
        if (res.ok) {
          const info = await res.json();
          if (info && info.mode === "live") { state.live = true; state.liveInfo = info; await loadLive(); }
        }
      } catch (e) { /* static host: stay in demo mode */ }
    }
    parseHash();
    window.addEventListener("hashchange", () => { const prev = state.page; parseHash(); if (prev !== state.page) state.result = null; render(); });
    render();
  }
  boot();
})();
