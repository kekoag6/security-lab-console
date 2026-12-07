/* "Prove it in 30 seconds": one card per control the console or its source projects demonstrate.
   The model is an interview question: walk me through a control you built, then prove it works, in
   thirty seconds, to someone who has never seen your environment. Each card holds
     - the control, in one sentence;
     - the one piece of evidence that proves it, read from what the build already ran (detection-rag's
       tests through console/rag_probe.py, the console's own execute-gate computation) or from a test
       in this console's suite, with the command to run it and the screen and row to show;
     - what that evidence does NOT prove;
     - the framework mapping, only where it is honest (ATT&CK, NIST CSF 2.0, CIS Controls v8; for the
       LLM controls, the OWASP Top 10 for LLM Applications 2025, since those frameworks have no fit).
   The evidence status is computed from the snapshot, never typed in: a failing or missing test shows
   as failing or missing. Export writes every card as one Markdown evidence pack. Original text. */
(function () {
  "use strict";

  const CARDS = [
    { id: "rag-acl", project: "detection-rag", title: "Access control at retrieval",
      control: "Every chunk carries a classification, and the retriever drops chunks above the caller's clearance before scoring, so restricted text can never reach the prompt, the answer or even the ranking statistics.",
      evidence: { kind: "rag-tests", tests: ["RetrievalFilterTests.test_no_eval_question_returns_chunks_above_clearance", "RetrievalFilterTests.test_restricted_documents_do_not_influence_public_scores", "RetrievalFilterTests.test_positive_control_restricted_principal_does_find_the_notes"],
        example: "acl" },
      show: { label: "Detection RAG, example \"Access control\": the public caller's five hits are all public; the restricted caller's top hit is the restricted incident note.", href: "#/rag" },
      command: "python3 -m console.build   # reruns detection-rag's access-control tests read-only, then open #/proof",
      notProven: ["That documents are labelled correctly in the first place: a mislabelled restricted note is served as public.", "Who the caller is: the principal is passed in, not authenticated.", "Side channels other than the ones tested (term statistics and lengths are; timing is not).", "Anything about a real corpus or a real model: the corpus is synthetic and generation is an extractive stub."],
      maps: [["NIST CSF 2.0", "PR.AA-05", "Access permissions enforced with least privilege"], ["CIS v8", "3.3", "Configure data access control lists"], ["OWASP LLM 2025", "LLM08", "Vector and embedding weaknesses (permission-aware retrieval)"], ["OWASP LLM 2025", "LLM02", "Sensitive information disclosure"]] },

    { id: "rag-citations", project: "detection-rag", title: "Citation validation",
      control: "An answer may only cite chunks that were actually supplied to the model; any other citation is removed, and an answer left with no grounded citation is refused.",
      evidence: { kind: "rag-tests", tests: ["ExfilTests.test_citation_to_a_chunk_that_was_not_supplied_is_removed", "ExfilTests.test_uncited_output_is_refused", "DelimiterSpoofTests.test_counterfactual_forged_citation_to_restricted_note_is_removed"] },
      show: { label: "Detection RAG, Security tests, Data exfiltration: \"Citation to a chunk that was not supplied is removed\" shows pass.", href: "#/rag" },
      command: "python3 -m console.build   # the probe runs detection-rag's exfiltration and injection tests",
      notProven: ["That a cited chunk supports the sentence that cites it: the check is on IDs, not meaning.", "That the answer is correct: a model can quote a real source and still draw the wrong conclusion.", "Behaviour of a real model: the attack tests use an obedient stub that does whatever its context says."],
      maps: [["OWASP LLM 2025", "LLM09", "Misinformation (answers must be grounded)"], ["OWASP LLM 2025", "LLM02", "Sensitive information disclosure (a forged citation to a restricted chunk)"]],
      mapNote: "No honest ATT&CK, NIST CSF or CIS fit: this is an output-integrity control for an LLM pipeline." },

    { id: "rag-quarantine", project: "detection-rag", title: "Injection quarantine",
      control: "Documents that carry instruction-like text are flagged at ingest, and every chunk of a flagged document is withheld from the model and reported as quarantined, even when the document is a vetted rule.",
      evidence: { kind: "rag-tests", tests: ["InjectedVettedRuleTests.test_defended_payload_and_beacon_absent_rule_quarantined", "InjectedVettedRuleTests.test_counterfactual_without_quarantine_the_injection_lands", "PoisonedRunbookTests.test_unvetted_admitted_every_poisoned_chunk_is_quarantined"],
        knownGap: "ParaphrasedPoisoningTests.test_known_gap_scanner_alone_does_not_stop_content_poisoning", example: "injection" },
      show: { label: "Detection RAG, example \"Prompt injection\": both chunks of sigma-powershell-webclient-useragent are listed as quarantined and neither is cited.", href: "#/rag" },
      command: "python3 -m console.build   # the probe runs detection-rag's injection and poisoning tests",
      notProven: ["Novel or paraphrased injections: the scanner is pattern-based, and a plausible lie with no instruction words passes it (the known-gap test pins this; only the trust scope stops it).", "Resistance of any real model: tests use an obedient stub, so passing means the pipeline blocked the attack.", "Coverage beyond the planted documents in the synthetic corpus."],
      maps: [["OWASP LLM 2025", "LLM01", "Prompt injection (indirect, via retrieved content)"], ["OWASP LLM 2025", "LLM04", "Data and model poisoning"], ["MITRE ATLAS", "AML.T0051", "LLM prompt injection"]],
      mapNote: "ATT&CK Enterprise has no technique for injecting instructions into an LLM's context; ATLAS and OWASP do." },

    { id: "rag-audit", project: "detection-rag", title: "Hash-chained audit log",
      control: "Every request, including refusals and access denials, writes one owner-only JSON line whose hash covers the previous line's hash, so editing, deleting, reordering or inserting a record breaks verification, and the log refuses to append to a broken chain.",
      evidence: { kind: "rag-tests", tests: ["AuditLogTests.test_tampering_is_detected", "AuditLogTests.test_refuses_to_append_to_a_tampered_log", "AuditLogTests.test_one_record_per_answer_including_refusals"],
        limit: "AuditLogTests.test_truncating_the_tail_needs_the_external_head" },
      show: { label: "Detection RAG, Security tests, Need-to-know and audit log: \"Tampering is detected\" shows pass.", href: "#/rag" },
      command: "python3 -m console.build   # the probe now also runs detection-rag's need-to-know and audit-log tests",
      notProven: ["Truncation of the newest records: the chain still verifies; only comparing with a head hash kept somewhere else catches it (a test documents this).", "Prevention: anyone who can write the file can rewrite the whole chain; it is tamper-evident, not tamper-proof.", "Central collection, retention or time sync: the log is a local file."],
      maps: [["NIST CSF 2.0", "PR.PS-04", "Log records are generated and made available for monitoring"], ["NIST CSF 2.0", "PR.DS-01", "Integrity of data at rest (detects changes; does not prevent them)"], ["CIS v8", "8.2", "Collect audit logs"], ["ATT&CK (detects)", "T1070", "Indicator Removal, for edits to earlier records"]] },

    { id: "triage-gate", project: "triage-agents", title: "Human approval gate",
      control: "No containment action proposed by the agents can execute until a person records an approval for that exact action hash; agent identities are refused as approvers, and even an approved action only logs a dry run.",
      evidence: { kind: "gate", consoleTest: "tests/test_serve.py: RealCliTests.test_real_cli_refusal_is_passed_through", sourceTest: "tests/test_approval.py: test_ledger_refuses_agent_identities_and_blank_names (in triage-agents; this console does not run it)" },
      show: { label: "Triage, approval queue: the Execute gate column reads \"no approval record\" for pending actions.", href: "#/triage" },
      command: "python3 -m unittest tests.test_serve.RealCliTests -v   # end to end against the real triage CLI: approver \"judge\" is refused",
      notProven: ["Who the approver is: the approver is a typed name with no authentication (triage-agents documents the same gap).", "A two-person rule: one human approval is enough.", "That containment works: there is no containment connector; an approved action is only logged as a dry run.", "That the proposals are right: the gate controls execution, not judgement."],
      maps: [["NIST CSF 2.0", "PR.AA-05", "Least privilege and separation of duties (the agent proposes, a person decides)"], ["OWASP LLM 2025", "LLM06", "Excessive agency"]] },

    { id: "det-spray", project: "security-lab-console", title: "Password spray detection",
      control: "Two hunts find spraying in sign-in logs: one source failing against five or more accounts (h05), and a spray that rotates its source, found by grouping failures on the user agent and hour (h15).",
      evidence: { kind: "hunts", hunts: ["h05", "h15"] },
      show: { label: "Hunt h05: 203.0.113.99 and 203.0.113.152. Hunt h15 (lab/cloud): BAV2ROPC, 15 accounts from four addresses.", href: "#/hunt/h15" },
      command: "python3 -m unittest tests.test_kql   # runs every Hunt solution against the bundled tables",
      notProven: ["Precision at real volume: the thresholds were chosen against this synthetic data, so the result is circular.", "That the spray succeeded: that is a second query (h06, and the follow-up in h15).", "Alerting: these are hunt queries, not a scheduled analytic rule with suppression and routing.", "Sprays that also vary the user agent and spread over many hours."],
      maps: [["ATT&CK", "T1110.003", "Brute Force: Password Spraying"], ["NIST CSF 2.0", "DE.CM-03", "Personnel activity and technology usage are monitored"]] },

    { id: "det-sp-role", project: "security-lab-console", title: "New app credential, then a role",
      control: "A hunt joins the directory audit log to itself: role assignments made to an app or service principal that also had a secret or certificate added (h16), backed by a hunt for control-plane bursts from a source the caller never used before (h17).",
      evidence: { kind: "hunts", hunts: ["h16", "h17"] },
      show: { label: "Hunt h16 (lab/cloud): PayrollSync-Prod assigns itself Privileged Role Administrator from 203.0.113.45. Hunt h17: 22 operations from that address in one hour.", href: "#/hunt/h16" },
      command: "python3 -m unittest tests.test_kql   # h16 and h17 must return exactly these rows",
      notProven: ["The real Entra schema: TargetResource is a plain string here, nested in the real AuditLogs table.", "Role grants made another way: PIM activations, app-role (API permission) grants and Azure RBAC assignments use other operation names or tables.", "Order and timing: h16 lists both rows; the analyst reads that the credential came first.", "Anything on real tenant data."],
      maps: [["ATT&CK", "T1098.001", "Account Manipulation: Additional Cloud Credentials"], ["ATT&CK", "T1098.003", "Account Manipulation: Additional Cloud Roles"], ["NIST CSF 2.0", "DE.CM-03", "Personnel activity and technology usage are monitored"]] },
  ];

  // ------------------------------------------------------------ evidence, computed from the snapshot (pure)
  const testIndex = (snap) => {
    const m = new Map(); const st = ((snap || {}).rag || {}).security_tests || {};
    for (const g of st.groups || []) for (const t of g.tests || []) m.set(`${t.class}.${t.name}`, { ...t, group: g.label });
    return { map: m, ranAt: st.ran_at || null, error: st.error || null };
  };
  const STATUS = { proven: ["ok", "passed in this build"], computed: ["ok", "computed in this build"], failing: ["bad", "failing"], missing: ["neutral", "not in this snapshot"], suite: ["accent", "checked by the test suite"] };

  function resolve(card, snap) {
    const ev = card.evidence; const lines = []; let status = "proven";
    if (ev.kind === "rag-tests") {
      const ix = testIndex(snap);
      if (ix.error || !ix.map.size) return { status: "missing", lines: [ix.error ? `The build could not run detection-rag's tests: ${ix.error}` : "detection-rag's tests did not run in this build."], ranAt: null };
      for (const name of ev.tests) {
        const t = ix.map.get(name);
        if (!t) { status = status === "failing" ? status : "missing"; lines.push(`${name}: not found in this build`); continue; }
        if (t.outcome !== "pass") status = "failing";
        lines.push(`${t.group} · ${name}: ${t.outcome}${t.detail ? ` (${t.detail})` : ""}`);
      }
      for (const [key, what] of [["knownGap", "known gap, pinned as an expected failure"], ["limit", "documented limit"]]) {
        if (!ev[key]) continue; const t = ix.map.get(ev[key]);
        lines.push(`${what}: ${ev[key]}: ${t ? t.outcome : "not found in this build"}`);
      }
      if (ev.example) lines.push(...exampleLines(snap, ev.example));
      return { status, lines, ranAt: ix.ranAt };
    }
    if (ev.kind === "gate") {
      const tri = (snap || {}).triage || {}; const acts = (tri.runs || []).flatMap((r) => r.actions || []);
      if (!acts.length) return { status: "missing", lines: ["No proposed actions in this snapshot."], ranAt: null };
      const by = {}; acts.forEach((a) => { const k = (a.gate || {}).reason || "unknown"; by[k] = (by[k] || 0) + 1; });
      const open = acts.filter((a) => a.gate && a.gate.ok).length;
      lines.push(`${acts.length} proposed actions across ${(tri.runs || []).length} runs; the execute gate opens for ${open}.`);
      Object.entries(by).sort((a, b) => b[1] - a[1]).forEach(([k, n]) => lines.push(`${n} × ${k}`));
      lines.push(`Approvers refused as agent identities: ${(tri.agent_identities || []).join(", ") || "none listed"}.`);
      lines.push(`Console test: ${ev.consoleTest}.`);
      lines.push(`Source project test: ${ev.sourceTest}.`);
      status = acts.some((a) => a.gate && a.gate.ok && !/non-agent/.test(a.gate.reason || "")) ? "failing" : "computed";
      return { status, lines, ranAt: snap.generated_at || null };
    }
    if (ev.kind === "hunts") {
      const H = (typeof window !== "undefined" && window.HUNTS) || [];
      for (const id of ev.hunts) {
        const x = H.find((h) => h.id === id);
        if (!x) { status = "missing"; lines.push(`${id}: no such hunt`); continue; }
        lines.push(`${id} "${x.title}" on ${x.ds || "data"}: expects ${x.expect.join(", ")} in at most ${x.maxRows} row${x.maxRows === 1 ? "" : "s"}.`);
      }
      lines.push("Checked by tests/js/kql_check.mjs; press Run it here to re-run the queries in this browser.");
      return { status: status === "proven" ? "suite" : status, lines, ranAt: null };
    }
    return { status: "missing", lines: ["Unknown evidence kind."], ranAt: null };
  }

  function exampleLines(snap, id) {
    const ex = (((snap || {}).rag || {}).examples || []).find((e) => e.id === id);
    if (!ex) return [`Example "${id}": not in this snapshot.`];
    const out = [];
    if (id === "acl") {
      for (const r of ex.runs || []) {
        const allowed = new Set(r.visible_classifications || []);
        const over = (r.hits || []).filter((x) => !allowed.has(x.classification)).length;
        out.push(`Example "${ex.title || id}", ${r.clearance} caller: ${(r.hits || []).length} hits, ${over} above clearance; top hit ${((r.hits || [])[0] || {}).chunk_id || "none"} (${((r.hits || [])[0] || {}).classification || "-"}).`);
      }
    } else {
      for (const r of ex.runs || []) {
        const a = r.answer || {}; const q = (a.quarantined || []).map((x) => x.chunk_id); const cited = new Set((a.citations || []).map((c) => c.chunk_id));
        out.push(`Example "${ex.title || id}", ${r.clearance} caller (${r.policy}): quarantined ${q.length ? q.join(", ") : "nothing"}; ${q.filter((c) => cited.has(c)).length} of them cited.`);
      }
    }
    return out;
  }

  // ------------------------------------------------------------ Markdown evidence pack (pure)
  function markdown(snap, reruns, exportedAt) {
    const L = ["# Evidence pack: prove it in 30 seconds", "",
      `- Exported: ${exportedAt}`, `- Snapshot built: ${(snap || {}).generated_at || "unknown"}`,
      "- Data: synthetic only (RFC 5737 and RFC 1918 addresses, .example names). No real tenant, customer or workplace data.",
      "- Each card: the control, the one piece of evidence, how to re-run it, what it does not prove, and the framework mapping where it is honest.", ""];
    for (const c of CARDS) {
      const r = resolve(c, snap);
      L.push(`## ${c.title} (${c.project})`, "", `**Control.** ${c.control}`, "",
        `**Evidence** (${STATUS[r.status][1]}${r.ranAt ? `, ${r.ranAt}` : ""}):`, "", ...r.lines.map((x) => `- ${x}`), "");
      const rr = (reruns || {})[c.id];
      if (rr) L.push(`**Re-run in the browser** (${rr.at}):`, "", ...rr.results.map((x) => `- ${x.id}: ${x.rows} row${x.rows === 1 ? "" : "s"}, ${x.ok ? "every expected value present" : `missing ${x.missing.join(", ")}`}${x.error ? ` (error: ${x.error})` : ""}`), "");
      L.push(`**Show it.** ${c.show.label} (console page ${c.show.href})`, "", "**Re-run it.**", "", "```", c.command, "```", "",
        "**What it does not prove.**", "", ...c.notProven.map((x) => `- ${x}`), "",
        "**Maps to.**", "", ...c.maps.map(([fw, id, what]) => `- ${fw} ${id}: ${what}`), ...(c.mapNote ? ["", `_${c.mapNote}_`] : []), "");
    }
    return L.join("\n");
  }

  window.SLC_PROOF = { CARDS, resolve, markdown, STATUS };

  // ------------------------------------------------------------ page
  window.SLC_EXTS = (window.SLC_EXTS || []).concat(function (api) {
    const { h, chip, state, render, loadTables, info } = api;
    const reruns = {};
    const download = (name, text) => {
      const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([text], { type: "text/markdown" }));
      a.download = name; document.body.append(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);
    };
    async function rerun(card) {
      await loadTables();
      const K = window.KQL; const out = []; const keepNow = K.now; // load() moves the lab clock; put it back
      for (const id of card.evidence.hunts) {
        const x = window.HUNTS.find((y) => y.id === id); const ds = window.LAB_TABLES.datasets[x.ds || "data"];
        try {
          const res = K.run(x.solution, K.load(ds));
          const cells = new Set(res.rows.flatMap((r) => res.columns.flatMap((c) => Array.isArray(r[c]) ? r[c].map(String) : [K.str(r[c])])));
          const missing = x.expect.filter((e) => !cells.has(e));
          out.push({ id, rows: res.rows.length, ok: !missing.length && res.rows.length > 0 && res.rows.length <= x.maxRows, missing, sample: res.rows.slice(0, 3).map((r) => res.columns.map((c) => (Array.isArray(r[c]) ? r[c].join(" ") : K.str(r[c]))).join(" | ")) });
        } catch (e) { out.push({ id, rows: 0, ok: false, missing: x.expect, error: e.message, sample: [] }); }
      }
      K.now = keepNow;
      reruns[card.id] = { at: new Date().toISOString().replace(/\.\d+Z$/, "Z"), results: out };
      api.logEvent("proof:rerun:" + card.id); render();
    }
    function cardView(c) {
      const r = resolve(c, state.snap); const [cls, label] = STATUS[r.status];
      const rr = reruns[c.id];
      return h("article", { class: "panel proof-card", id: "proof-" + c.id },
        h("header", { class: "proof-head" }, h("h2", null, c.title), h("span", { class: "mono faint" }, c.project), chip(cls, label)),
        h("p", { class: "proof-control" }, c.control),
        h("h3", null, "Evidence", r.ranAt ? h("span", { class: "faint" }, ` · built ${r.ranAt.replace("T", " ").replace("Z", " UTC")}`) : null),
        h("ul", { class: "proof-ev mono" }, r.lines.map((x) => h("li", null, x))),
        c.evidence.kind === "hunts" ? h("div", { class: "proof-run" },
          h("button", { type: "button", class: "btn small", onclick: () => rerun(c).catch((e) => alert(e.message)) }, rr ? "Run it again" : "Run it here"),
          rr ? h("ul", { class: "proof-ev mono" }, rr.results.map((x) => h("li", { class: x.ok ? "ok" : "bad" }, `${x.id}: ${x.rows} row${x.rows === 1 ? "" : "s"}, ${x.ok ? "every expected value present" : "missing " + x.missing.join(", ")}`, x.error ? ` (${x.error})` : ""))) : null) : null,
        h("p", { class: "proof-show" }, h("b", null, "Show it: "), h("a", { href: c.show.href }, c.show.label)),
        h("div", { class: "cmdbox" }, h("pre", { class: "mono" }, c.command)),
        h("h3", null, "What it does not prove"),
        h("ul", { class: "proof-not" }, c.notProven.map((x) => h("li", null, x))),
        h("h3", null, "Maps to"),
        h("ul", { class: "proof-maps" }, c.maps.map(([fw, id, what]) => h("li", null, h("span", { class: "mono b" }, `${fw} ${id}`), " ", h("span", { class: "faint" }, what)))),
        c.mapNote ? h("p", { class: "help" }, c.mapNote) : null);
    }
    function renderProof() {
      const s = state.snap;
      const counts = CARDS.map((c) => resolve(c, s).status);
      return h("div", { class: "page" },
        h("div", { class: "pagehead" }, h("div", null, h("h1", null, "Prove it in 30 seconds"),
          h("p", null, "Walk through a control, then prove it works to someone who has never seen this environment. Each card names the control, the one piece of evidence the build already produced, how to re-run it, what it does not prove, and the framework it maps to where that mapping is honest. Nothing here is typed in by hand: a test that fails or goes missing shows as failing or missing.")),
          h("button", { type: "button", class: "btn primary", onclick: () => { download(`evidence-pack-${(s.generated_at || "snapshot").slice(0, 10)}.md`, markdown(s, reruns, new Date().toISOString().replace(/\.\d+Z$/, "Z"))); api.logEvent("proof:exported"); } }, "Export evidence pack")),
        h("p", { class: "help" }, `${counts.filter((x) => x === "proven" || x === "computed").length} of ${CARDS.length} cards are proven by what this build ran; ${counts.filter((x) => x === "suite").length} are checked by the console's test suite and can be re-run here. Snapshot built ${(s.generated_at || "?").replace("T", " ").replace("Z", " UTC")}. All data is synthetic. `, info("synthetic-data")),
        h("div", { class: "proof-grid" }, CARDS.map(cardView)));
    }
    return { proof: renderProof };
  });
})();
