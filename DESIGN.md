# Design: security lab console (milestones 1 and 2)

**Goal.** One page set that shows what is happening across three security projects: as the owner's working dashboard, and as something a reviewer can open from a link with nothing to install. It reads the projects' own output files and never changes them, except for one deliberate write: an approve or reject decision, made through triage-agents' own CLI.

## Shape

```
triage-agents/   runs/*/{results,approval_queue,approval_ledger,executed}.jsonl, metrics.json
                 data/ and data/heldout/: alerts.json, labels.json, fixture/*.jsonl; reports/*.metrics.json
detection-rag/   eval/results/<set>/<variant>.json, eval/questions*.jsonl, tests/test_*.py (counted)
                 data/raw/enterprise-attack-20.1.json (hash-checked against corpus_manifest.json)
detection-homelab/ exercises/*/README.md, evidence/
        │  read only (console/snapshot.py: named files, never a .env, absolute paths never copied)
        ▼
  build_snapshot()  ──► privacy denylist (fails the build on a match)
        │
        ├─ STATIC: console/build.py ─► site/data/snapshot.js (opens from file:// or any host)
        │     also runs, read-only, in subprocesses with bytecode off:
        │       console/rag_probe.py <rag>        three example queries through detection-rag's own pipeline
        │       console/rag_probe.py tests <rag>  its security and access-control tests, outcome + docstring
        │       git status (dirty flag)
        │     approve/reject simulated in sessionStorage, labelled DEMO
        │
        └─ LIVE: console/serve.py on 127.0.0.1
              GET  /api/snapshot  rebuilt per request; reuses the bundled probe and ATT&CK data; starts no process
              POST /api/decision ─► python3 -m triage approve --run … --action … --approver=<name> [--reject]
              on copies in var/live-runs/ by default
```

The front end (`site/`) is vanilla HTML, CSS and JS with no dependencies: `charts.js` (SVG bars, stacked bars, lines, dot strips, funnel, timeline), `glossary.js` (183 original definitions), `winevents.js` (the synthetic Windows events), `playbook.js` (walkthrough content) and `app.js` (pages). It renders every value with `textContent`: the synthetic logs and planted RAG documents deliberately contain prompt-injection strings, and they must stay inert.

## Pages

- **Overview**: per-project headline numbers with each project's own caveats, links to the owner's published investigations (names and links only), and a "what is real" table.
- **Triage**: run picker (baseline, fault, held-out data set, local-model and in-progress runs), metrics, seven instruments (confusion matrix, containment funnel, verdict mix by run, alerts over time, worker health, routed accuracy by type, time to decision), the alert list and per-alert evidence, the approval queue, ledger and dry-run log, and a table of every run.
- **Investigate**: an eight-step walkthrough of any alert built from its run data and `playbook.js` (alert-type briefings, per-step questions and illustrative KQL, signal and action explanations, mandatory steps mirrored from triage-agents' policy). The learner predicts first and decides before the reveal; state lives in sessionStorage only.
- **My shift** and **SOPs** (`mentor.js`): a ten-day onboarding with tasks whose completion is checked from local activity (an event log, hunt progress, kept verdicts, cases), quizzes, rule-based debriefs, and ten SOPs. The coach is a fixed panel that follows the learner across pages: a side column at 1400px and wider (content reflows into the remaining space), a compact docked bar below that with matching page padding, so it never covers text.
- **Read scripts** (`scripts.js`): nineteen reading lessons. Each lesson holds its code (or a pointer to a bundled homelab file, cut to a line budget at build time, or, for the eight Windows event lessons, the raw XML or JSON rendered from `winevents.js` when the page loads) and notes keyed by regular expression; a note attaches to the first matching line not already taken, so the tests can prove every note lands on a real line. The code view is an ordered list of buttons (keyboard: arrows or j/k), with a sticky note panel beside it (below it on narrow screens) and a toggle that prints every note inline. Lessons show code as text only; nothing is executed or evaluated. Completing one logs `script:<id>`, which My shift tasks check.
- **Write scripts** (`write.js`): fifteen exercises. Input files are built in the browser from the lab tables (CSV with a real quoting rule, JSON Lines), or for the four Windows exercises from `winevents.js` (`security.jsonl`, `sysmon.jsonl` and `sysmon.xml`, with the namespace a real export has) and offered as downloads with a starter script; the learner runs the script on their own machine and pastes the output. Each exercise holds its answer as a function of the same rows, and the checker compares normalised lines (case, spacing, commas versus spaces), tolerates a header, and reports how many lines are right, missing, extra or out of order without revealing the missing ones. Passing logs `write:<id>`, which My shift tasks on days 3, 4, 6, 7 and 9 check. The page evaluates nothing: no eval, no interpreter, no upload; the CSP is unchanged.
- **Homelab** (`homelab.js`): renders detection-homelab's `guide/lab-guide.json`, which `collect_homelab` bundles read-only. The collector whitelists the fields the page shows, coerces every value to text, and runs the privacy check on the guide alone; a guide that fails it is left out with a notice rather than failing the whole build. Effective progress is the guide's own status (done in the lab repo) or a tick stored in this browser (`slc-lab-done`). The page never runs commands; Owner-only steps say so.
- **RAG walkthrough** (`homelab.js`, page `ragwalk`): the same guide page, rendering detection-rag's `guide/walkthrough.json` (same schema). `collect_rag_walkthrough` reuses the lab guide's collector, so the whitelist, the text coercion and the guide-only privacy check are identical; a missing file is left out and an unreadable or refused one becomes a notice, never a failed build. Ticks are stored under their own key (`slc-ragwalk-done`, notes `slc-ragwalk-notes`). `tests/js/guide_check.mjs` renders the index and every step of both guides.
- **Daily brief** (`briefs.js`, page `brief`): the owner's daily security podcast brief. `python3 -m console.briefs` reads only `briefs/YYYY-MM-DD.md`, keeps the newest 14, runs the privacy check on each brief alone (a refused one is left out with a notice that does not echo it) and writes `site/data/briefs.js`; it touches nothing else and starts no process. The page loads that file on demand, renders the markdown subset (#/##/### headings, - and 1. lists, **bold**, *italic*, --- rules, paragraphs) into DOM nodes through `h()` and never inserts HTML from a brief. Briefs are personal reading, not portfolio content: `briefs/` and `site/data/briefs.js` are git-ignored, and the nav link stays hidden when there are none. `tests/js/brief_check.mjs` renders the page.
- **Career** (`career.js`): tiers, projects, daily shifts, reviews and the training record. Project tasks reuse the activity checks My shift uses (events, hunts, verdicts, cases) plus homelab guide parts or single guide steps; a verdict task can require alert types (the identity level counts only spray or sign-in alerts, and its shift queue draws those first). A tier unlocks when every core project of the tier below is done (onboarding unlocks L1). Each day's shift is planned once and stored (`slc-career-v1`), so finishing work does not reshuffle it. Verdicts made on the Investigate page are copied into the kept record so they outlive the tab. `tests/js/career_check.mjs` proves every task, drill, skill and guide reference exists.
- **Windows logs** (`winevents.js`): 76 synthetic Security and Sysmon events plus the cheat-sheet data, the page, and the renderers the lessons and exercises share. Events are written as calls to one builder per event ID (`logon`, `failed`, `special`, `proc4688`, `tgt`, `tgs`, `created`, `addedToGroup`, `cleared`, `s1`, `s3`, `s10`, `s11`, `s13`), in story order. The builders fill in the fields a real event carries, so logon IDs carry from 4624 to 4672, 4688 and 1102, and Sysmon process GUIDs carry from event 1 to that process's 3, 10, 11 and 13 events and to its children's ParentProcessGuid. After sorting, each event gets an ID (`WE-0001`...) and a record number per host and log. `xml()` renders Event Viewer's XML (namespace, System block, EventData, or UserData for 1102, with `&quot;` escaping); `record()` gives the JSON a log shipper would send, every EventData value kept as text. GUIDs and hashes not taken from the lab tables come from a seeded hash, so the file is deterministic. The events agree with the lab tables where both describe the same moment and are labelled synthetic on the page.
- **Cases**: incident-response case management in localStorage, following the NIST lifecycle, with timelines seeded from alert evidence, row-ID lookups into the lab tables, and Markdown report export. Containment's fourth item asks for the logs to be preserved before remediation (appended, so ticks saved by index keep their meaning). **Preserve evidence** (`evidenceBundle` in `soc.js`) looks up every log row ID on the case's timeline across all loaded data sets, writes the whole rows as JSON (`CASE-…-evidence-<time>.json`), hashes that exact text with Web Crypto's SHA-256, and records file, row count, missing IDs and hash on the case and its timeline. The report gains an Evidence preserved table.
- **Hunt**: `kql.js`, a KQL subset interpreter over `data/tables.js`, plus `hunts.js` exercises whose expected answers are verified in tests. No query leaves the browser. An exercise can name its data set (`ds`); opening it switches the console to that set, and the check runs only there. `cloudlab.js` builds the lab/cloud set (Sentinel-style identity, audit, Azure activity and network tables) from a seeded generator and `loadTables` merges it in, so it needs no build step and no file outside `site/`.
- **Network** and **Toolbox**: a network map from the connection logs, a web-request walkthrough, ports and layers; decoder, indicator extractor, subnet calculator, time and hash tools. All client-side.
- **Packets** (`packets.js`, `packets.css`): six synthetic captures built by small helpers rather than typed out. A TCP conversation helper keeps relative Seq and Ack numbers from the bytes each side sends; DNS, TLS and HTTP helpers compute their own lengths; a final pass numbers the frames, adds the Frame, Ethernet and IP layers, and links DNS and HTTP responses to their requests. So the numbers stay consistent, and the tests prove it. Each packet keeps its fields under Wireshark's names, and a display-filter subset runs over them: a lexer and a recursive-descent parser (not, then and, then or), `==` true when any value matches (so `ip.addr` and `tcp.port` match either side), `!=` true when no value matches, comparisons, `contains`, `in {}` and address ranges. Errors carry a position and a fix. The view is a packet list (arrow keys, Home, End), a details pane whose fields write their own filter when clicked, and a filter bar that turns green or red as you type. A task passes when the learner's filter keeps exactly the packets the reference filter keeps; each question carries a check that the tests run against the capture. Write-it exercise pk01 is registered with the Write scripts page from this file (it loads after `write.js`) and reads the scan capture's CSV export, quoted the way Wireshark writes it. Progress lives in localStorage (`slc-packets-done`) and the event log (`packets:<capture>:<task>`).
- **Detection RAG**: recall@k curves, MRR, recall by slice, the refusal gate as a dot plot, every question; three example queries (access control, injection, poisoning) with ranked chunks, citations and quarantine; corpus composition; security tests with what each proves.
- **Prove it** (`proof.js`): seven cards, each a control, its evidence, how to re-run it, what it does not prove and its mappings. `resolve(card, snapshot)` reads the evidence at render time: named detection-rag tests from the probe's results (a known gap must stay an expected failure, a limit test must pass), the approval gate from the snapshot's runs and queue (no action may be executed or approved by an agent identity), or a hunt's check. Hunt cards can be re-run in the browser; the run restores the engine's clock afterwards. `markdown()` writes the evidence pack. The mappings are the console's own judgement; cards with no honest framework fit say so.
- **Coverage**: ATT&CK v20.1 matrix (15 tactics, including Stealth and Defense Impairment) marking triage alert types (console-authored mapping), RAG corpus tags and homelab exercises.
- **Learn**: the SOC loop, an eight-stop path through the console, the full glossary with search.
- **Homelab**: placeholder until the lab has telemetry.

## Why the console does not run scripts

The request was a platform to run everything through. Queries, decoding and analysis do run here, in the browser, over lab data. Arbitrary commands and scripts do not: a web page that can execute commands on the host is a remote-code-execution path, and the live server's whole design (loopback only, one fixed subprocess) exists to avoid that. Real attack scripts belong in the isolated homelab VMs, whose telemetry the console can show once it exists. The Write scripts page follows the same rule from the other side: the learner writes and runs code on their own machine, and the console only builds the inputs and checks the printed output.

## Layout robustness

Grids respond to the width `main` actually has (container queries), not only the screen, so the sidebar and the coach column never squeeze content into overlap. Tables stack into labelled rows when their container is narrow. Chart value labels have reserved room and chart text is clipped to the chart. `tools/layout-audit.js` checks every page for overlapping or escaping text at any width.

## Teaching layer

Every metric label, verdict stamp and key term is a glossary term: hover, focus or tap shows a short definition, a longer explanation, what it means on this console, and a link to its Learn entry. Every chart has a "How to read this" note and, where useful, its raw numbers as a table. The glossary is original text written for this project; ATT&CK names come from MITRE's published bundle with attribution.

## Execute gate

The console never calls `execute`. For each action it shows what the executor *would* say, recomputed from the files with the same checks as `DryRunExecutor.check`: the queue entry's hash, the latest decision, the decision's hash and a non-agent approver. The agent-identity list is parsed out of `triage/approval.py` with `ast`, not imported.

## Live server safety

| Risk | Control | Test |
|---|---|---|
| Reachable from the network | binds `127.0.0.1` only; no `--host` option | `test_host_is_loopback_and_not_configurable`, `test_binds_loopback_only` |
| DNS rebinding | Host header must be `127.0.0.1:<port>` or `localhost:<port>` (421 otherwise) | `test_foreign_host_header_refused` |
| A web page driving approvals (CSRF) | POST needs a same-origin `Origin` and `Content-Type: application/json`; no CORS; preflight refused | `test_cross_origin_and_wrong_content_type_refused` |
| Executing an action | no execute route; one subprocess call site; argv subcommand fixed to `approve` | `test_no_execute_route`, `test_only_one_subprocess_call_site`, `test_cli_subcommand_is_approve_only` |
| Argument or path injection | run name regex and must be a direct child of the runs folder; action `ACT-<12 hex>`; approver and note length and printable checks; values passed as `--flag=value` | `test_input_validation` |
| Bypassing the CLI's refusals | the server does not pre-judge identities; the CLI's exit code and stderr are returned verbatim | `test_real_cli_refusal_is_passed_through` |
| Writing into the source project | default runs folder is a copy (`var/live-runs`, gitignored); copies are never overwritten; `PYTHONDONTWRITEBYTECODE=1` | `test_real_cli_records_decision_in_the_copy_only`, `test_copies_are_not_overwritten_and_source_untouched` |
| Other processes from the server | the live snapshot reads git HEAD from files; `git status`, the RAG probe and the ATT&CK read run only in the static build | `test_snapshot_endpoint_starts_no_process`, `test_live_mode_starts_no_process_even_when_projects_exist` |
| Leaking local paths or private strings | run metadata is whitelisted; data-set paths reduced to project-relative names; denylist on the whole snapshot | `test_each_run_uses_its_own_dataset_and_absolute_paths_are_dropped`, `test_privacy_denylist_refuses_build` |
| Writing into detection-rag | probe runs with `-B -s`, a minimal environment and read-only calls. User site-packages stay off; only the directory numpy is imported from is passed on `PYTHONPATH` (its `.pth` files do not run), because detection-rag's dense retrievers need it | `test_probe_and_security_tests_leave_detection_rag_unchanged` (which also fails if any security test errors in the probe), `test_probe_gets_numpy_but_not_the_user_site` |

**Known gap:** the approver is a typed name with no authentication, the same gap triage-agents documents. Anyone who can reach 127.0.0.1 on this machine can record a decision under any non-agent name. That is acceptable for a single-user laptop; it would not be for a shared host.

## Visual language

A beige "case file": paper background, ink type, panels as loose sheets, verdicts as outlined rubber stamps, and a single highlighter-yellow accent that marks only "you are here" and selection. Red, green, amber and blue are reserved for verdict state; retrieval variants use an ink-and-blue scale with dashed lines for the rerankers. Structure follows the Swiss/minimal style returned by the ui-ux-pro-max design-system search, with its Outfit + Work Sans pairing plus IBM Plex Mono for identifiers (OFL fonts vendored with their licences). Motion is limited to the highlighter sweeping in when a page or alert becomes current, and it is off under `prefers-reduced-motion`.

## Out of scope so far

The Homelab detail page (waits for the lab to produce telemetry); authentication; any push, hosting or publishing (the owner decides when anything goes public).
