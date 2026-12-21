# Security lab console

One web UI over three security engineering projects: agent-assisted alert triage ([triage-agents]), retrieval over detection content ([detection-rag]) and a detection home lab ([detection-homelab]). It works three ways:

- as a **static demo** that opens from a link with nothing to install;
- as a **local live dashboard** that can record approve and reject decisions through triage-agents' own CLI;
- as a **teaching tool**: every metric, verdict and security term on every page explains itself on hover, focus or tap. A Learn page gives a guided path from where security data comes from up to how AI systems in a SOC get attacked.

Published investigations are at [github.com/kekoag6](https://github.com/kekoag6). The console links to them and copies nothing from them.

Design, data flow and the live server's threat model are on one page in [DESIGN.md](DESIGN.md).

![Overview](docs/screenshots/overview.png)

## Pages

| Page | What it shows |
|---|---|
| **Overview** | Headline numbers for each project with the caveats each project states, links to published investigations, and what is real. |
| **Triage** | Run picker (baseline, fault-injection, held-out set, local-model runs), the six headline metrics, and instruments: a confusion matrix, a containment funnel, the verdict mix by run, alerts over time, worker health, routed accuracy by alert type and time to decision. Then every alert: the planner's steps, each worker's evidence with the cited log rows, policy findings, the judge's proposal against the final verdict, and the handoff note. Then the approval queue, ledger and dry-run log. |
| **My shift** | A ten-day onboarding, as if you had just joined this SOC as a junior analyst. Each day has a briefing from the senior analyst, the live queue status, tickets that send you into the real tools (investigations, hunts, cases, the approval queue, the Toolbox, the Network page), a quiz, and an end-of-day debrief that reacts to what you actually did: your verdicts against the ground truth, your containment choices, your quiz attempts. Write a handover note each day and export a Markdown training record. The senior analyst is scripted guidance written for this console, not an AI model. |
| **Career** | The job after onboarding. A ladder from L1 analyst to L2 incident responder, detection engineer, identity security engineer and threat hunter; the senior analyst assigns projects at each level (21 in all, from working the held-out queues and automating the morning counts to building the lab, running EX01, attacking and defending an Active Directory domain, and presenting it), and finishing a level's core projects earns the next. Every day there is a shift: two unworked alerts from your level's queue, a short drill, and time on your current project, with a debrief that compares your calls to the ground truth. A performance review rates seven areas from your activity, lists the alerts you closed that needed action, and sets goals. The training record exports everything as Markdown, mapped to skills. Scripted rules, not an AI model. |
| **SOPs** | Ten standard operating procedures: alert triage, account compromise, password spray, phishing, suspicious process, C2 and beaconing, containment approvals, incident case handling, shift handover, and untrusted content in AI tools. Each step says what to do, what good looks like and what to write down, and opens the right tool or a prefilled query. **Run with the coach** and a panel stays beside you across pages, step by step. |
| **Investigate** | A guided, eight-step walkthrough of any alert: read it, know the pattern (what would make it malicious or benign), plan the checks, gather the evidence (each check's question, an illustrative KQL query, and the cited log rows), weigh it and make your own call, check that call against the judge, the policy layer and the ground truth, decide on containment safely, and write the handoff. You predict before looking and decide before the answer is revealed; predictions, calls and notes stay in your browser tab. Eight practice alerts are suggested, each chosen to teach something different. |
| **Cases** | Incident response, phase by phase (NIST lifecycle: preparation, detection and analysis, containment, eradication, recovery, lessons learned). Open a case from any alert and it starts with the alert, its evidence rows on a UTC timeline and its entities as indicators. Add timeline entries by pasting a log row ID, tick each phase's checklist, write the summary and notes, and export the case as a Markdown incident report. Containment asks you to preserve the sign-in and audit logs before any reset or removal; **Preserve evidence** downloads every log row on the case's timeline, whole, as JSON with its SHA-256, and the report lists each export. |
| **Hunt** | A KQL console that runs in the browser over the lab's full synthetic log tables (about 2,500 rows per data set), with a table and column browser, example queries, saved queries, a row count after every pipeline step, CSV download, and errors that explain the fix. Nineteen hunting exercises (counting, failures, MFA fatigue, password spray, threat-intel matches, encoded PowerShell, Office spawning shells, C2, beaconing without an indicator, phishing clicks, timelines, subnets) are checked against the data, with hints and solutions. Five of them run on a second synthetic data set, lab/cloud, which holds the identity and cloud-control-plane logs the main lab lacks: a spray that rotates its source address, a new secret on an app followed by a role assignment, a control-plane burst from a new source, outbound traffic to webhook, callback and tunnel services, and collecting the audit rows to preserve before remediation. |
| **Network** | The lab's network drawn from its connection logs (threat-intel destinations, watchlisted ones, unusual processes, everyday traffic), a six-step walk through what happens when you open a website and what each step leaves in the logs, the ports worth knowing, and the network layers mapped to the security data each produces. |
| **Packets** | Six small synthetic packet captures, read the way Wireshark shows them: a TCP handshake and teardown, a DNS lookup, a TLS ClientHello with its server name, the lab's certutil download from 203.0.113.88, a beacon every 60 seconds, and a port scan. A packet list, a details pane with every layer's fields (click one to filter on it), and a display-filter bar that runs a subset of Wireshark's filter language in the browser, with errors that say how to fix the filter. Each capture has filter tasks checked against its packets, questions that teach what to look for, and notes. The page also teaches how to open real captures in Wireshark and names public sample-capture sources (no links, nothing downloaded). |
| **Toolbox** | Decoder (Base64, PowerShell -EncodedCommand, URL, hex) with the lab's encoded commands one click away; indicator extractor with defang/refang and lookups against the lab's threat intel, watchlist and logs; subnet calculator with the bits drawn; time converter; SHA-256 hasher. |
| **Read scripts** | Nineteen annotated reading lessons, the way a senior analyst would walk you through a file line by line. Attacker-style commands from the lab's synthetic logs (a PowerShell download cradle, certutil, rundll32 with comsvcs, a scheduled task, a cron job), defender scripts written for the console (a PowerShell baseline, a Python failed-logon counter, the network commands you reach for first), three files from the detection-homelab project (its Sigma rule, its KQL detection and its Wazuh install script, read-only, cut to length), and eight Windows event lessons that read raw events field by field: Security events 4624, 4625 with 4672, 4768 with 4769 (the Kerberoasting shape), 4720 with 4732, and 4688 with 1102 as XML, and Sysmon events 1, 11 with 13 and 3, and 10 (LSASS access) as XML or as the JSON a log shipper sends. Each lesson: lines marked as red flag, worth knowing or good practice; click a line or use the arrow keys to read its note; what to look for; a check question; and, where the lab holds the evidence, a button that opens the matching hunt query. Nothing on this page runs; it teaches reading. |
| **Write scripts** | Sixteen tickets from the senior analyst to solve with a script: fourteen in Python (standard library only) and two in Bash. Count failed sign-ins, find a password spray and check it against the watchlist, find MFA fatigue with real time windows, match connections against threat intel, decode every encoded PowerShell command, list Office documents that start shells, spot beaconing by its timing, extract and defang indicators from a report, build a host timeline, read a port scan from a Wireshark CSV export (the Packets page's scan capture), two shell one-liners, and four on Windows events: count logons by type, find the Kerberoasting burst in 4769s, walk Sysmon process trees by ProcessGuid in raw XML, and find LSASS access by testing the access-mask bit. Download the input files (built in the browser from the synthetic tables) and a starter script, run it on your own computer, paste the output, and the page checks it line by line, with hints, a reference solution and what a reviewer looks for. **The page never runs code**: you run your script yourself. |
| **Windows logs** | The Windows Security log and Sysmon, which most Windows alerts are built on. A cheat sheet of 14 event IDs (4624, 4625, 4672, 4688, 4720, 4732, 4768, 4769 and 1102; Sysmon 1, 3, 10, 11 and 13) with the fields to read, why the SOC cares, the ATT&CK technique, volume and what to read each with; logon types; the status codes, Kerberos encryption types and access masks you will meet; and a browser over 76 synthetic events that follow the lab's story (an implant and Kerberoasting from WS-BOB01, a cracked service account, a new admin and a cleared log on DC01, an LSASS dump on WS-GRACE01, the certutil download on WS-DAN01), each shown as raw XML or as JSON. Links to the eight reading lessons and four Python exercises built on the same events. |
| **Detection RAG** | Recall@k curves and MRR for five retrieval variants on three question sets, recall by question type, the refusal gate as a dot plot, and every question. Then three example queries run against detection-rag's real code, showing access control, prompt injection and RAG poisoning step by step; what is in the library; and its security tests (injection, poisoning, exfiltration, access control, and need-to-know with the audit log) with what each proves and, for any that did not pass in the build's probe, the error it gave. |
| **Prove it** | "Prove it in 30 seconds" cards for seven controls: detection-rag's access control at retrieval, citation validation, injection quarantine and hash-chained audit log; triage-agents' human approval gate; and two detections (password spray, new app credential then role). Each card gives the control in one sentence, the evidence this build produced for it (the named tests and their results from the build's probe, or the gate computed from the run data, or the hunt's result on the bundled tables, which you can re-run on the page), the command or screen to see it yourself, what it does not prove, and the ATT&CK, NIST CSF 2.0 or CIS v8 mapping where one fits honestly. **Export evidence pack** downloads all the cards as one Markdown file. |
| **Coverage** | The MITRE ATT&CK Enterprise v20.1 matrix, marking which techniques the triage alert types, the RAG corpus and the homelab exercises touch. |
| **Homelab** | A click-by-click guide to building and running the detection homelab, read from detection-homelab's own guide file: 13 parts and 51 steps, from preparing the Mac through the Wazuh server, Linux and Windows targets, network isolation and snapshots, to running exercises EX01 to EX06 and showing the lab. Each step says where you are (Mac Terminal, UTM, a VM console, the Wazuh dashboard), what to click or type, what you should see, how to read it and what to watch out for. Commands have a copy button; steps that need a password or a sudo command are marked Owner only. A skills tracker shows which of the guide's 21 skills your finished steps exercised. Steps done in the lab repository count automatically; your own ticks stay in your browser. The guide's caveat stays visible: its UI labels were written before the lab was built. |
| **Daily brief** | Local only, and hidden when there are none: the newest daily security podcast brief, with links to the last 14 days. Briefs are markdown files in `briefs/` (git-ignored); run `python3 -m console.briefs` after adding one. |
| **RAG walkthrough** | detection-rag's hands-on walkthrough, rendered the same way from that project's own guide file: 7 parts and 30 steps that run the system in a practice copy, read the files that hold its security design, then add a detection, add an attack with its tests, and break a defence on purpose to watch the evidence respond. Ticks are kept in your browser, separately from the homelab guide's. |
| **Learn** | The security operations loop, an eleven-stop path through this console, and a 183-term glossary (IT foundations to AI security), all written for this project. |

## What is real, synthetic and simulated

| Part | Status |
|---|---|
| Alerts, logs, labels, threat intel, RAG corpus | **Synthetic.** Generated by seeded scripts or written by hand in the source projects. IPs come from RFC 5737 documentation ranges and domains are `.example`. No real tenant, customer or workplace data. detection-rag's public eval set runs over real public rules (SigmaHQ, Azure-Sentinel, ATT&CK); the console shows only its scores. |
| Numbers on every page | **Real outputs, read as-is** from the projects' run folders and eval results. The instruments only count and group those outputs. |
| Triage planner and judge | **Mostly stubbed.** `stub-rules-v1` is rule-based Python. Some newer runs use a local model through Ollama (`ollama:qwen3:14b`), labelled as such in the run picker. No paid API is used anywhere. |
| RAG example queries and security tests | **Real code, run at build time.** `python3 -m console.build` runs `console/rag_probe.py`, which imports detection-rag's retriever and answer pipeline (synthetic corpus, extractive stub generator) and its security tests, read-only. The page says when that ran. |
| ATT&CK names and tactics | **Public data, verified.** Read from the ATT&CK STIX bundle detection-rag downloaded, after checking its SHA-256 against detection-rag's manifest. MITRE attribution is on the Coverage page. The mapping of triage alert types to techniques is the console's own judgement and is labelled as such. |
| Execute gate column | **Computed by the console** with the same checks as triage-agents' `DryRunExecutor.check`. The console never calls `execute`. |
| Containment | **Never happens.** triage-agents has no containment connector; an approved action can only be logged as a dry run. |
| Approve / reject in the static demo | **Simulated** in your browser tab (sessionStorage), labelled DEMO and SIMULATED, written nowhere. |
| Approve / reject in live mode | **Real**: the server runs `python3 -m triage approve --run … --action … --approver=<name>` and the run's approval ledger records the decision. By default this happens on copies of the run folders in `var/live-runs/`. |
| Approver identity | **Unauthenticated.** It is a typed name. triage-agents documents the same gap; agent names such as `judge` or `system` are refused by its CLI. In the static demo, recorded human approver names are replaced with neutral labels (Analyst 1, Analyst 2, ...) at build time; live mode on 127.0.0.1 shows them as recorded. |
| KQL engine | **A learning subset written for this console**, not Microsoft's engine. It follows real KQL names and semantics for what it supports (where, project, extend, summarize, order, top, take, distinct, count, subqueries with `in`, common functions) and says plainly when a real operator such as join is not supported. |
| Packet captures and display filters | **Synthetic, written for this console.** The captures are decoded packet lists built by `packets.js`, not binary pcaps: RFC 1918 addresses inside, RFC 5737 outside, documentation MAC addresses (RFC 7042) and `.example` names. The certutil download and the beacon replay rows of the lab's connection log, and the tests check that they agree. The filter engine is a learning subset that follows Wireshark's field names and rules for what it supports and says plainly what it does not (matches, ===, slices). |
| Windows Security and Sysmon events | **Synthetic, written for this console.** 76 events in `winevents.js`, built by small helpers so that logon IDs, process GUIDs and record numbers stay consistent. Field names and value formats follow the real Windows and Sysmon schemas; header values such as Version and Task are representative, not captured. Hosts, users and times follow the lab's story and agree with the lab tables where both describe the same moment (the tests check the ntdsutil, certutil, rundll32 and beacon rows); a few moments exist only here (the Kerberoasting, the svc-backup logon and the adm-tmp account, the LSASS dump, the Run key). Internal addresses are private 10.20.x.x addresses, external ones RFC 5737, the domain `corp.example`, and the domain SID made up. |
| lab/cloud data set | **Synthetic, written for this console.** `cloudlab.js` builds sign-in, service-principal sign-in, audit, Azure activity, network, device, identity and watchlist tables from a fixed seed, so every load is identical. Addresses are RFC 5737 or 10.20.x.x, names end in `.example`, row IDs start with C so they never collide with the lab's. It is a small tenant story (a spray, one compromised account, a service principal given a secret and a role, a burst of control-plane calls, and three hosts reaching webhook, callback and tunnel services) with look-alike benign activity beside each. Table and column names follow Microsoft Sentinel's; values are representative, not captured. |
| Proof cards | **Computed from this build.** A card's status comes from the snapshot (the probe's test outcomes, the run data's approval queue) or from running its hunt on the bundled tables. A failing or missing test turns its card red or grey; nothing on a card is hardcoded as passing. |
| Cases, saved queries, exercise progress | **Stored in your browser** (localStorage) only. Export a case report or your saved queries to keep them. |
| Mentor, SOPs, quizzes | **Scripted, not generated.** Original text written for this console. Briefings and debriefs read your activity from this browser's storage; nothing is sent anywhere and no model is called. Quiz answers that depend on data are verified against it in tests. |
| Running scripts | **Deliberately not offered.** The server will not run arbitrary commands or scripts: a page that can execute commands is a remote-control hole into the machine. Queries and tools run safely in the browser; real attack scripts belong in the homelab VMs. |
| Glossary, tooltips and walkthrough | **Original text** written for this console, not copied from vendor documentation. The KQL in the walkthrough is illustrative, written against this lab's synthetic tables, and never run. |

## Run it

Python 3.11 or later, standard library only. Nothing to install.

Build the static snapshot from the projects' current outputs. It reads `~/Developer/triage-agents`, `~/Developer/detection-rag` and `~/Developer/detection-homelab`; pass `--triage-root` and friends to point elsewhere.

```bash
python3 -m console.build
```

Open the static demo. It works straight from disk:

```bash
open site/index.html
```

Live mode on 127.0.0.1. On first start it copies any run folders it does not have yet into `var/live-runs/` (gitignored) and records decisions there. It reuses the RAG examples, security-test results and ATT&CK data from the last static build, because the live server starts no process except the approve CLI.

```bash
python3 -m console.serve
```

Then open http://127.0.0.1:8787/. To record decisions in triage-agents' real run folders instead of copies, which only the owner should choose:

```bash
python3 -m console.serve --use-real-runs
```

Tests (about 10 seconds; the real-project tests skip themselves when the projects are absent):

```bash
python3 -m unittest discover -s tests -t .
```

## Publishing the static demo

The static demo in `site/` is self-contained: relative paths, no server, no requests to other sites, and its Content-Security-Policy is set in the page itself. It works from disk and from any web host, including GitHub Pages under a sub-path. Everything in it is synthetic or comes from the three public projects.

1. Rebuild and test: `python3 -m console.build`, then `python3 -m unittest discover -s tests -t .`. The build refuses to write a snapshot that matches the privacy denylist.
2. In the repository's settings, under Pages, set the source to GitHub Actions.
3. In the Actions tab, run **Publish static demo** (`.github/workflows/pages.yml`). It runs only when started by hand, never on push. The demo appears at `https://<user>.github.io/<repository>/`.

Live mode is never published: it binds to 127.0.0.1 and needs the triage-agents CLI. In the published demo, approve and reject are simulated, and a visitor's shift progress, cases and saved queries stay in their own browser's storage.

The privacy denylist has two parts. Generic patterns (local paths, private keys, common token formats) are in `console/snapshot.py`. Personal ones belong in `console/privacy.local.txt`, one regular expression per line; git ignores that file, so publishing the code does not publish the list.

## What the tests check

- **Snapshot build** (`tests/test_build.py`):
  - The build collects runs, alerts and only the cited fixture rows, per data set.
  - Each run resolves its own data set. Absolute paths in run metadata are never copied, and paths outside the project are not followed.
  - Runs without metrics are marked in progress.
  - The execute-gate preview matches the executor's rules (pending, rejected, agent approver, tampered target).
  - The approval module is parsed, never imported.
  - The build writes nothing into the source projects, and `.env` files are refused.
  - A privacy denylist fails the build, and no data string can close the `<script>` tag.
  - The ATT&CK reader keeps tactics in matrix order and refuses a bundle whose hash does not match.
  - The committed snapshot parses and passes the same checks.
- **RAG** (`tests/test_rag.py`):
  - Eval results carry the question text and answerability.
  - Live mode starts no process even when detection-rag is present.
  - A failed probe is reported, not raised.
  - Against the real detection-rag, the probe and its security tests leave its code, tests, eval files and corpus unchanged, and a public caller never sees a restricted chunk.
- **Teaching content** (`tests/test_content.py`): every signal, investigation step, action and alert type in the data has an explanation; the walkthrough's mandatory steps match triage-agents' `policy.py`; practice alerts exist; every tooltip key and glossary cross-link resolves.
- **Query engine** (`tests/test_kql.py`, `tests/js/kql_check.mjs`): every Hunt exercise solution returns its expected answer from the real tables; every example query runs; ten common mistakes (unquoted string comparison, wrong case, `=` for `==`, trailing pipe, unsupported join, unknown table, unclosed string, empty `by`, aggregate outside summarize) raise an error that says how to fix it; `has`, `contains`, `contains_cs`, `bin`, `between` and default column names behave as in KQL. The bundled tables parse, pass the privacy check, and are built only from fixture files.
- **Mentor content** (`tests/js/mentor_check.mjs`, run by `test_kql.py`): all 19 SOP queries run in the engine and return rows; every SOP and task link points at a real page, run, alert, hunt or SOP; every task has a completion check; the data-based quiz answers (MFA-fatigue signal, result codes, the VPN address, who clicked, the benign encoded command, the unflagged beacon) are true in the data. Script lessons, including the eight Windows event lessons generated from `winevents.js`: every note attaches to a real line of its file, every "Hunt it" query returns rows, and the facts the lessons state (which hosts reached 203.0.113.88, how many rundll32 runs, the certutil URL) hold in the data.
- **Write-it exercises** (`tests/js/write_check.mjs` and `tests/test_write.py`): every reference solution is run for real in Python or Bash against the same files the page offers, under a non-UTC clock, and must print exactly the answer the page checks against; every starter runs cleanly and is not already the answer; the checker accepts the answer with different case and spacing and rejects partial or reordered answers; the facts each exercise states afterwards hold in the data. The four Windows exercises run against `security.jsonl`, `sysmon.jsonl` and `sysmon.xml` built from `winevents.js`; their checks pin the logon-type counts, the single Kerberoasting burst (the lone RC4 tickets stay under the threshold), the five process chains and the two LSASS readers (Defender's 0x1000 opens, which contain the text "10", stay out).
- **Windows events** (`tests/js/winlog_check.mjs` and `tests/test_winlog.py`): every event ID the lessons teach is present, with logon types 2, 3, 5, 7 and 10, RC4 and AES tickets, and a benign LSASS access for contrast. Hosts and accounts are the lab's, addresses are 10.20.x.x or documentation ranges, and names end in `.example`. Logon IDs join 4672, 4688, 4720, 4732 and 1102 to an earlier 4624; Sysmon parent GUIDs and images match the parent's own event 1. The process starts and connections that also appear in the lab tables (PR-00591, PR-00594, PR-00595, PR-00597, PR-00599, PR-00601 and the matching DeviceNetworkEvents rows) have the same command line, hash, user, parent, address and port. The timings the lessons state (four RC4 tickets in under three seconds, 35 seconds from the failed logon to svc-backup, the log cleared one minute after alert S06, and so on) hold. Every event parses with Python's XML parser and its fields round-trip exactly, the Sysmon export parses, and the page's code uses no HTML injection, eval or network calls.
- **Packets** (`tests/js/packets_check.mjs` and `tests/test_packets.py`): every capture adds up (frame, IP and TCP lengths; relative sequence and acknowledgement numbers follow the bytes sent), uses only synthetic addresses and names, and agrees with the lab's logs (the beacon's check-in times are NE-00954 to NE-00959; the download is NE-00953 and the certutil process). About fifty filters return the expected packets, covering either-side matching for ip.addr, `!=` as "no value equals", ranges, sets and operator precedence; two dozen broken filters are refused with a message that says how to fix them. Clicking any field writes a filter that parses and keeps that packet. Every task's filter and every question's stated answer holds in the capture. Write-it exercise pk01's reference solution runs for real in Python against the same CSV export the page offers, and its starter runs cleanly. The page renders text only and links to no outside site.
- **Proof cards and lab/cloud** (`tests/test_proof.py`, `tests/js/proof_check.mjs`): every card resolves to evidence the build produced; a failing audit-log test turns its card to failing and a missing probe shows as missing; every named test exists in detection-rag, triage-agents or this repository; every ATT&CK ID the cards and new hunts cite is a live technique in v20.1; the evidence pack has every section and passes the privacy check. lab/cloud is deterministic, holds only documentation or 10.20.x.x addresses, `.example` names and `@corp.example` accounts, keeps one schema per table, stays inside its dates and never reuses a lab row ID. An evidence bundle holds whole rows and reports IDs it could not find. The containment step is appended so saved ticks keep their place. `kql_check.mjs` also checks the facts the new hunts teach (only one sprayed account succeeded, the service principal had signed in only from its home address before, the approved chat webhook comes only from BLD-RUNNER01, and the credential came 13 minutes before the role).
- **Layout** (`tools/layout-audit.js`): a devtools script that measures every text box on every page and reports overlaps, text escaping its box, chart labels past the edge, horizontal overflow, and anything hidden under the SOP coach. It measures text as it shows (clipped to scrolling boxes) and opens folded sections first, so content behind a "show query" fold is checked too. Run at 375, 820, 1024, 1180 and 1440 px with the coach open and closed: clean.
- **Live server** (`tests/test_serve.py`):
  - It binds 127.0.0.1 with no way to change that.
  - Foreign Host headers, cross-origin POSTs, non-JSON bodies and preflights are refused.
  - There is no execute route, and exactly one subprocess call site, whose subcommand is always `approve`.
  - Malformed run names, action IDs, approvers and notes are refused before any process starts.
  - The snapshot endpoint starts no process and reuses the bundled probe data.
  - End to end against the real triage-agents CLI on a temporary copy of a run: a decision lands in the copy's ledger only, and the CLI's refusal of `judge` comes back unchanged.

## Screenshots

| | |
|---|---|
| ![My shift with the SOP coach](docs/screenshots/shift-coach.jpg) | ![Hunt](docs/screenshots/hunt.png) |
| ![Read scripts: a Sigma rule, annotated](docs/screenshots/scripts.png) | ![Write scripts: spot beaconing by its rhythm](docs/screenshots/write.png) |
| ![Triage instruments](docs/screenshots/triage-instruments.png) | ![Investigate: practice alerts](docs/screenshots/investigate.png) |
| ![A case](docs/screenshots/case.jpg) | ![Investigate: gathering evidence](docs/screenshots/investigate-evidence.png) |
| ![Network](docs/screenshots/network.png) | ![Toolbox](docs/screenshots/toolbox.png) |
| ![Detection RAG](docs/screenshots/rag.png) | ![Learn](docs/screenshots/learn.png) |
| ![ATT&CK coverage](docs/screenshots/coverage.png) | |
| ![Triage, full page](docs/screenshots/triage.png) | ![Approval queue and ledger, with a recorded decision](docs/screenshots/triage-approval-queue.png) |
| ![RAG example on a phone](docs/screenshots/rag-example-phone.jpg) | ![Alert detail on a phone](docs/screenshots/triage-phone.jpg) |

## Layout

```
console/snapshot.py   read-only collectors for the three projects, ATT&CK reader, privacy denylist
console/rag_probe.py  runs detection-rag's example queries and security tests (static build only)
console/build.py      static build: writes site/data/snapshot.js
console/serve.py      live server: 127.0.0.1 only, approve/reject via triage's CLI
site/                 index.html, assets/{app.js, soc.js, proof.js, cloudlab.js, mentor.js, winevents.js, scripts.js, write.js, packets.js, kql.js, hunts.js, charts.js, glossary.js, playbook.js, app.css, packets.css, fonts/},
                      data/snapshot.js, data/tables.js (full synthetic tables, loaded only by Hunt, Network and Toolbox)
tools/layout-audit.js devtools layout audit (overlaps, leaks, overflow, coach coverage)
tests/                unittest suite (synthetic fake project trees); tests/js/{kql,mentor,write,packets,winlog,proof}_check.mjs (engine, SOP, quiz, lesson, exercise, capture and Windows-event checks, run by test_kql.py, test_write.py, test_packets.py and test_winlog.py)
docs/screenshots/     screenshots
```

## Credits and licences

- Fonts: Outfit, Work Sans and IBM Plex Mono, each under the SIL Open Font License 1.1, vendored unmodified from the ui-ux-pro-max plugin; licence texts are in `site/assets/fonts/`.
- MITRE ATT&CK® names and IDs: © The MITRE Corporation, used under the ATT&CK terms of use.
- Charts, glossary and all other code and text are original to this repository, released under the MIT License (see `LICENSE`). The fonts and ATT&CK data keep their own terms above.

[triage-agents]: https://github.com/kekoag6/triage-agents
[detection-rag]: https://github.com/kekoag6/detection-rag
[detection-homelab]: https://github.com/kekoag6/detection-homelab
