# Design: security lab console (milestone 1)

**Goal.** One page set that shows what is happening across three security projects: as the owner's working dashboard, and as something a reviewer can open from a link with nothing to install. It reads the projects' own output files and never changes them, except for one deliberate write: an approve or reject decision, made through triage-agents' own CLI.

## Shape

```
triage-agents/   runs/*/{results,approval_queue,approval_ledger,executed}.jsonl, metrics.json
                 data/{alerts,labels}.json, data/fixture/*.jsonl, reports/*.metrics.json
detection-rag/   eval/results/<set>/<variant>.json, tests/test_*.py (counted)
detection-homelab/ exercises/*/README.md, evidence/
        │  read only (console/snapshot.py: named files, never a .env, never imports their code)
        ▼
  build_snapshot()  ──► privacy denylist (fails the build on a match)
        │                                   │
        ▼                                   ▼
  STATIC: console/build.py             LIVE: console/serve.py on 127.0.0.1
  site/data/snapshot.js                GET  /api/snapshot  (rebuilt per request)
  (opens from file:// or any host)     POST /api/decision ─► python3 -m triage approve --run … --action …
  approve/reject simulated in             --approver=<name> [--reject] [--note=…]   (no shell, cwd=triage-agents)
  sessionStorage, labelled DEMO        on copies in var/live-runs/ by default
```

The front end (`site/`) is vanilla HTML, CSS and JS with no dependencies. It renders every value with `textContent`: the synthetic logs deliberately contain prompt-injection strings, and they must stay inert.

## Pages

- **Overview**: per-project headline numbers with the caveats each project states about them, links to the owner's published investigations on GitHub (names and links only), and a "what is real" table.
- **Triage**: run picker (baseline and fault-injection runs), per-run metrics, the alert list (label against final verdict, with filters), and for each alert the planner's steps, each worker's evidence with the cited fixture rows, failures and timeouts, policy findings (overrides, contradictions, injection flags), the judge's proposal against the final verdict, and the handoff note. Then the approval queue, the ledger and the dry-run log. A table compares every run, including the committed reports.
- **Detection RAG** and **Homelab**: placeholders in milestone 1, listing what milestone 2 adds.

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
| Other processes from the server | the live snapshot reads git HEAD from files; `git status` runs only in the static build | `test_snapshot_endpoint_starts_no_process` |

**Known gap:** the approver is a typed name with no authentication, the same gap triage-agents documents. Anyone who can reach 127.0.0.1 on this machine can record a decision under any non-agent name. That is acceptable for a single-user laptop; it would not be for a shared host.

## Visual language

A beige "case file": paper background, ink type, panels as loose sheets, verdicts as outlined rubber stamps, and a single highlighter-yellow accent that marks only "you are here" and selection. Red, green, amber and blue are reserved for verdict state. Structure follows the Swiss/minimal style returned by the ui-ux-pro-max design-system search, with its Outfit + Work Sans pairing plus IBM Plex Mono for identifiers. All three are OFL fonts vendored from that plugin with their licences. Motion is limited to the highlighter sweeping in when a page or alert becomes current, and it is off under `prefers-reduced-motion`.

## Out of scope in milestone 1

Detection RAG and Homelab detail pages; authentication; any push, hosting or publishing (the owner decides when anything goes public).
