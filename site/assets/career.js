/* Career: the job after onboarding. A tier ladder (L1 analyst, L2 incident responder, detection
   engineer, threat hunter), projects the senior analyst assigns at each tier, a daily shift that mixes
   queue work with project work, performance reviews computed from activity in this browser, and an
   exportable record of the work mapped to skills. Scripted rules, not an AI model: everything is
   checked from the console's own activity log and the homelab guide's progress. */
(function () {
  "use strict";
  const STORE = "slc-career-v1";

  const TIERS = [
    { id: "onboarding", title: "Junior analyst, onboarding", short: "Onboarding",
      about: "Ten days learning the console, the queue and the SOPs." },
    { id: "l1", title: "SOC analyst (L1)", short: "L1 analyst",
      about: "You own the alert queue: triage, first scoping, clean handoffs, and the small scripts that save the team time." },
    { id: "l2", title: "Incident responder (L2)", short: "L2 responder",
      about: "You own incidents end to end: scoping, containment decisions, the timeline and the report. You also build the lab's targets." },
    { id: "de", title: "Detection engineer", short: "Detection engineer",
      about: "You turn attacks into detections: run the technique in the lab, find the telemetry, write and test the rule." },
    { id: "identity", title: "Identity security engineer", short: "Identity engineer",
      about: "You defend the accounts: build a domain, attack it the three most common ways, and catch each attack in the logs. Most intrusions start with an identity." },
    { id: "hunter", title: "Threat hunter", short: "Threat hunter",
      about: "You look for what no rule caught: behaviour over indicators, blind queues, and showing others what you found." },
  ];

  /* Checks: hunt, write, script, sop, visit, event: from the activity log; inv: an alert in the main data
     set has your verdict; invDs: n alerts in a data set (of the given alert types, if any) have your verdict; labPart: every step of a homelab
     guide part is done; labSteps: those guide steps are done; caseChecks: a case with that many checklist items ticked. */
  const PROJECTS = [
    { id: "l1-queue", tier: "l1", core: true, title: "Work the held-out queue",
      ticket: "New week, new alerts. Work five alerts from the held-out set from start to finish and make your own call on each before you look at the answer.",
      why: "Volume teaches pattern recognition. The held-out set holds alerts you have not seen.",
      tasks: [{ t: "Make your call on 5 alerts from held-out set 1", href: "#/career", check: { invDs: { ds: "data/heldout", n: 5 } } }],
      skills: ["triage", "incident-reporting"] },
    { id: "l1-identity", tier: "l1", core: true, title: "Identity attacks: report what happened",
      ticket: "Management wants one page on last month's identity attacks: the MFA fatigue, the sprays, and whether any of it worked. Pull the evidence and write the case up.",
      why: "Most incidents start with an identity. Explaining them in plain language is half the job.",
      tasks: [
        { t: "Hunt h04: spot MFA fatigue", href: "#/hunt/h04", check: { hunt: "h04" } },
        { t: "Hunt h05: find the password spray", href: "#/hunt/h05", check: { hunt: "h05" } },
        { t: "Hunt h06: did the spray work?", href: "#/hunt/h06", check: { hunt: "h06" } },
        { t: "Script it: the spray, with the watchlist (w02)", href: "#/write/w02", check: { write: "w02" } },
        { t: "Script it: MFA fatigue with time windows (w03)", href: "#/write/w03", check: { write: "w03" } },
        { t: "Export an incident report from Cases", href: "#/cases", check: { event: "case:exported" } }],
      skills: ["kql", "threat-hunting", "incident-reporting", "python"] },
    { id: "l1-automate", tier: "l1", core: true, title: "Automate the morning counts",
      ticket: "Every morning someone counts failures and top talkers by hand. Script it, so it takes a minute and gives the same answer every time.",
      why: "Small scripts are how analysts scale. Interviewers ask for them.",
      tasks: [
        { t: "Python: failed sign-ins per account (w01)", href: "#/write/w01", check: { write: "w01" } },
        { t: "Bash: top talkers in one pipeline (b01)", href: "#/write/b01", check: { write: "b01" } },
        { t: "Bash: did the spray work? with awk (b02)", href: "#/write/b02", check: { write: "b02" } }],
      skills: ["python", "bash"] },
    { id: "l1-endpoint", tier: "l1", core: false, title: "Endpoint triage drill",
      ticket: "Two endpoint alerts a day is normal. Get fast at reading command lines and process trees.",
      why: "Decoding and parent-child reasoning settle most endpoint alerts in minutes.",
      tasks: [
        { t: "Read: the download cradle", href: "#/scripts/cradle", check: { script: "cradle" } },
        { t: "Read: same technique, harmless job", href: "#/scripts/baseline", check: { script: "baseline" } },
        { t: "Python: decode every encoded command (w05)", href: "#/write/w05", check: { write: "w05" } },
        { t: "Python: documents that start shells (w06)", href: "#/write/w06", check: { write: "w06" } },
        { t: "Hunt h09: documents that run code", href: "#/hunt/h09", check: { hunt: "h09" } }],
      skills: ["powershell", "python", "windows-logging"] },
    { id: "lab-siem", tier: "l1", core: false, title: "Build the lab, part 1: the SIEM",
      ticket: "We need a place to test detections that is not production. Stand up the Wazuh server in your homelab and take the dashboard tour.",
      why: "Running a SIEM yourself teaches what the alerts are built from.",
      tasks: [
        { t: "Homelab P0 and P1: before you start, prepare the Mac", href: "#/homelab", check: { labParts: ["p0", "p1"] } },
        { t: "Homelab P2: create lab-wazuh", href: "#/homelab", check: { labPart: "p2" } },
        { t: "Homelab P3: firewall between the lab and the Mac", href: "#/homelab", check: { labPart: "p3" } },
        { t: "Homelab P4: install Wazuh and tour the dashboard", href: "#/homelab", check: { labPart: "p4" } }],
      skills: ["virtualization", "network-segmentation", "host-firewall", "siem", "linux-admin"] },

    { id: "l2-incident", tier: "l2", core: true, title: "Own an incident end to end",
      ticket: "You are the incident lead this time. Open the case, build the timeline from evidence, work every phase, and hand me the report.",
      why: "Leading one incident properly is worth more than triaging fifty alerts.",
      tasks: [
        { t: "Run SOP-08 with the coach", href: "#/sops/SOP-08", check: { sop: "SOP-08" } },
        { t: "Tick 12 checklist items across the phases of one case", href: "#/cases", check: { caseChecks: 12 } },
        { t: "Python: build the host timeline (w09)", href: "#/write/w09", check: { write: "w09" } },
        { t: "Export the incident report", href: "#/cases", check: { event: "case:exported" } }],
      skills: ["incident-reporting", "python"] },
    { id: "l2-scope", tier: "l2", core: true, title: "Scope a compromise",
      ticket: "WS-BOB01 is talking to a known-bad address. Find every machine involved, how long it has been going on, and what else is beaconing that no list knows about.",
      why: "Scoping decides what you contain. Missing one host means the attacker stays.",
      tasks: [
        { t: "Investigate C04 and make your call", href: "#/investigate", check: { inv: "C04" } },
        { t: "Hunt h10: who talks to known-bad addresses?", href: "#/hunt/h10", check: { hunt: "h10" } },
        { t: "Hunt h11: beaconing without an indicator", href: "#/hunt/h11", check: { hunt: "h11" } },
        { t: "Python: match connections against threat intel (w04)", href: "#/write/w04", check: { write: "w04" } },
        { t: "Python: spot beaconing by its rhythm (w07)", href: "#/write/w07", check: { write: "w07" } }],
      skills: ["threat-hunting", "kql", "python"] },
    { id: "l2-queue", tier: "l2", core: true, title: "Second queue: held-out set 2",
      ticket: "Another batch nobody has looked at. Five alerts, your calls, before the morning meeting.",
      why: "Your accuracy on unseen alerts is what your next review looks at.",
      tasks: [{ t: "Make your call on 5 alerts from held-out set 2", href: "#/career", check: { invDs: { ds: "data/heldout2", n: 5 } } }],
      skills: ["triage"] },
    { id: "lab-targets", tier: "l2", core: true, title: "Build the lab, part 2: targets and isolation",
      ticket: "A SIEM with nothing to watch is just a dashboard. Add the Linux and Windows targets, cut the lab off from the internet and snapshot everything.",
      why: "Clean, isolated, restorable targets are what make attack simulation safe.",
      tasks: [
        { t: "Homelab P5: create lab-linux", href: "#/homelab", check: { labPart: "p5" } },
        { t: "Homelab P6: create LAB-WIN", href: "#/homelab", check: { labPart: "p6" } },
        { t: "Homelab P7: cut the cord and snapshot", href: "#/homelab", check: { labPart: "p7" } }],
      skills: ["virtualization", "windows-logging", "sysmon", "auditd", "network-segmentation"] },
    { id: "l2-ai", tier: "l2", core: false, title: "AI in the SOC: review the pipeline",
      ticket: "The triage agents saved us time last month, and one alert tried to talk them into closing it. Review where the pipeline is safe to trust and where it is not.",
      why: "Every SOC is adding AI. Knowing its failure modes is a differentiator.",
      tasks: [
        { t: "Investigate E04, the alert with an injection attempt", href: "#/investigate", check: { inv: "E04" } },
        { t: "Run SOP-10: untrusted content in AI tools", href: "#/sops/SOP-10", check: { sop: "SOP-10" } },
        { t: "Review the RAG examples", href: "#/rag", check: { visit: "rag" } }],
      skills: ["incident-reporting"] },

    { id: "de-ex01", tier: "de", core: true, title: "EX01: from technique to tested detection",
      ticket: "Run the LSASS dump in the lab, find it in the telemetry, check the Sigma and KQL rules catch it, and write the detection report.",
      why: "This loop (emulate, observe, detect, verify) is the whole job of a detection engineer.",
      tasks: [
        { t: "Read the Sigma rule, line by line", href: "#/scripts/sigma-ex01", check: { script: "sigma-ex01" } },
        { t: "Read the KQL detection", href: "#/scripts/kql-ex01", check: { script: "kql-ex01" } },
        { t: "Homelab P8: run EX01, hunt it, report it", href: "#/homelab", check: { labPart: "p8" } }],
      skills: ["adversary-emulation", "sigma", "kql", "detection-engineering", "attack-mapping", "incident-reporting"] },
    { id: "de-persistence", tier: "de", core: true, title: "EX02 and EX03: persistence on both platforms",
      ticket: "Persistence next: a scheduled task on Windows and a cron job on Linux. Same loop, two operating systems.",
      why: "Persistence detections are high-value and easy to get noisy. Both platforms matter.",
      tasks: [
        { t: "Read: persistence with a scheduled task", href: "#/scripts/schtask", check: { script: "schtask" } },
        { t: "Read: persistence with cron", href: "#/scripts/cron", check: { script: "cron" } },
        { t: "Homelab P9: EX02 scheduled task", href: "#/homelab", check: { labPart: "p9" } },
        { t: "Homelab P10: EX03 cron", href: "#/homelab", check: { labPart: "p10" } }],
      skills: ["adversary-emulation", "windows-logging", "auditd", "detection-engineering"] },
    { id: "de-coverage", tier: "de", core: false, title: "Coverage review",
      ticket: "Where are we blind? Walk the ATT&CK matrix against what we detect and bring me the three gaps you would close first.",
      why: "Coverage thinking is how engineers choose what to build next.",
      tasks: [
        { t: "Review the ATT&CK coverage page", href: "#/coverage", check: { visit: "coverage" } },
        { t: "Read the Wazuh setup script", href: "#/scripts/wazuh-setup", check: { script: "wazuh-setup" } },
        { t: "Python: extract and defang indicators (w08)", href: "#/write/w08", check: { write: "w08" } }],
      skills: ["attack-mapping", "bash"] },

    { id: "id-domain", tier: "identity", core: true, title: "Build the lab, part 3: an Active Directory domain",
      ticket: "Our lab has no domain, and real companies all have one. Stand up lab-dc, create the test users and a service account, and join LAB-WIN to the domain.",
      why: "You cannot defend Active Directory without knowing how a domain is put together: accounts, groups, joins and tickets.",
      tasks: [
        { t: "Homelab P12: approval and the lab-dc VM", href: "#/homelab/p12-approve", check: { labSteps: ["p12-approve", "p12-vm"] } },
        { t: "Homelab P12: provision the domain", href: "#/homelab/p12-provision", check: { labSteps: ["p12-provision"] } },
        { t: "Homelab P12: test users and a roastable account", href: "#/homelab/p12-users", check: { labSteps: ["p12-users"] } },
        { t: "Homelab P12: join LAB-WIN to the domain", href: "#/homelab/p12-join", check: { labSteps: ["p12-join"] } },
        { t: "Read a logon event (4624)", href: "#/scripts/win-4624", check: { script: "win-4624" } }],
      skills: ["active-directory", "kerberos", "virtualization", "windows-logging"] },
    { id: "id-spray", tier: "identity", core: true, title: "EX04: a password spray against your domain",
      ticket: "You have triaged sprays from the cloud logs. Now run one against your own domain, find it on the domain controller, and make the calls on the newest spray alerts.",
      why: "Spraying is the most common way in. Seeing it from both sides, cloud sign-ins and the domain controller, is what makes the detection solid.",
      tasks: [
        { t: "Read: a failed logon and an admin logon (4625, 4672)", href: "#/scripts/win-4625", check: { script: "win-4625" } },
        { t: "Make your call on 3 password-spray alerts from held-out set 4", href: "#/career", check: { invDs: { ds: "data/heldout4", n: 3, types: ["password_spray"] } } },
        { t: "Homelab P12: run EX04, find it, report it", href: "#/homelab/p12-ex04", check: { labSteps: ["p12-ex04"] } }],
      skills: ["identity-detection", "siem", "triage", "incident-reporting"] },
    { id: "id-kerberoast", tier: "identity", core: true, title: "EX05: Kerberoasting",
      ticket: "Any domain user can ask for a service ticket and crack it offline. Roast the service account in the lab, then show me the burst of RC4 tickets that gives it away.",
      why: "Kerberoasting needs no admin rights and makes almost no noise, so it is a favourite. The tell is in the ticket requests.",
      tasks: [
        { t: "Read: Kerberoasting in the domain controller's log (4768, 4769)", href: "#/scripts/win-kerberoast", check: { script: "win-kerberoast" } },
        { t: "Python: RC4 tickets in a burst (win02)", href: "#/write/win02", check: { write: "win02" } },
        { t: "Homelab P12: run EX05, find it, report it", href: "#/homelab/p12-ex05", check: { labSteps: ["p12-ex05"] } }],
      skills: ["kerberos", "identity-detection", "python", "incident-reporting"] },
    { id: "id-admin", tier: "identity", core: true, title: "EX06: a rogue domain admin",
      ticket: "An attacker with a foothold adds their own account to Domain Admins. Do it in the lab, find the account change in the logs, and write the detection report.",
      why: "A new admin account is how attackers keep access. It must never go unnoticed.",
      tasks: [
        { t: "Read: a new account, made an administrator (4720, 4732)", href: "#/scripts/win-newadmin", check: { script: "win-newadmin" } },
        { t: "Find the account change in the Windows log browser", href: "#/winlogs", check: { visit: "winlogs" } },
        { t: "Homelab P12: run EX06, find it, report it", href: "#/homelab/p12-ex06", check: { labSteps: ["p12-ex06"] } }],
      skills: ["active-directory", "identity-detection", "windows-logging", "incident-reporting"] },
    { id: "id-signins", tier: "identity", core: false, title: "Identity queue: risky sign-ins",
      ticket: "The sign-in alerts on held-out set 5 need an owner. Work four of them and note which signal settled each one.",
      why: "Cloud sign-ins are the other half of identity: new addresses, scripted clients and travel that cannot happen.",
      tasks: [
        { t: "Make your call on 4 sign-in alerts from held-out set 5", href: "#/career", check: { invDs: { ds: "data/heldout5", n: 4, types: ["anomalous_signin"] } } },
        { t: "Hunt h04: spot MFA fatigue", href: "#/hunt/h04", check: { hunt: "h04" } }],
      skills: ["triage", "identity-detection"] },

    { id: "th-behaviour", tier: "hunter", core: true, title: "Hunt without indicators",
      ticket: "Assume the lists are stale. Find what is wrong in the logs by behaviour alone.",
      why: "Indicators expire in days; behaviour lasts.",
      tasks: [
        { t: "Hunt h07: threat-intel IPs in sign-ins (and why intel lies)", href: "#/hunt/h07", check: { hunt: "h07" } },
        { t: "Hunt h11: beaconing without an indicator", href: "#/hunt/h11", check: { hunt: "h11" } },
        { t: "Hunt h14: subnets in a query", href: "#/hunt/h14", check: { hunt: "h14" } },
        { t: "Python: spot beaconing by its rhythm (w07)", href: "#/write/w07", check: { write: "w07" } }],
      skills: ["threat-hunting", "kql", "python"] },
    { id: "th-blind", tier: "hunter", core: true, title: "Blind queue: held-out set 3",
      ticket: "Eight alerts from the newest set, no hints. I will compare your calls with the ground truth at your review.",
      why: "Accuracy on unseen data is the honest measure of judgement.",
      tasks: [{ t: "Make your call on 8 alerts from held-out set 3", href: "#/career", check: { invDs: { ds: "data/heldout3", n: 8 } } }],
      skills: ["triage"] },
    { id: "th-demo", tier: "hunter", core: true, title: "Show the lab",
      ticket: "Present the lab: what you built, one attack from start to finish, and what you learned. Bring your record.",
      why: "Being able to show and explain your work is what turns practice into experience.",
      tasks: [
        { t: "Homelab P11: show the lab", href: "#/homelab", check: { labPart: "p11" } },
        { t: "Export your career record", href: "#/career/record", check: { event: "career:exported" } }],
      skills: ["incident-reporting"] },
  ];

  /* Short drills for the daily shift, in order; each shift assigns the first one not yet done. */
  const DRILLS = [["hunt", "h01"], ["hunt", "h02"], ["hunt", "h03"], ["write", "w01"], ["hunt", "h08"], ["write", "b01"], ["hunt", "h12"],
    ["write", "w06"], ["hunt", "h13"], ["write", "w05"], ["hunt", "h09"], ["write", "w02"], ["hunt", "h10"], ["write", "w04"], ["hunt", "h11"],
    ["write", "w03"], ["write", "w09"], ["hunt", "h07"], ["write", "w07"], ["hunt", "h14"], ["write", "w08"], ["write", "b02"]];
  const QUEUE_DS = { onboarding: ["data", "data/heldout"], l1: ["data/heldout", "data"], l2: ["data/heldout2", "data/heldout"], de: ["data/heldout3", "data/heldout2"], identity: ["data/heldout4", "data/heldout5"], hunter: ["data/heldout3", "data/heldout2"] };
  /* Alert types a level's shift queue draws first (a level not listed takes any type). */
  const QUEUE_TYPES = { identity: ["password_spray", "anomalous_signin"] };

  /* Skills the console itself trains, alongside the homelab guide's own skill list. */
  const CONSOLE_SKILLS = {
    triage: { name: "Alert triage", why: "The core L1 task: decide quickly and correctly what an alert is." },
    python: { name: "Python scripting", why: "Automating log questions is expected from L1 upwards." },
  };

  window.SLC_CAREER = { TIERS, PROJECTS, DRILLS, QUEUE_DS, QUEUE_TYPES, CONSOLE_SKILLS };

  window.SLC_EXTS = (window.SLC_EXTS || []).concat(function (api) {
    const { h, term, chip, state, render } = api;
    const ext = api.ext || {};
    const ls = { get: (k, d) => { try { return JSON.parse(localStorage.getItem(k) || "null") ?? d; } catch (e) { return d; } },
      set: (k, v) => { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) { /* blocked */ } } };
    const store = () => ({ projects: {}, tiers: {}, shifts: {}, ...ls.get(STORE, {}) });
    const save = (s) => ls.set(STORE, s);
    const events = () => ls.get("slc-events", {});
    const today = () => { const d = new Date(); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`; };

    /* ---------- reading activity ---------- */
    function calls() { // every verdict you made, keyed run/alert, from this tab and the kept shift record
      let tab = {}; try { tab = JSON.parse(sessionStorage.getItem("slc-inv-v1") || "{}"); } catch (e) { /* none */ }
      const out = {}; Object.entries(ls.get("slc-inv-keep", {})).forEach(([k, v]) => { if (v && v.call) out[k] = v.call; });
      Object.entries(tab).forEach(([k, v]) => { if (v && v.call) out[k] = v.call; });
      // keep this tab's verdicts past the tab's life, in the same store My shift uses
      const keep = ls.get("slc-inv-keep", {}); let add = false;
      Object.entries(tab).forEach(([k, v]) => { if (v && v.call && (!keep[k] || keep[k].call !== v.call)) { keep[k] = { call: v.call, predict: v.predict, at: (keep[k] && keep[k].at) || new Date().toISOString() }; add = true; } });
      if (add) ls.set("slc-inv-keep", keep);
      return out;
    }
    const runsById = () => Object.fromEntries(state.snap.triage.runs.map((r) => [r.run_id, r]));
    function verdicts() { // [{ds, alert, call, label, rationale}], one per data set and alert (latest wins)
      const R = runsById(); const by = {};
      Object.entries(calls()).forEach(([k, call]) => { const [run, alert] = k.split("/"); const r = R[run]; if (!r) return;
        const ds = api.dsOf(r); const lab = (ds.labels || {})[alert] || {};
        by[r.dataset + "/" + alert] = { ds: r.dataset, alert, run, call, label: lab.label, rationale: lab.rationale }; });
      return Object.values(by);
    }
    const labApi = ext.lab || { steps: () => [], isDone: () => false };
    const alertType = (ds, id) => (((state.snap.triage.datasets[ds] || {}).alerts || {})[id] || {}).AlertType;
    const stepDone = (sid) => { const st = labApi.steps().find((s) => s.id === sid); return !!st && labApi.isDone(st); };
    const partDone = (pid) => { const st = labApi.steps().filter((s) => s.part.id === pid); return st.length > 0 && st.every(labApi.isDone); };
    function check(c) {
      const ev = events(); const hunts = ls.get("slc-hunt-done", []);
      if (c.hunt) return hunts.includes(c.hunt);
      if (c.write) return !!ev["write:" + c.write];
      if (c.script) return !!ev["script:" + c.script];
      if (c.sop) return !!ev["sop:" + c.sop];
      if (c.visit) return !!ev["visit:" + c.visit];
      if (c.event) return !!ev[c.event];
      if (c.inv) return verdicts().some((v) => v.ds === "data" && v.alert === c.inv);
      if (c.invDs) return verdicts().filter((v) => v.ds === c.invDs.ds && (!c.invDs.types || c.invDs.types.includes(alertType(v.ds, v.alert)))).length >= c.invDs.n;
      if (c.labPart) return partDone(c.labPart);
      if (c.labParts) return c.labParts.every(partDone);
      if (c.labSteps) return c.labSteps.every(stepDone);
      if (c.caseChecks) return [].concat(Object.values((ext.allCases && ext.allCases()) || {})).some((cs) => Object.values(cs.checks || {}).reduce((n, a) => n + a.filter(Boolean).length, 0) >= c.caseChecks);
      return false;
    }
    const projectProgress = (p) => { const done = p.tasks.filter((t) => check(t.check)).length; return { done, total: p.tasks.length, complete: done === p.tasks.length }; };
    const onboardingDone = () => { const o = ext.onboarding ? ext.onboarding() : []; return o.length > 0 && o.every((d) => d.complete); };

    /* ---------- tier ladder ---------- */
    function tierIndex() { // onboarding unlocks L1; all core projects of a tier unlock the next
      if (!onboardingDone()) return 0;
      let i = 1;
      while (i < TIERS.length - 1 && PROJECTS.filter((p) => p.tier === TIERS[i].id && p.core).every((p) => projectProgress(p).complete)) i++;
      return i;
    }
    function sync() { // record first completion dates and promotions, once
      const s = store(); let changed = false; const now = new Date().toISOString();
      PROJECTS.forEach((p) => { if (!s.projects[p.id] && projectProgress(p).complete) { s.projects[p.id] = now; api.logEvent("project:" + p.id); changed = true; } });
      const ti = tierIndex();
      TIERS.slice(0, ti + 1).forEach((t) => { if (!s.tiers[t.id]) { s.tiers[t.id] = now; if (t.id !== "onboarding") api.logEvent("promoted:" + t.id); changed = true; } });
      if (changed) save(s);
      return { s, ti };
    }

    /* ---------- the daily shift ---------- */
    const queueRun = (dsName) => { const rs = state.snap.triage.runs.filter((r) => r.dataset === dsName && (r.kind === "baseline" || r.kind === "heldout") && !r.in_progress);
      return rs[rs.length - 1] || null; };
    function planShift(ti) {
      const s = store(); const d = today();
      if (s.shifts[d]) return s.shifts[d];
      const seen = new Set(verdicts().map((v) => v.ds + "/" + v.alert));
      const queue = [];
      const types = QUEUE_TYPES[TIERS[ti].id];
      for (const pass of types ? [types, null] : [null]) { // the level's own alert types first, then anything
        for (const dsName of QUEUE_DS[TIERS[ti].id]) { const r = queueRun(dsName); if (!r) continue;
          for (const a of r.alerts) { if (queue.length >= 2) break; const key = dsName + "/" + a.alert_id;
            if (!seen.has(key) && !queue.some((q) => q.ds + "/" + q.alert === key) && (!pass || pass.includes(a.alert_type))) queue.push({ run: r.run_id, ds: dsName, alert: a.alert_id }); }
          if (queue.length >= 2) break; }
        if (queue.length >= 2) break; }
      const drill = DRILLS.find(([k, id]) => !check({ [k]: id })) || null;
      const project = PROJECTS.find((p) => p.tier === TIERS[Math.max(1, ti)].id && !projectProgress(p).complete) || null;
      const plan = { queue, drill, project: project && project.id, planned: new Date().toISOString() };
      s.shifts[d] = plan; save(s); return plan;
    }
    const drillTitle = (k, id) => { const x = k === "hunt" ? (window.HUNTS || []).find((y) => y.id === id) : ((window.SLC_WRITE || {}).EXERCISES || []).find((y) => y.id === id);
      return `${k === "hunt" ? "hunt" : "write it"} ${id}${x ? ": " + x.title : ""}`; };
    const queueDone = (q) => verdicts().some((v) => v.ds === q.ds && v.alert === q.alert);
    function shiftStatus(plan) {
      const items = [...plan.queue.map(queueDone), plan.drill ? check({ [plan.drill[0]]: plan.drill[1] }) : true];
      const done = items.filter(Boolean).length;
      return { done, total: items.length, complete: done === items.length };
    }

    /* ---------- review ---------- */
    function review() {
      const v = verdicts().filter((x) => x.label);
      const right = v.filter((x) => x.call === x.label).length;
      const missedTp = v.filter((x) => x.call === "benign" && x.label !== "benign"); // closed something that needed action
      const overcalled = v.filter((x) => x.label === "benign" && x.call === "true_positive");
      const ev = events(); const hunts = ls.get("slc-hunt-done", []);
      const count = (pre) => Object.keys(ev).filter((k) => k.startsWith(pre)).length;
      const labSteps = labApi.steps(); const labDone = labSteps.filter(labApi.isDone).length;
      const s = store(); const shifts = Object.values(s.shifts).filter((p) => shiftStatus(p).complete).length;
      const acc = v.length ? right / v.length : null;
      const areas = [
        ["Triage judgement", v.length >= 10 ? (acc >= 0.8 && !missedTp.length ? "strong" : acc >= 0.65 ? "meets" : "developing") : v.length ? "developing" : "not started",
          v.length ? `${right} of ${v.length} calls matched the ground truth (${Math.round(100 * acc)}%). ${missedTp.length ? `${missedTp.length} alert${missedTp.length > 1 ? "s" : ""} that needed action closed as benign: the costliest kind of mistake.` : "Nothing that needed action was closed as benign."}${overcalled.length ? ` ${overcalled.length} benign alert${overcalled.length > 1 ? "s" : ""} called malicious: that costs the business time, not safety.` : ""}` : "No verdicts yet. Work the queue on your shift."],
        ["Hunting (KQL)", hunts.length >= 10 ? "strong" : hunts.length >= 5 ? "meets" : hunts.length ? "developing" : "not started", `${hunts.length} of 14 hunts solved.`],
        ["Scripting", count("write:") >= 8 ? "strong" : count("write:") >= 4 ? "meets" : count("write:") ? "developing" : "not started", `${count("write:")} of 11 write-it exercises solved, ${count("script:")} of 11 reading lessons done.`],
        ["Procedure (SOPs)", count("sop:") >= 7 ? "strong" : count("sop:") >= 4 ? "meets" : count("sop:") ? "developing" : "not started", `${count("sop:")} of 10 SOPs run with the coach.`],
        ["Incident handling", ev["case:exported"] ? "meets" : ev["case:created"] ? "developing" : "not started", ev["case:exported"] ? `Incident report exported ${ev["case:exported"].n} time(s).` : "No incident report exported yet."],
        ["Lab and tooling", labDone >= 30 ? "strong" : labDone >= 12 ? "meets" : labDone ? "developing" : "not started", labSteps.length ? `${labDone} of ${labSteps.length} homelab steps done.` : "The lab guide is not in this snapshot."],
        ["Consistency", shifts >= 10 ? "strong" : shifts >= 4 ? "meets" : shifts ? "developing" : "not started", `${shifts} on-the-job shift${shifts === 1 ? "" : "s"} completed.`],
      ];
      return { areas, v, right, missedTp, acc, labDone, labTotal: labSteps.length, shifts };
    }
    const RATING = { strong: ["ok", "strong"], meets: ["accent", "meets expectations"], developing: ["warn", "developing"], "not started": ["neutral", "not started"] };

    /* ---------- skills record ---------- */
    function skillsMap() {
      const g = labApi.guide ? labApi.guide() : null; const gs = (g && !g.error && g.skills) || {};
      const names = { ...Object.fromEntries(Object.entries(gs).map(([k, v]) => [k, v.name])), ...Object.fromEntries(Object.entries(CONSOLE_SKILLS).map(([k, v]) => [k, v.name])) };
      const s = store(); const out = {};
      PROJECTS.filter((p) => s.projects[p.id]).forEach((p) => p.skills.forEach((k) => { (out[k] = out[k] || { name: names[k] || k, projects: [], steps: 0 }).projects.push(p.title); }));
      labApi.steps().filter(labApi.isDone).forEach((st) => st.skills.forEach((k) => { (out[k] = out[k] || { name: names[k] || k, projects: [], steps: 0 }).steps++; }));
      return out;
    }
    function recordMarkdown() {
      const { s, ti } = sync(); const r = review(); const sk = skillsMap();
      const L = ["# Security operations training record", "", "Self-directed SOC and detection-engineering practice on synthetic lab data and a self-built homelab. No real systems, people or workplace data.", "",
        `Current level: **${TIERS[ti].title}**`, ""];
      L.push("## Progression", ""); TIERS.forEach((t) => { if (s.tiers[t.id]) L.push(`- ${t.title}: reached ${s.tiers[t.id].slice(0, 10)}`); }); L.push("");
      L.push("## Projects completed", "");
      const done = PROJECTS.filter((p) => s.projects[p.id]);
      if (!done.length) L.push("- None yet.");
      done.forEach((p) => { L.push(`### ${p.title} (${TIERS.find((t) => t.id === p.tier).short}, ${s.projects[p.id].slice(0, 10)})`, "", p.ticket, "", ...p.tasks.map((t) => `- [x] ${t.t}`), ""); });
      L.push("## Skills practised", "", "| Skill | Projects | Lab steps |", "|---|---|---|");
      Object.values(sk).sort((a, b) => (b.projects.length + b.steps) - (a.projects.length + a.steps)).forEach((x) => L.push(`| ${x.name} | ${x.projects.length} | ${x.steps} |`));
      L.push("", "## Latest review", "");
      r.areas.forEach(([a, rating, note]) => L.push(`- **${a}** (${RATING[rating][1]}): ${note}`));
      L.push("", `Generated ${new Date().toISOString().slice(0, 16).replace("T", " ")} UTC by the security lab console. Activity is self-reported from this browser; lab steps marked done in the detection-homelab repository count automatically.`);
      return L.join("\n") + "\n";
    }
    function download(name, text) {
      const url = URL.createObjectURL(new Blob([text], { type: "text/markdown;charset=utf-8" }));
      const a = document.createElement("a"); a.href = url; a.download = name; document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 2000);
    }

    /* ---------- views ---------- */
    const tasksList = (tasks) => h("ol", { class: "tickets" }, tasks.map((t) => { const done = check(t.check);
      return h("li", { class: done ? "done" : "" }, h("span", { class: "tk-box", "aria-hidden": "true" }, done ? "✓" : ""),
        h("div", { class: "tk-body" }, h("p", { class: "tk-t" }, t.t, done ? h("span", { class: "sr-only" }, " (done)") : null),
          t.href && t.href !== "#/career" ? h("div", { class: "tk-act" }, h("a", { class: "btn small", href: t.href }, "Go")) : null)); }));

    function ladder(ti, s) {
      return h("ol", { class: "ladder", "aria-label": "Career ladder" }, TIERS.map((t, i) => h("li", { class: i < ti ? "past" : i === ti ? "now" : "next" },
        h("b", null, t.short), h("span", { class: "faint" }, i <= ti && s.tiers[t.id] ? "since " + s.tiers[t.id].slice(0, 10) : i === ti + 1 ? "next" : i > ti ? "locked" : ""))));
    }
    function projectCard(p, ti) {
      const pr = projectProgress(p); const tIdx = TIERS.findIndex((t) => t.id === p.tier); const locked = tIdx > ti;
      return h("a", { class: "panel pcard" + (locked ? " locked" : ""), href: "#/career/" + p.id },
        h("div", { class: "pc-top" }, chip(p.core ? "accent" : "neutral", p.core ? "core" : "optional"), pr.complete ? chip("ok", "done") : locked ? chip("neutral", "locked") : chip("neutral", `${pr.done}/${pr.total}`)),
        h("b", null, p.title), h("p", null, p.ticket));
    }

    function renderShiftPanel(ti) {
      const plan = planShift(ti); const st = shiftStatus(plan); const s = store();
      if (st.complete && !plan.done) { plan.done = new Date().toISOString(); s.shifts[today()] = plan; save(s); api.logEvent("career-shift"); }
      const proj = PROJECTS.find((p) => p.id === plan.project);
      const debrief = plan.queue.map((q) => { const v = verdicts().find((x) => x.ds === q.ds && x.alert === q.alert); if (!v) return null;
        const ok = v.call === v.label;
        return h("li", { class: "db-" + (ok ? "ok" : v.call === "benign" && v.label !== "benign" ? "bad" : "warn") },
          h("b", null, `${q.alert}: `), ok ? "your call matches the ground truth. " : `you said ${v.call.replace(/_/g, " ")}, the answer is ${String(v.label).replace(/_/g, " ")}. `, v.rationale || ""); }).filter(Boolean);
      return h("section", { class: "panel" },
        h("div", { class: "blockhead" }, h("h3", null, `Today's shift, ${today()}`), h("p", null, st.complete ? "Shift complete. Same time tomorrow." : `${st.done} of ${st.total} done.`)),
        h("ol", { class: "tickets" },
          plan.queue.map((q) => { const done = queueDone(q);
            return h("li", { class: done ? "done" : "" }, h("span", { class: "tk-box", "aria-hidden": "true" }, done ? "✓" : ""),
              h("div", { class: "tk-body" }, h("p", { class: "tk-t" }, `Queue: work alert ${q.alert} (${q.ds}) and make your call`),
                h("div", { class: "tk-act" }, h("a", { class: "btn small", href: `#/investigate/${q.run}/${q.alert}/1` }, "Open the walkthrough")))); }),
          plan.drill ? (() => { const [k, id] = plan.drill; const done = check({ [k]: id });
            return h("li", { class: done ? "done" : "" }, h("span", { class: "tk-box", "aria-hidden": "true" }, done ? "✓" : ""),
              h("div", { class: "tk-body" }, h("p", { class: "tk-t" }, `Drill: ${drillTitle(k, id)}`),
                h("div", { class: "tk-act" }, h("a", { class: "btn small", href: `#/${k}/${id}` }, "Go")))); })() : null,
          proj ? h("li", null, h("span", { class: "tk-box", "aria-hidden": "true" }, ""),
            h("div", { class: "tk-body" }, h("p", { class: "tk-t" }, `Project time: ${proj.title}`),
              h("div", { class: "tk-act" }, h("a", { class: "btn small", href: "#/career/" + proj.id }, "Open the project"), h("span", { class: "faint" }, "Not counted for the shift; it moves your promotion.")))) : null),
        plan.queue.length ? null : h("p", { class: "faint" }, "No unworked alerts left in your queue data sets. Pick any alert on the Investigate page."),
        debrief.length ? [h("h3", { class: "mt" }, "Debrief"), h("ul", { class: "debrief" }, debrief)] : null);
    }

    function renderOverview() {
      const { s, ti } = sync(); const t = TIERS[ti]; const next = TIERS[ti + 1];
      const onb = ext.onboarding ? ext.onboarding() : []; const onbDone = onb.filter((d) => d.complete).length;
      const core = next ? PROJECTS.filter((p) => p.tier === t.id && p.core) : [];
      return h("div", { class: "page" },
        h("div", { class: "pagehead" }, h("div", null, h("h1", null, "Career"),
          h("p", null, "The job after onboarding. Your senior assigns projects at each level; finishing a level's core projects earns the next one. Every day there is a shift: two alerts from the queue, a short drill, and time on your current project."),
          h("p", { class: "faint" }, "Scripted rules, not an AI model. Progress is read from your activity in this browser and from the homelab guide.")),
          h("div", { class: "lesson-done" }, h("a", { class: "btn small", href: "#/career/review" }, "Performance review"), h("a", { class: "btn small", href: "#/career/record" }, "Training record"))),
        ladder(ti, s),
        h("section", { class: "panel brief" }, h("div", { class: "brief-head" }, h("b", null, t.title), next ? h("span", { class: "faint" }, "Next: " + next.title) : h("span", { class: "faint" }, "Top of the ladder: keep the shifts going.")),
          h("p", { class: "brief-text" }, t.about),
          ti === 0 ? h("p", null, `Onboarding: ${onbDone} of ${onb.length || 10} days complete. `, h("a", { href: "#/shift" }, "Go to My shift"), ". Your first assignment arrives when onboarding is done; you can look ahead below and start anything early.")
            : core.length ? h("p", null, `Promotion to ${next.title}: finish the core projects below (${core.filter((p) => projectProgress(p).complete).length} of ${core.length} done).`) : null),
        ti >= 1 ? renderShiftPanel(ti) : null,
        TIERS.slice(1).map((tt, i) => h("section", { class: "section" },
          h("header", null, h("h2", null, tt.title), h("p", { class: "faint" }, i + 1 > ti ? "Locked until the level before is done. Reading ahead is fine." : tt.about)),
          h("div", { class: "practice" }, PROJECTS.filter((p) => p.tier === tt.id).map((p) => projectCard(p, ti))))));
    }

    function renderProject(p) {
      const { ti } = sync(); const pr = projectProgress(p); const tier = TIERS.find((t) => t.id === p.tier); const s = store();
      const g = labApi.guide ? labApi.guide() : null; const gs = (g && !g.error && g.skills) || {};
      return h("div", { class: "page" },
        h("p", { class: "crumbs" }, h("a", { href: "#/career" }, "Career"), " / ", tier.title),
        h("div", { class: "pagehead" }, h("div", null, h("h1", null, p.title),
          h("p", { class: "ticket" }, h("b", null, "From your senior: "), p.ticket), h("p", null, p.why)),
          pr.complete ? chip("ok", "done " + (s.projects[p.id] || "").slice(0, 10)) : TIERS.indexOf(tier) > ti ? chip("neutral", "locked: reading ahead") : chip("accent", p.core ? "core project" : "optional project")),
        h("section", { class: "panel" }, h("div", { class: "blockhead" }, h("h3", null, "Deliverables"), h("p", null, `${pr.done} of ${pr.total} done. Each one is checked from your activity.`)), tasksList(p.tasks)),
        h("section", { class: "panel card" }, h("h3", null, "Skills this project shows"),
          h("ul", { class: "lab-skills" }, p.skills.map((k) => { const x = gs[k] || CONSOLE_SKILLS[k]; return h("li", { title: x ? x.why : "" }, x ? x.name : k); }))));
    }

    function renderReview() {
      const { ti } = sync(); const r = review();
      const goals = PROJECTS.filter((p) => p.tier === TIERS[Math.max(1, ti)].id && !projectProgress(p).complete).slice(0, 3);
      return h("div", { class: "page" },
        h("p", { class: "crumbs" }, h("a", { href: "#/career" }, "Career"), " / Performance review"),
        h("div", { class: "pagehead" }, h("div", null, h("h1", null, "Performance review"),
          h("p", null, `Level: ${TIERS[ti].title}. Ratings come from what you did in this console, by fixed rules. Accuracy counts only alerts with a ground-truth label.`))),
        h("section", { class: "panel" }, h("table", { class: "data review" },
          h("thead", null, h("tr", null, h("th", null, "Area"), h("th", null, "Rating"), h("th", null, "Evidence"))),
          h("tbody", null, r.areas.map(([a, rating, note]) => h("tr", null, h("th", null, a), h("td", null, chip(...RATING[rating])), h("td", null, note)))))),
        r.missedTp.length ? h("section", { class: "panel card" }, h("h3", null, "Go back over these"),
          h("p", { class: "faint" }, "Alerts that needed action but you closed as benign. Read the ground-truth rationale and redo the walkthrough."),
          h("ul", { class: "lookfor" }, r.missedTp.map((x) => h("li", null, h("a", { href: `#/investigate/${x.run}/${x.alert}/1` }, x.alert), ` (${x.ds}): `, x.rationale || "")))) : null,
        h("section", { class: "panel card" }, h("h3", null, "Goals for the next review"),
          goals.length ? h("ul", { class: "lookfor" }, goals.map((p) => h("li", null, h("a", { href: "#/career/" + p.id }, p.title), p.core ? " (core)" : ""))) : h("p", null, "Every project at this level is done. Keep the daily shifts going.")));
    }

    function renderRecord() {
      sync(); const md = recordMarkdown(); const sk = skillsMap();
      return h("div", { class: "page" },
        h("p", { class: "crumbs" }, h("a", { href: "#/career" }, "Career"), " / Training record"),
        h("div", { class: "pagehead" }, h("div", null, h("h1", null, "Training record"),
          h("p", null, "Everything you have completed, mapped to skills, as a Markdown file you can keep, put in a portfolio repository or bring to an interview.")),
          h("button", { type: "button", class: "btn primary", onclick: () => { download("training-record.md", recordMarkdown()); api.logEvent("career:exported"); render(); } }, "Download the record")),
        h("section", { class: "panel card" }, h("h3", null, "Skills so far"),
          Object.keys(sk).length ? h("ul", { class: "lab-skills" }, Object.values(sk).map((x) => h("li", null, `${x.name}: ${x.projects.length} project${x.projects.length === 1 ? "" : "s"}, ${x.steps} lab step${x.steps === 1 ? "" : "s"}`)))
            : h("p", { class: "faint" }, "Finish a project or a homelab step and it appears here.")),
        h("section", { class: "panel card" }, h("h3", null, "Preview"), h("pre", { class: "filepeek record" }, md)));
    }

    function renderCareer() {
      const v = state.careerView;
      if (v === "review") return renderReview();
      if (v === "record") return renderRecord();
      const p = v && PROJECTS.find((x) => x.id === v);
      return p ? renderProject(p) : renderOverview();
    }
    return { career: renderCareer };
  });
})();
