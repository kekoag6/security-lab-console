/* "Write it" exercises: small Python and Bash scripts an analyst writes on shift.
   The console builds the input files from the lab's synthetic tables, the learner writes and runs
   the script on their own machine, then pastes the output back to be checked. This page never runs
   code: there is no eval, no interpreter and nothing sent to a server. The tests run every reference
   solution against the same files and require it to print exactly the answer computed here. */
(function () {
  "use strict";

  const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0); // plain code-point order, same as Python's sorted()
  const WIN = () => window.SLC_WINLOG; // synthetic Windows events (winevents.js)
  const iso = (ms) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");

  /* ---------------- input files, built from the lab tables ---------------- */
  const COLS = {
    signins: ["TimeGenerated", "UserPrincipalName", "IPAddress", "Location", "AppDisplayName", "ResultType", "RowId"],
    network: ["Timestamp", "DeviceName", "InitiatingProcessFileName", "RemoteIP", "RemotePort", "RemoteUrl", "RowId"],
    networkCsv: ["Timestamp", "DeviceName", "InitiatingProcessFileName", "RemoteIP", "RemotePort", "RowId"],
    processes: ["Timestamp", "DeviceName", "AccountName", "InitiatingProcessFileName", "FileName", "ProcessCommandLine", "SHA256", "RowId"],
    intel: ["Indicator", "IndicatorType", "ThreatType", "Confidence", "Source"],
    watchlist: ["Item", "ItemType", "Category"],
  };
  const byTime = (tcol) => (a, b) => cmp(a[tcol], b[tcol]) || cmp(a.RowId, b.RowId);
  function rowsOf(D) {
    return {
      signins: [...D.SigninLogs].sort(byTime("TimeGenerated")),
      network: [...D.DeviceNetworkEvents].sort(byTime("Timestamp")),
      processes: [...D.DeviceProcessEvents].sort(byTime("Timestamp")),
      intel: [...D.ThreatIntelIndicators].sort((a, b) => cmp(a.RowId, b.RowId)),
      watchlist: [...D.Watchlist].sort((a, b) => cmp(a.RowId, b.RowId)),
    };
  }
  const cell = (v) => { const s = v == null ? "" : String(v); return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; };
  const csv = (rows, cols) => [cols.join(","), ...rows.map((r) => cols.map((c) => cell(r[c])).join(","))].join("\n") + "\n";
  const jsonl = (rows, cols) => rows.map((r) => JSON.stringify(Object.fromEntries(cols.map((c) => [c, r[c] ?? null])))).join("\n") + "\n";

  const REPORT = [
    "Incident note IR-2026-031 (synthetic training data)",
    "",
    "At 09:45 UTC excel.exe on WS-DAN01 started cmd.exe, which ran certutil to fetch http://203.0.113.88/a.bin.",
    "The downloaded file's SHA-256 is EF7E5878A256FE0DABE79AA4A7ED4D1873DB0C5E28AC99EA32683291925E3C42.",
    "A colleague already pasted a defanged copy in the ticket: hxxp://203.0.113[.]88/a.bin",
    "Earlier, the user clicked https://invoice-portal.example.net/view?id=88213 in an email.",
    "WS-GRACE01 beacons to 203.0.113.77 every 90 seconds on port 443.",
    "The same phishing kit was also seen at hxxps://secure-docs.example[.]net/d/q4-bonus.",
    "Not indicators: the host runs Windows build 10.0.19045.1, its gateway is 10.20.0.1 (internal), and powershell.exe is a normal binary.",
    "The SHA-1 of an unrelated tool is 3f786850e387550fdab836ed7e6dc881de23001b.",
    "",
  ].join("\n");

  const FILES = {
    "signins.csv": { what: "Sign-in log: one row per sign-in, oldest first. ResultType 0 is success, 50126 a wrong password, 500121 a failed MFA step.", build: (R) => csv(R.signins, COLS.signins) },
    "network.jsonl": { what: "Network connections, one JSON object per line, oldest first.", build: (R) => jsonl(R.network, COLS.network) },
    "network.csv": { what: "The same network connections as CSV. No field contains a comma.", build: (R) => csv(R.network, COLS.networkCsv) },
    "processes.jsonl": { what: "Process starts, one JSON object per line, oldest first. InitiatingProcessFileName is the parent.", build: (R) => jsonl(R.processes, COLS.processes) },
    "threat_intel.csv": { what: "The lab's threat-intel indicators (IPs, domains, a hash).", build: (R) => csv(R.intel, COLS.intel) },
    "watchlist.csv": { what: "Known, expected things: corporate VPN exits, CDNs, bulk mail senders.", build: (R) => csv(R.watchlist, COLS.watchlist) },
    "security.jsonl": { what: "Windows Security events (4624, 4625, 4672, 4688, 4720, 4732, 4768, 4769, 1102), one JSON object per line, oldest first. EventID is a number; every EventData value is text, as in the raw XML. 1102 keeps its fields in UserData.", build: () => WIN().files.security() },
    "sysmon.jsonl": { what: "Sysmon events (1, 3, 10, 11, 13), one JSON object per line, oldest first. EventData values are text.", build: () => WIN().files.sysmon() },
    "sysmon.xml": { what: "The same Sysmon events as raw XML, the way an export from Event Viewer or wevtutil looks, wrapped in one <Events> element.", build: () => WIN().files.sysmonXml() },
    "report.txt": { what: "A short incident note in free text, the kind pasted into a ticket.", build: () => REPORT },
  };

  /* ---------------- answers, computed the way the task states them ---------------- */
  const OFFICE = ["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"];
  const SHELLS = ["powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"];
  function decodeUtf16(b64) {
    const bin = atob(b64); const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder("utf-16le").decode(bytes);
  }
  function isInternal(ip) {
    const o = ip.split(".").map(Number); const n = ((o[0] << 24) >>> 0) + (o[1] << 16) + (o[2] << 8) + o[3];
    return [[0x0a000000, 8], [0xac100000, 12], [0xc0a80000, 16]].some(([net, bits]) => (n >>> (32 - bits)) === (net >>> (32 - bits)));
  }
  function reportIndicators() {
    const text = REPORT.split("[.]").join(".").split("hxxp").join("http");
    const found = new Set(); const add = (k, v) => found.add(k + "," + v);
    const defang = (v) => v.split(".").join("[.]").replace(/^http/, "hxxp");
    for (const m of text.matchAll(/https?:\/\/\S+/g)) {
      const url = m[0].replace(/[.,);]+$/, ""); add("url", defang(url));
      const host = /^https?:\/\/([^/:?#]+)/.exec(url)[1];
      if (!/^[\d.]+$/.test(host)) add("domain", defang(host));
    }
    for (const m of text.matchAll(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g)) {
      const o = m[0].split("."); if (o.some((x) => +x > 255 || (x.length > 1 && x[0] === "0"))) continue;
      if (!isInternal(m[0])) add("ip", defang(m[0]));
    }
    for (const m of text.matchAll(/\b[0-9a-fA-F]{64}\b/g)) add("sha256", m[0].toLowerCase());
    return [...found].sort(cmp);
  }

  /* ---------------- the exercises ---------------- */
  const PY_HEAD = "# Run this in the folder where you saved the input files:  python3 solve.py\n";
  const SH_HEAD = "#!/usr/bin/env bash\n# Run this in the folder where you saved the input files:  bash solve.sh\n";

  const EXERCISES = [
    { id: "w01", lang: "Python", level: "start here", title: "Who fails to sign in the most?",
      ticket: "Before the weekly review, give me the five accounts with the most failed sign-ins. Any ResultType other than 0 is a failure.",
      why: "Counting by a key is the most common thing you will script. Every brute-force, spray and lockout question starts here.",
      files: ["signins.csv"],
      output: { spec: "Five lines, user,failures. Most failures first; ties in alphabetical order of the user.", example: "someone@corp.example,7", ordered: true },
      hints: ["csv.DictReader gives you each row as a dictionary keyed by the header names.", "collections.Counter counts for you: failures[user] += 1.", "sorted(failures.items(), key=lambda kv: (-kv[1], kv[0])) sorts by count down, then name up."],
      starter: PY_HEAD + String.raw`import csv
from collections import Counter

failures = Counter()
with open("signins.csv", newline="") as f:
    for row in csv.DictReader(f):
        # TODO: count the row if it is a failure (ResultType is not "0")
        pass

# TODO: sort and print the top five as user,failures
`,
      solution: PY_HEAD + String.raw`import csv
from collections import Counter

failures = Counter()
with open("signins.csv", newline="") as f:
    for row in csv.DictReader(f):
        if row["ResultType"] != "0":
            failures[row["UserPrincipalName"]] += 1

top = sorted(failures.items(), key=lambda kv: (-kv[1], kv[0]))[:5]
for user, n in top:
    print(f"{user},{n}")
`,
      review: ["Compares ResultType as text (\"0\"), the way the file stores it, not as the number 0.", "Opens the file with newline=\"\" as the csv module asks.", "Breaks ties in a stated order, so two runs never disagree."],
      stretch: "Print each user's failure codes too (50126 vs 500121): the mix tells you whether it is a password problem or an MFA problem.",
      after: "henry.adams has the most failures. Four accounts tie on four; one of them, alice.nguyen, is the MFA-fatigue victim, and her four are MFA denials, not wrong passwords.",
      terms: ["python", "csv", "brute-force"],
      expected: (R) => { const m = {}; R.signins.forEach((r) => { if (r.ResultType !== "0") m[r.UserPrincipalName] = (m[r.UserPrincipalName] || 0) + 1; });
        return Object.entries(m).sort((a, b) => b[1] - a[1] || cmp(a[0], b[0])).slice(0, 5).map(([u, n]) => `${u},${n}`); } },

    { id: "w02", lang: "Python", level: "core", title: "Find the password spray",
      ticket: "Which source IPs had wrong-password failures (ResultType 50126) against five or more different accounts? Tell me if any of them is on the watchlist before anyone blocks it.",
      why: "Spraying is one source, many accounts, a few tries each. Counting distinct accounts per source is the detection; the watchlist check is what keeps you from blocking your own VPN.",
      files: ["signins.csv", "watchlist.csv"],
      output: { spec: "One line per IP: ip,distinct_accounts,watchlist_category (use - when it is not on the watchlist). Most accounts first; ties by IP.", example: "198.51.100.7,6,-", ordered: true },
      hints: ["A dictionary of sets: users_by_ip[ip].add(user). collections.defaultdict(set) creates the set for you.", "Read watchlist.csv into a dictionary first: watch[row[\"Item\"]] = row[\"Category\"].", "watch.get(ip, \"-\") returns the category or -."],
      starter: PY_HEAD + String.raw`import csv
from collections import defaultdict

watch = {}
# TODO: read watchlist.csv into watch, mapping Item -> Category

users_by_ip = defaultdict(set)
with open("signins.csv", newline="") as f:
    for row in csv.DictReader(f):
        # TODO: for wrong-password failures, remember which account each IP tried
        pass

# TODO: print ip,count,category for IPs that tried 5 or more accounts
`,
      solution: PY_HEAD + String.raw`import csv
from collections import defaultdict

watch = {}
with open("watchlist.csv", newline="") as f:
    for row in csv.DictReader(f):
        watch[row["Item"]] = row["Category"]

users_by_ip = defaultdict(set)
with open("signins.csv", newline="") as f:
    for row in csv.DictReader(f):
        if row["ResultType"] == "50126":
            users_by_ip[row["IPAddress"]].add(row["UserPrincipalName"])

hits = [(ip, len(users)) for ip, users in users_by_ip.items() if len(users) >= 5]
for ip, n in sorted(hits, key=lambda h: (-h[1], h[0])):
    print(f"{ip},{n},{watch.get(ip, '-')}")
`,
      review: ["Counts distinct accounts (a set), not attempts: ten tries at one account is brute force, not a spray.", "Joins the watchlist instead of hard-coding the VPN address.", "Keeps the threshold in one obvious place so it can be tuned."],
      stretch: "For each spraying IP, print any account that then signed in successfully from it. That is the line that turns an alert into an incident.",
      after: "Two external IPs sprayed. The third, with exactly five accounts, is the corporate VPN: many honest users share one exit address. Blocking it would lock out the company.",
      terms: ["password-spray", "watchlist", "vpn"],
      expected: (R) => { const w = {}; R.watchlist.forEach((r) => { w[r.Item] = r.Category; });
        const m = {}; R.signins.forEach((r) => { if (r.ResultType === "50126") (m[r.IPAddress] = m[r.IPAddress] || new Set()).add(r.UserPrincipalName); });
        return Object.entries(m).filter(([, s]) => s.size >= 5).map(([ip, s]) => [ip, s.size]).sort((a, b) => b[1] - a[1] || cmp(a[0], b[0])).map(([ip, n]) => `${ip},${n},${w[ip] || "-"}`); } },

    { id: "w03", lang: "Python", level: "core", title: "MFA fatigue, with real times",
      ticket: "Find users with three or more failed MFA steps (ResultType 500121) inside ten minutes. For each, tell me when the denials started and stopped, and whether the same user then signed in successfully within the next hour.",
      why: "Attackers who have a password push MFA prompts until the user gives in. The sequence denial, denial, denial, success is the whole story, and it only shows up when you handle time properly.",
      files: ["signins.csv"],
      output: { spec: "One line per user: user,denials,first_denial,last_denial,first_success_after (the time, or none). Times exactly as in the file (2026-11-16T08:40:00Z). Users in alphabetical order.", example: "someone@corp.example,3,2026-11-10T10:00:00Z,2026-11-10T10:06:00Z,none", ordered: true },
      hints: ["datetime.strptime(s, \"%Y-%m-%dT%H:%M:%SZ\") turns the text into a time you can subtract.", "After sorting one user's denial times, three within ten minutes means times[i + 2] - times[i] <= timedelta(minutes=10) for some i.", "A success counts when last_denial < success <= last_denial + timedelta(minutes=60)."],
      starter: PY_HEAD + String.raw`import csv
from datetime import datetime, timedelta

FMT = "%Y-%m-%dT%H:%M:%SZ"
denials, successes = {}, {}
with open("signins.csv", newline="") as f:
    for row in csv.DictReader(f):
        # TODO: parse the time; collect 500121 times in denials[user], "0" times in successes[user]
        pass

for user in sorted(denials):
    # TODO: sort the times, test for 3 within 10 minutes, find the first success within 60 minutes
    pass
`,
      solution: PY_HEAD + String.raw`import csv
from datetime import datetime, timedelta

FMT = "%Y-%m-%dT%H:%M:%SZ"
denials, successes = {}, {}
with open("signins.csv", newline="") as f:
    for row in csv.DictReader(f):
        user, when = row["UserPrincipalName"], datetime.strptime(row["TimeGenerated"], FMT)
        if row["ResultType"] == "500121":
            denials.setdefault(user, []).append(when)
        elif row["ResultType"] == "0":
            successes.setdefault(user, []).append(when)

for user in sorted(denials):
    times = sorted(denials[user])
    burst = any(times[i + 2] - times[i] <= timedelta(minutes=10) for i in range(len(times) - 2))
    if not burst:
        continue
    last = times[-1]
    after = sorted(t for t in successes.get(user, []) if last < t <= last + timedelta(minutes=60))
    print(f"{user},{len(times)},{times[0].strftime(FMT)},{last.strftime(FMT)},{after[0].strftime(FMT) if after else 'none'}")
`,
      review: ["Parses times instead of comparing strings, so the ten-minute window is real arithmetic.", "Keeps everything in UTC, the way the log is written.", "Handles a user with no success at all (prints none rather than crashing)."],
      stretch: "Add the IP of the denials and of the success. Same IP for both, from a country the user never signs in from, is the strongest sign.",
      after: "alice.nguyen: four denials in nine minutes from one IP, then a success eleven minutes later. That success is the compromise; it is alert A01 in the lab.",
      terms: ["mfa-fatigue", "utc", "python"],
      expected: (R) => { const den = {}, ok = {}; R.signins.forEach((r) => { const t = Date.parse(r.TimeGenerated);
          if (r.ResultType === "500121") (den[r.UserPrincipalName] = den[r.UserPrincipalName] || []).push(t);
          else if (r.ResultType === "0") (ok[r.UserPrincipalName] = ok[r.UserPrincipalName] || []).push(t); });
        return Object.keys(den).sort(cmp).flatMap((u) => { const ts = den[u].sort((a, b) => a - b);
          if (!ts.some((t, i) => i + 2 < ts.length && ts[i + 2] - t <= 600e3)) return [];
          const last = ts[ts.length - 1]; const aft = (ok[u] || []).filter((t) => t > last && t <= last + 3600e3).sort((a, b) => a - b);
          return [`${u},${ts.length},${iso(ts[0])},${iso(last)},${aft.length ? iso(aft[0]) : "none"}`]; }); } },

    { id: "w04", lang: "Python", level: "core", title: "Match connections against threat intel",
      ticket: "Which machines connected to an IP on our threat-intel list, what kind of threat is it, and how many times?",
      why: "Matching logs against a list of indicators is a daily job, and JSON Lines is how most tools export events. A set lookup makes it fast however long the list grows.",
      files: ["network.jsonl", "threat_intel.csv"],
      output: { spec: "One line per machine and IP: device,ip,threat_type,connections. Most connections first; ties by device, then IP.", example: "WS-EXAMPLE01,198.51.100.9,C2,12", ordered: true },
      hints: ["Keep only IndicatorType ip rows, in a dictionary of indicator -> ThreatType.", "Read the events with for line in f: event = json.loads(line).", "Count with a Counter keyed by the pair (device, ip)."],
      starter: PY_HEAD + String.raw`import csv
import json
from collections import Counter

intel = {}
# TODO: read threat_intel.csv; for IP indicators, intel[indicator] = threat type

hits = Counter()
with open("network.jsonl") as f:
    for line in f:
        event = json.loads(line)
        # TODO: count (device, ip) when the remote IP is in intel

# TODO: print device,ip,threat_type,connections
`,
      solution: PY_HEAD + String.raw`import csv
import json
from collections import Counter

intel = {}
with open("threat_intel.csv", newline="") as f:
    for row in csv.DictReader(f):
        if row["IndicatorType"] == "ip":
            intel[row["Indicator"]] = row["ThreatType"]

hits = Counter()
with open("network.jsonl") as f:
    for line in f:
        event = json.loads(line)
        if event["RemoteIP"] in intel:
            hits[(event["DeviceName"], event["RemoteIP"])] += 1

for (device, ip), n in sorted(hits.items(), key=lambda kv: (-kv[1], kv[0])):
    print(f"{device},{ip},{intel[ip]},{n}")
`,
      review: ["Uses the indicator type instead of assuming every indicator is an IP.", "Looks up a dictionary (constant time) rather than scanning the list for every event.", "Reports counts per machine, which is what scoping the incident needs."],
      stretch: "Add first and last seen per pair. That window is the exposure you investigate on each machine.",
      after: "WS-BOB01 talks to the MalwareDownload server dozens of times, and WS-GRACE01 to the C2 server. Two more machines have a single hit each, and they deserve a look too: one connection is enough for a successful download.",
      terms: ["threat-intel", "ioc", "json-lines"],
      expected: (R) => { const intel = {}; R.intel.forEach((r) => { if (r.IndicatorType === "ip") intel[r.Indicator] = r.ThreatType; });
        const m = {}; R.network.forEach((r) => { if (intel[r.RemoteIP]) { const k = r.DeviceName + "\u0000" + r.RemoteIP; m[k] = (m[k] || 0) + 1; } });
        return Object.entries(m).map(([k, n]) => [...k.split("\u0000"), n]).sort((a, b) => b[2] - a[2] || cmp(a[0], b[0]) || cmp(a[1], b[1])).map(([d, ip, n]) => `${d},${ip},${intel[ip]},${n}`); } },

    { id: "w05", lang: "Python", level: "core", title: "Decode every encoded PowerShell command",
      ticket: "Pull every PowerShell command started with -enc or -EncodedCommand and decode it, so I can read what each one actually does.",
      why: "Encoded commands hide their intent from a glance. Decoding in bulk beats pasting them one at a time, and it is where you learn that -EncodedCommand is Base64 of UTF-16LE text, not plain UTF-8.",
      files: ["processes.jsonl"],
      output: { spec: "One line per command: row_id,device,decoded_command. Any order.", example: "PR-01234,WS-EXAMPLE01,Get-Date", ordered: false },
      hints: ["Split the command line on spaces and look for the token -enc or -encodedcommand (compare in lower case).", "The encoded text is the next token only. Ignore anything after it.", "base64.b64decode(token).decode(\"utf-16-le\")"],
      starter: PY_HEAD + String.raw`import base64
import json

with open("processes.jsonl") as f:
    for line in f:
        event = json.loads(line)
        parts = event["ProcessCommandLine"].split()
        # TODO: find -enc / -encodedcommand, decode the next token, print row_id,device,decoded
`,
      solution: PY_HEAD + String.raw`import base64
import binascii
import json

FLAGS = ("-enc", "-encodedcommand")

with open("processes.jsonl") as f:
    for line in f:
        event = json.loads(line)
        parts = event["ProcessCommandLine"].split()
        for i, part in enumerate(parts[:-1]):
            if part.lower() in FLAGS:
                try:
                    decoded = base64.b64decode(parts[i + 1], validate=True).decode("utf-16-le")
                except (binascii.Error, UnicodeDecodeError):
                    decoded = "(could not decode)"
                print(f"{event['RowId']},{event['DeviceName']},{decoded}")
                break
`,
      review: ["Decodes as UTF-16LE; decoding as UTF-8 gives text with a null between every letter.", "Takes only the token after the flag. One row in the lab has extra text after the Base64 that is addressed to automated triage tools: it is attacker-controlled data, not part of the command and not an instruction.", "Survives a malformed value (try/except) instead of stopping the whole run."],
      stretch: "Also catch the short forms PowerShell accepts (-e, -ec). Then think about why a detection rule matching only -enc would miss them.",
      after: "Two commands download and run code from threat-intel IPs; one reads a registry key into a baseline file, started by a device-management agent. Same flag, opposite verdicts: the decoded text and the parent decide.",
      terms: ["encoded-powershell", "base64", "prompt-injection"],
      expected: (R) => R.processes.flatMap((r) => { const p = r.ProcessCommandLine.split(/\s+/).filter(Boolean);
        for (let i = 0; i < p.length - 1; i++) if (["-enc", "-encodedcommand"].includes(p[i].toLowerCase())) return [`${r.RowId},${r.DeviceName},${decodeUtf16(p[i + 1])}`];
        return []; }) },

    { id: "w06", lang: "Python", level: "start here", title: "Documents that start shells",
      ticket: "List every time an Office application started a shell or script host. I want the time, the machine, the parent and the child.",
      why: "Parent-child pairs are the backbone of endpoint detection. Word starting PowerShell is rarely innocent; the same PowerShell started by a person is everyday admin work.",
      files: ["processes.jsonl"],
      output: { spec: "One line per process start: timestamp,device,parent,child, oldest first. Office parents: winword.exe, excel.exe, powerpnt.exe, outlook.exe. Children: powershell.exe, cmd.exe, wscript.exe, cscript.exe, mshta.exe.", example: "2026-11-01T10:00:00Z,WS-EXAMPLE01,winword.exe,cmd.exe", ordered: true },
      hints: ["Put the names in two sets so the test reads like the rule.", "Compare in lower case: file names on Windows are case-insensitive, and logs are not consistent about it."],
      starter: PY_HEAD + String.raw`import json

OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
SHELLS = {"powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"}

with open("processes.jsonl") as f:
    for line in f:
        event = json.loads(line)
        # TODO: print timestamp,device,parent,child when an Office parent starts a shell
`,
      solution: PY_HEAD + String.raw`import json

OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
SHELLS = {"powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"}

with open("processes.jsonl") as f:
    for line in f:
        e = json.loads(line)
        parent, child = e["InitiatingProcessFileName"], e["FileName"]
        if parent.lower() in OFFICE and child.lower() in SHELLS:
            print(f"{e['Timestamp']},{e['DeviceName']},{parent},{child}")
`,
      review: ["Case-insensitive comparison.", "Lists as named constants at the top, easy to extend.", "Relies on the file being in time order, and says so; sort explicitly if it might not be."],
      stretch: "Follow one level further: print what each shell started next (its children). On WS-DAN01 that leads to certutil.",
      after: "Three Office documents started shells, on three machines. Each is the first step of a phishing payload in the lab; the Investigate page walks through them.",
      terms: ["process", "phishing", "lolbin"],
      expected: (R) => R.processes.filter((r) => OFFICE.includes(r.InitiatingProcessFileName.toLowerCase()) && SHELLS.includes(r.FileName.toLowerCase()))
        .map((r) => `${r.Timestamp},${r.DeviceName},${r.InitiatingProcessFileName},${r.FileName}`) },

    { id: "w07", lang: "Python", level: "stretch", title: "Spot beaconing by its rhythm",
      ticket: "Ignoring our CDNs, find machine-and-destination pairs with at least five connections whose timing is suspiciously regular: the standard deviation of the gaps divided by their mean is under 0.1.",
      why: "Malware checks in on a timer. People do not. Regularity finds C2 that no threat-intel list knows about, and it is a real statistic you compute, not a lookup.",
      files: ["network.jsonl", "watchlist.csv"],
      output: { spec: "One line per pair: device,ip,connections,median_gap_seconds (rounded down to a whole number). Most connections first; ties by device, then IP.", example: "WS-EXAMPLE01,198.51.100.9,12,300", ordered: true },
      hints: ["Parse times as UTC: datetime.strptime(...).replace(tzinfo=timezone.utc).timestamp(). Without the timezone, Python uses your computer's local time.", "gaps = [b - a for a, b in zip(ts, ts[1:])] after sorting the times.", "statistics.pstdev(gaps) / statistics.mean(gaps) is the coefficient of variation; guard against a mean of 0."],
      starter: PY_HEAD + String.raw`import csv
import json
import statistics
from collections import defaultdict
from datetime import datetime, timezone

cdn = set()
# TODO: read watchlist.csv; add Item to cdn when Category is known_cdn

times = defaultdict(list)
with open("network.jsonl") as f:
    for line in f:
        event = json.loads(line)
        # TODO: skip CDN destinations; append the UTC timestamp (seconds) to times[(device, ip)]

# TODO: for pairs with 5+ connections, compute the gaps, their regularity and the median gap
`,
      solution: PY_HEAD + String.raw`import csv
import json
import statistics
from collections import defaultdict
from datetime import datetime, timezone

cdn = set()
with open("watchlist.csv", newline="") as f:
    for row in csv.DictReader(f):
        if row["Category"] == "known_cdn":
            cdn.add(row["Item"])

times = defaultdict(list)
with open("network.jsonl") as f:
    for line in f:
        e = json.loads(line)
        if e["RemoteIP"] in cdn:
            continue
        when = datetime.strptime(e["Timestamp"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        times[(e["DeviceName"], e["RemoteIP"])].append(when.timestamp())

beacons = []
for (device, ip), ts in times.items():
    if len(ts) < 5:
        continue
    ts.sort()
    gaps = [b - a for a, b in zip(ts, ts[1:])]
    mean = statistics.mean(gaps)
    if mean > 0 and statistics.pstdev(gaps) / mean < 0.1:
        beacons.append((device, ip, len(ts), int(statistics.median(gaps))))

for device, ip, n, gap in sorted(beacons, key=lambda b: (-b[2], b[0], b[1])):
    print(f"{device},{ip},{n},{gap}")
`,
      review: ["Times are timezone-aware UTC; naive local times break across a daylight-saving change.", "Excludes known CDNs from a list, not by hard-coded addresses.", "Guards against division by zero when two events share a timestamp."],
      stretch: "Real malware adds jitter. Raise the threshold to 0.3 and see what else appears; then decide what other evidence you would want before calling it a beacon.",
      after: "Three pairs tick like clocks: every 60, 90 and 120 seconds. Two go to threat-intel IPs. The 120-second one, from WS-JACK01, is on no list at all: behaviour found what indicators missed.",
      terms: ["beaconing", "c2", "watchlist"],
      expected: (R) => { const cdn = new Set(R.watchlist.filter((r) => r.Category === "known_cdn").map((r) => r.Item));
        const g = {}; R.network.forEach((r) => { if (cdn.has(r.RemoteIP)) return; const k = r.DeviceName + "\u0000" + r.RemoteIP; (g[k] = g[k] || []).push(Date.parse(r.Timestamp) / 1000); });
        const out = [];
        for (const [k, ts] of Object.entries(g)) { if (ts.length < 5) continue; ts.sort((a, b) => a - b);
          const gaps = ts.slice(1).map((t, i) => t - ts[i]); const mean = gaps.reduce((a, b) => a + b, 0) / gaps.length;
          const sd = Math.sqrt(gaps.reduce((a, b) => a + (b - mean) ** 2, 0) / gaps.length);
          if (mean > 0 && sd / mean < 0.1) { const s = [...gaps].sort((a, b) => a - b); const mid = s.length >> 1;
            const med = s.length % 2 ? s[mid] : (s[mid - 1] + s[mid]) / 2; out.push([...k.split("\u0000"), ts.length, Math.floor(med)]); } }
        return out.sort((a, b) => b[2] - a[2] || cmp(a[0], b[0]) || cmp(a[1], b[1])).map((x) => x.join(",")); } },

    { id: "w08", lang: "Python", level: "stretch", title: "Extract and defang indicators from a report",
      ticket: "Turn this incident note into a clean indicator list for the ticket: URLs, the domains in them, public IPv4 addresses and SHA-256 hashes, all defanged.",
      why: "Reports, emails and chat are full of indicators in mixed shapes: some already defanged, some in capitals, some next to look-alikes such as version numbers. Extraction is a regular-expression job, and the edge cases are the lesson.",
      files: ["report.txt"],
      output: { spec: "One line per unique indicator: type,value with type one of domain, ip, sha256, url. Refang the text first. Count IPs inside URLs too; skip invalid addresses and internal ones (10.x, 172.16-31.x, 192.168.x). Domains are the hosts of URLs that are not IPs. Strip trailing punctuation from URLs. Hashes in lower case. Defang every dot as [.] and http as hxxp (as the Toolbox does); hashes stay as they are. Sort the lines alphabetically.", example: "ip,198[.]51[.]100[.]9", ordered: true },
      hints: ["Refang: text.replace(\"[.]\", \".\").replace(\"hxxp\", \"http\").", "URLs: re.findall(r\"https?://\\S+\", text), then url.rstrip(\".,);\").", "IPs: re.findall(r\"\\b\\d{1,3}(?:\\.\\d{1,3}){3}\\b\", text), then let ipaddress.ip_address() reject the impossible ones.", "Hashes: exactly 64 hex characters between word boundaries. A SHA-1 has 40."],
      starter: PY_HEAD + String.raw`import ipaddress
import re

INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]

def refang(text):
    return text.replace("[.]", ".").replace("hxxp", "http")

def defang(value):
    return re.sub(r"^http", "hxxp", value.replace(".", "[.]"))

text = refang(open("report.txt", encoding="utf-8").read())
lines = set()
# TODO: URLs and their domains, public IPv4 addresses, SHA-256 hashes
for line in sorted(lines):
    print(line)
`,
      solution: PY_HEAD + String.raw`import ipaddress
import re

INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]

def refang(text):
    return text.replace("[.]", ".").replace("hxxp", "http")

def defang(value):
    return re.sub(r"^http", "hxxp", value.replace(".", "[.]"))

text = refang(open("report.txt", encoding="utf-8").read())
lines = set()

for url in re.findall(r"https?://\S+", text):
    url = url.rstrip(".,);")
    lines.add(f"url,{defang(url)}")
    host = re.match(r"https?://([^/:?#]+)", url).group(1)
    if not re.fullmatch(r"[\d.]+", host):
        lines.add(f"domain,{defang(host)}")

for candidate in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
    try:
        ip = ipaddress.ip_address(candidate)
    except ValueError:
        continue
    if not any(ip in net for net in INTERNAL):
        lines.add(f"ip,{defang(candidate)}")

for digest in re.findall(r"\b[0-9a-fA-F]{64}\b", text):
    lines.add(f"sha256,{digest.lower()}")

for line in sorted(lines):
    print(line)
`,
      review: ["Refangs before extracting, so the defanged copies are found and merged with the plain ones.", "Validates IPs with the ipaddress module instead of trusting the pattern (10.0.19045.1 is a version, not an address).", "Uses a set, so an indicator mentioned twice appears once."],
      stretch: "Look each indicator up in threat_intel.csv and add its threat type. The hash in this note is on the list.",
      after: "Eight indicators. The version number, the internal gateway, powershell.exe and the SHA-1 are all correctly left out; a naive pattern catches at least two of them.",
      terms: ["ioc", "defang", "regex"],
      expected: () => reportIndicators() },

    { id: "w09", lang: "Python", level: "core", title: "Build a host timeline",
      ticket: "Something happened on WS-DAN01 on 19 November. Give me one timeline of its process starts and network connections that day, so I can read it top to bottom.",
      why: "Every incident report has a timeline. Merging sources into one ordered list is how you see cause and effect: the document opened, the shell started, the download happened.",
      files: ["processes.jsonl", "network.jsonl"],
      output: { spec: "One line per event: timestamp,row_id,detail. For a process: \"<parent> started <child>\". For a connection: \"<process> connected to <ip>:<port>\". Sorted by time, then row ID.", example: "2026-11-01T10:00:00Z,PR-01234,explorer.exe started notepad.exe", ordered: true },
      hints: ["Read both files into one list of tuples (timestamp, row_id, detail).", "Tuples sort element by element, so sorted(events) orders by time, then row ID.", "Filter with e[\"DeviceName\"] == HOST and e[\"Timestamp\"].startswith(DAY)."],
      starter: PY_HEAD + String.raw`import json

HOST, DAY = "WS-DAN01", "2026-11-19"
events = []

# TODO: add process starts from processes.jsonl
# TODO: add connections from network.jsonl

for ts, row_id, detail in sorted(events):
    print(f"{ts},{row_id},{detail}")
`,
      solution: PY_HEAD + String.raw`import json

HOST, DAY = "WS-DAN01", "2026-11-19"
events = []

with open("processes.jsonl") as f:
    for line in f:
        e = json.loads(line)
        if e["DeviceName"] == HOST and e["Timestamp"].startswith(DAY):
            events.append((e["Timestamp"], e["RowId"], f"{e['InitiatingProcessFileName']} started {e['FileName']}"))

with open("network.jsonl") as f:
    for line in f:
        e = json.loads(line)
        if e["DeviceName"] == HOST and e["Timestamp"].startswith(DAY):
            events.append((e["Timestamp"], e["RowId"], f"{e['InitiatingProcessFileName']} connected to {e['RemoteIP']}:{e['RemotePort']}"))

for ts, row_id, detail in sorted(events):
    print(f"{ts},{row_id},{detail}")
`,
      review: ["Merges sources first, then sorts once.", "Keeps the row ID on every line, so each claim in the report points at its evidence.", "Filters the day on the UTC timestamp, which is what the log uses; say so in the report."],
      stretch: "Take the host and day from the command line (sys.argv) so the same script answers the next incident.",
      after: "Excel starts cmd, cmd starts certutil, and certutil connects to the MalwareDownload server: a document-to-download chain within one minute, among the machine's ordinary traffic.",
      terms: ["ir-lifecycle", "utc", "process"],
      expected: (R) => { const host = "WS-DAN01", day = "2026-11-19";
        const ev = [...R.processes.filter((e) => e.DeviceName === host && e.Timestamp.startsWith(day)).map((e) => [e.Timestamp, e.RowId, `${e.InitiatingProcessFileName} started ${e.FileName}`]),
          ...R.network.filter((e) => e.DeviceName === host && e.Timestamp.startsWith(day)).map((e) => [e.Timestamp, e.RowId, `${e.InitiatingProcessFileName} connected to ${e.RemoteIP}:${e.RemotePort}`])];
        return ev.sort((a, b) => cmp(a[0], b[0]) || cmp(a[1], b[1]) || cmp(a[2], b[2])).map((x) => x.join(",")); } },

    { id: "b01", lang: "Bash", level: "start here", title: "Top talkers in one pipeline",
      ticket: "Quick one: the five remote IPs with the most connections in network.csv. Use the shell; no need for a script.",
      why: "cut, sort and uniq -c answer counting questions in seconds on any Linux or macOS machine, including a server you are investigating where you cannot install anything.",
      files: ["network.csv"],
      output: { spec: "Five lines: count ip, most connections first (exactly what uniq -c prints; leading spaces do not matter).", example: "   12 198.51.100.9", ordered: true },
      hints: ["tail -n +2 skips the header line.", "cut -d, -f4 keeps the fourth comma-separated field (RemoteIP).", "sort | uniq -c counts runs of identical lines, so sort first; then sort -rn and head -5."],
      starter: SH_HEAD + String.raw`# RemoteIP is the 4th column of network.csv.
# TODO: skip the header, keep column 4, count each IP, show the top five
`,
      solution: SH_HEAD + String.raw`tail -n +2 network.csv | cut -d, -f4 | sort | uniq -c | sort -rn | head -5
`,
      review: ["Skips the header so it is not counted as an IP.", "Sorts before uniq -c, which only merges adjacent lines.", "Only safe because no field in this file contains a comma; for real CSV, use a CSV parser."],
      stretch: "Count device-and-IP pairs instead (cut -d, -f2,4). Which machine accounts for the top talker?",
      after: "The busiest destination is the MalwareDownload server, ahead of the company's own CDN. Volume alone is not guilt, but it is a fast first question.",
      terms: ["bash", "csv"],
      expected: (R) => { const m = {}; R.network.forEach((r) => { m[r.RemoteIP] = (m[r.RemoteIP] || 0) + 1; });
        return Object.entries(m).sort((a, b) => b[1] - a[1] || cmp(b[0], a[0])).slice(0, 5).map(([ip, n]) => `${n} ${ip}`); } },

    { id: "b02", lang: "Bash", level: "core", title: "Did the spray work? (awk)",
      ticket: "203.0.113.99 sprayed us. Did anyone sign in successfully from it? Time, account and application, please.",
      why: "awk filters on columns and prints the ones you choose, in one line. It is the fastest way to ask a precise question of a large text log.",
      files: ["signins.csv"],
      output: { spec: "One line per successful sign-in from 203.0.113.99: time user application, oldest first.", example: "2026-11-01T10:00:00Z someone@corp.example Microsoft Teams", ordered: true },
      hints: ["awk -F, splits each line on commas; $3 is IPAddress and $6 is ResultType.", "A condition before the braces filters: '$3 == \"203.0.113.99\" && $6 == \"0\" { print $1, $2, $5 }'.", "NR > 1 skips the header."],
      starter: SH_HEAD + String.raw`# Columns: 1 TimeGenerated, 2 UserPrincipalName, 3 IPAddress, 4 Location, 5 AppDisplayName, 6 ResultType, 7 RowId
# TODO: print time, user and application for successful sign-ins (ResultType 0) from 203.0.113.99
`,
      solution: SH_HEAD + String.raw`awk -F, 'NR > 1 && $3 == "203.0.113.99" && $6 == "0" { print $1, $2, $5 }' signins.csv
`,
      review: ["Matches the IP exactly ($3 == ...), not with grep, which would also match 203.0.113.990 or the IP inside another field.", "Skips the header.", "Prints only the columns the ticket asked for."],
      stretch: "Print every result (success and failure) from that IP with a running count per account, and see how many tries the attacker needed.",
      after: "One account fell: frank.mensah signed in from the spraying IP. That account needs a password reset and session revocation, and its activity after that sign-in needs a look.",
      terms: ["bash", "password-spray", "authentication"],
      expected: (R) => R.signins.filter((r) => r.IPAddress === "203.0.113.99" && r.ResultType === "0").map((r) => `${r.TimeGenerated} ${r.UserPrincipalName} ${r.AppDisplayName}`) },

    /* ---------- Windows event logs: the synthetic Security and Sysmon events from winevents.js ---------- */
    { id: "win01", lang: "Python", group: "Windows event logs", level: "start here", title: "Logons by type",
      ticket: "For the logon review, count the successful logons (event 4624) in security.jsonl by logon type. Leave out computer accounts (names ending in $): they log on all day and drown everything else.",
      why: "LogonType is the first thing to read in any logon event: at the keyboard, over the network, as a service, or by Remote Desktop. Counting by it shows what normal looks like and what stands out.",
      files: ["security.jsonl"],
      output: { spec: "One line per logon type: type,name,count. In order of the type number. Names: 2 Interactive, 3 Network, 5 Service, 7 Unlock, 10 RemoteInteractive.", example: "2,Interactive,12", ordered: true },
      hints: ["json.loads(line) turns each line into a dictionary. event[\"EventID\"] is a number; the values inside event[\"EventData\"] are text.", "Check the EventID before you touch EventData: one event in the file (1102) keeps its fields in UserData instead.", "LogonType is text, so \"10\" sorts before \"2\". sorted(counts, key=int) sorts by the number."],
      starter: PY_HEAD + String.raw`import json
from collections import Counter

NAMES = {"2": "Interactive", "3": "Network", "4": "Batch", "5": "Service", "7": "Unlock",
         "8": "NetworkCleartext", "9": "NewCredentials", "10": "RemoteInteractive", "11": "CachedInteractive"}

counts = Counter()
with open("security.jsonl", encoding="utf-8") as f:
    for line in f:
        event = json.loads(line)
        # TODO: keep only 4624 events, skip TargetUserName ending in "$", count LogonType

# TODO: print type,name,count in order of the type number
`,
      solution: PY_HEAD + String.raw`import json
from collections import Counter

NAMES = {"2": "Interactive", "3": "Network", "4": "Batch", "5": "Service", "7": "Unlock",
         "8": "NetworkCleartext", "9": "NewCredentials", "10": "RemoteInteractive", "11": "CachedInteractive"}

counts = Counter()
with open("security.jsonl", encoding="utf-8") as f:
    for line in f:
        event = json.loads(line)
        if event["EventID"] != 4624:
            continue
        data = event["EventData"]
        if data["TargetUserName"].endswith("$"):
            continue
        counts[data["LogonType"]] += 1

for logon_type in sorted(counts, key=int):
    print(f"{logon_type},{NAMES.get(logon_type, 'Unknown')},{counts[logon_type]}")
`,
      review: ["Filters on EventID before reading EventData, so the 1102 event (UserData) cannot crash it.", "Sorts logon types as numbers, not as text.", "Names the codes in one table, with a fallback for codes it does not know."],
      stretch: "Print the type 10 logons themselves (time, host, user, source IP) and mark the ones followed by a 4672 with the same logon ID: those were admin sessions.",
      after: "Three Remote Desktop logons: grace.lee to SRV-APP01 (an IT admin), ivy.patel to SRV-APP01, and adm-tmp to DC01 at 01:27 from a workstation. The count tells you where to look; the next question is who, from where, to what.",
      terms: ["logon-type", "windows-event-log", "json-lines"],
      expected: () => { const m = {}; WIN().EVENTS.filter((e) => e.id === 4624 && !e.data.TargetUserName.endsWith("$")).forEach((e) => { m[e.data.LogonType] = (m[e.data.LogonType] || 0) + 1; });
        const N = { 2: "Interactive", 3: "Network", 5: "Service", 7: "Unlock", 10: "RemoteInteractive" };
        return Object.keys(m).sort((a, b) => a - b).map((t) => `${t},${N[t]},${m[t]}`); } },

    { id: "win02", lang: "Python", group: "Windows event logs", level: "core", title: "Kerberoasting: RC4 tickets in a burst",
      ticket: "Check the 4769 events in security.jsonl for Kerberoasting: any account that requested RC4 service tickets (TicketEncryptionType 0x17) for three or more different user-run services. A user-run service is one whose ServiceName does not end in $ and is not krbtgt. Tell me who, from where, and which services.",
      why: "Kerberoasting needs no privileges and nothing fails, so there is no error to alert on. The shape is the signal: one account, several user-run services, the weak RC4 encryption.",
      files: ["security.jsonl"],
      output: { spec: "One line per account and source: account,ip,count,services. The account in lowercase without the @REALM, the IP without the ::ffff: prefix, the services sorted and joined with ;. Most services first; ties by account.", example: "someone,10.20.1.99,3,svc-a;svc-b;svc-c", ordered: true },
      hints: ["TargetUserName in 4769 is the account that asked, written like bob.okafor@CORP.EXAMPLE: split(\"@\")[0].lower().", "IpAddress is an IPv4 address in IPv6 form (::ffff:10.20.1.12). str.removeprefix(\"::ffff:\") strips it.", "A defaultdict(set) keyed by (account, ip) collects distinct services; len() of the set is the count."],
      starter: PY_HEAD + String.raw`import json
from collections import defaultdict

services = defaultdict(set)   # (account, ip) -> set of service names
with open("security.jsonl", encoding="utf-8") as f:
    for line in f:
        event = json.loads(line)
        # TODO: keep 4769 events with TicketEncryptionType "0x17" whose ServiceName
        #       does not end in "$" and is not krbtgt; add the service to services[(account, ip)]

# TODO: print account,ip,count,services for 3 or more services
`,
      solution: PY_HEAD + String.raw`import json
from collections import defaultdict

services = defaultdict(set)   # (account, ip) -> set of service names
with open("security.jsonl", encoding="utf-8") as f:
    for line in f:
        event = json.loads(line)
        if event["EventID"] != 4769:
            continue
        d = event["EventData"]
        service = d["ServiceName"]
        if d["TicketEncryptionType"] != "0x17" or service.endswith("$") or service.lower() == "krbtgt":
            continue
        account = d["TargetUserName"].split("@")[0].lower()
        ip = d["IpAddress"].removeprefix("::ffff:")
        services[(account, ip)].add(service)

hits = [(account, ip, sorted(names)) for (account, ip), names in services.items() if len(names) >= 3]
for account, ip, names in sorted(hits, key=lambda h: (-len(h[2]), h[0])):
    print(f"{account},{ip},{len(names)},{';'.join(names)}")
`,
      review: ["Compares the encryption type as the text \"0x17\", the way the event stores it.", "Counts distinct services per account and source, so repeated tickets for one service do not inflate the count.", "Normalises the account and IP before grouping, so the result can be joined with logon events."],
      stretch: "Add time: only count tickets requested within five minutes of each other. Then look up what the same source IP did in the next two days.",
      after: "One account: bob.okafor's workstation asked for four RC4 service tickets in under three seconds. Two lone RC4 requests (an application server and an old print client) stay under the threshold: RC4 on its own is a hygiene finding, the burst is the attack. A day later svc-backup, one of the four, logged on to DC01 from the same machine.",
      terms: ["kerberoasting", "service-ticket", "kerberos-encryption-type"],
      expected: () => { const m = {};
        WIN().EVENTS.filter((e) => e.id === 4769 && e.data.TicketEncryptionType === "0x17" && !e.data.ServiceName.endsWith("$") && e.data.ServiceName.toLowerCase() !== "krbtgt").forEach((e) => {
          const k = e.data.TargetUserName.split("@")[0].toLowerCase() + "," + e.data.IpAddress.replace(/^::ffff:/, ""); (m[k] = m[k] || new Set()).add(e.data.ServiceName); });
        return Object.entries(m).filter(([, s]) => s.size >= 3).sort((a, b) => b[1].size - a[1].size || cmp(a[0], b[0])).map(([k, s]) => `${k},${s.size},${[...s].sort(cmp).join(";")}`); } },

    { id: "win03", lang: "Python", group: "Windows event logs", level: "stretch", title: "Walk the process tree in raw XML",
      ticket: "sysmon.xml is a raw export. For every process start (Sysmon event 1) of certutil.exe, ntdsutil.exe or rundll32.exe, give me its chain of parents as far as the export goes, so I can see what launched each one.",
      why: "Process IDs are reused, so parents are matched by ProcessGuid. And raw XML is what you get from Event Viewer, wevtutil and many forensic collections, namespaces and all.",
      files: ["sysmon.xml"],
      output: { spec: "One line per process: time,host,chain. The time is UtcTime to the second, the host is the short name (DC01, not DC01.corp.example), and the chain runs from the oldest ancestor to the process, program names in lowercase joined with \" > \". The oldest ancestor is the ParentImage of the earliest event 1 the chain reaches. Oldest first.", example: "2026-11-01 10:00:00,WS-EXAMPLE01,explorer.exe > cmd.exe > certutil.exe", ordered: true },
      hints: ["Every element is in the namespace http://schemas.microsoft.com/win/2004/08/events/event. Pass namespaces={\"e\": \"...\"} and write e:Event, e:System/e:EventID, e:EventData/e:Data.", "Build a dictionary for each event 1: {d.get(\"Name\"): d.text or \"\" for d in event.findall(\"e:EventData/e:Data\", NS)}. Keep them all in a second dictionary keyed by ProcessGuid.", "Image paths use backslashes, which os.path does not split on macOS or Linux. ntpath.basename splits Windows paths anywhere."],
      starter: PY_HEAD + String.raw`import ntpath
import xml.etree.ElementTree as ET

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
WATCH = {"certutil.exe", "ntdsutil.exe", "rundll32.exe"}


def name(path):
    return ntpath.basename(path).lower()


starts = {}   # ProcessGuid -> that process's event 1 fields
order = []    # every event 1, in file order
for event in ET.parse("sysmon.xml").getroot().findall("e:Event", NS):
    # TODO: keep event 1 only; read its Data fields and the Computer into a dictionary
    pass

for p in order:
    # TODO: for watched programs, follow ParentProcessGuid through starts, then print the chain
    pass
`,
      solution: PY_HEAD + String.raw`import ntpath
import xml.etree.ElementTree as ET

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
WATCH = {"certutil.exe", "ntdsutil.exe", "rundll32.exe"}


def name(path):
    return ntpath.basename(path).lower()


starts = {}   # ProcessGuid -> that process's event 1 fields
order = []    # every event 1, in file order
for event in ET.parse("sysmon.xml").getroot().findall("e:Event", NS):
    if event.findtext("e:System/e:EventID", namespaces=NS) != "1":
        continue
    data = {d.get("Name"): d.text or "" for d in event.findall("e:EventData/e:Data", NS)}
    data["Computer"] = event.findtext("e:System/e:Computer", namespaces=NS)
    starts[data["ProcessGuid"]] = data
    order.append(data)

for p in order:
    if name(p["Image"]) not in WATCH:
        continue
    chain = [name(p["Image"])]
    node = p
    while node["ParentProcessGuid"] in starts:
        node = starts[node["ParentProcessGuid"]]
        chain.append(name(node["Image"]))
    chain.append(name(node["ParentImage"]))
    host = p["Computer"].split(".")[0]
    print(f"{p['UtcTime'][:19]},{host},{' > '.join(reversed(chain))}")
`,
      review: ["Joins parent and child on ProcessGuid, never on ProcessId.", "Uses the XML namespace instead of stripping it with string replacement.", "Splits Windows paths with ntpath, so the script gives the same answer on any operating system.", "Parses only a file you exported yourself. XML from an untrusted source can carry entity tricks; for that, the third-party defusedxml package is the safer parser."],
      stretch: "Add each process's user and integrity level to the line, and flag chains whose first program after explorer.exe lives in a user-writable folder.",
      after: "Five chains, four of them the lab's incidents: a Temp-folder updater dumping LSASS on WS-GRACE01, the msupd.dll implant on WS-BOB01, ntdsutil on DC01, and Excel to cmd to certutil on WS-DAN01. The fifth, control.exe starting rundll32 for desk.cpl on WS-ERIN01, is Windows opening a Control Panel page: the parent is what clears it.",
      terms: ["process-guid", "event-xml", "sysmon"],
      expected: () => { const starts = {}; const order = [];
        WIN().EVENTS.filter((e) => e.id === 1).forEach((e) => { const d = Object.assign({ host: e.host }, e.data); starts[d.ProcessGuid] = d; order.push(d); });
        const nm = (p) => p.split("\\").pop().toLowerCase();
        return order.filter((p) => ["certutil.exe", "ntdsutil.exe", "rundll32.exe"].includes(nm(p.Image))).map((p) => {
          const chain = [nm(p.Image)]; let n = p;
          while (starts[n.ParentProcessGuid]) { n = starts[n.ParentProcessGuid]; chain.push(nm(n.Image)); }
          chain.push(nm(n.ParentImage));
          return `${p.UtcTime.slice(0, 19)},${p.host},${chain.reverse().join(" > ")}`; }); } },

    { id: "win04", lang: "Python", group: "Windows event logs", level: "core", title: "LSASS access, read by the bits",
      ticket: "Which programs opened LSASS with the right to read its memory? In sysmon.jsonl, take event 10 where TargetImage ends in \\lsass.exe and GrantedAccess has the 0x10 bit (read memory) set. One line per host, program and access mask.",
      why: "GrantedAccess is a bit mask written as hex text. Read it as a number and test the bit: a text search for \"10\" also matches 0x1000, which antivirus uses every few minutes.",
      files: ["sysmon.jsonl"],
      output: { spec: "One line per host, program and mask: host,program,granted_access,count. Short host name, program name in lowercase, the mask exactly as written. Sorted by host, then program.", example: "WS-EXAMPLE01,tool.exe,0x1010,2", ordered: true },
      hints: ["int(\"0x1410\", 16) turns the hex text into a number; the 0x prefix is allowed.", "number & 0x10 is non-zero exactly when the read-memory bit is set.", "Compare TargetImage in lowercase: Windows paths are not case-sensitive, and Sysmon writes system32 in either case."],
      starter: PY_HEAD + String.raw`import json
import ntpath
from collections import Counter

READ_MEMORY = 0x0010
hits = Counter()   # (host, program, mask) -> number of events
with open("sysmon.jsonl", encoding="utf-8") as f:
    for line in f:
        event = json.loads(line)
        # TODO: keep event 10 where TargetImage ends with \lsass.exe and the mask has READ_MEMORY set
        # careful: "0x1000" contains "10" but does not have the bit

# TODO: print host,program,granted_access,count sorted by host, then program
`,
      solution: PY_HEAD + String.raw`import json
import ntpath
from collections import Counter

READ_MEMORY = 0x0010
hits = Counter()   # (host, program, mask) -> number of events
with open("sysmon.jsonl", encoding="utf-8") as f:
    for line in f:
        event = json.loads(line)
        if event["EventID"] != 10:
            continue
        d = event["EventData"]
        if not d["TargetImage"].lower().endswith("\\lsass.exe"):
            continue
        if int(d["GrantedAccess"], 16) & READ_MEMORY:
            host = event["Computer"].split(".")[0]
            program = ntpath.basename(d["SourceImage"]).lower()
            hits[(host, program, d["GrantedAccess"])] += 1

for (host, program, mask), n in sorted(hits.items()):
    print(f"{host},{program},{mask},{n}")
`,
      review: ["Tests the bit with int(mask, 16) & 0x10 instead of searching the text.", "Matches lsass.exe at the end of the path, case-insensitively.", "Keeps the mask as written in the output, so the reader can check it against the raw event."],
      stretch: "Add the CallTrace's modules (split on |, keep the DLL names) and flag any trace that mentions comsvcs.dll, dbghelp.dll or dbgcore.dll.",
      after: "Two programs. WmiPrvSE on SRV-APP01 with 0x1410 is a WMI inventory query at 03:00, worth an allow-list entry once someone confirms the job. rundll32 on WS-GRACE01 with 0x1FFFFF is the comsvcs MiniDump: credential theft. Defender's 0x1000 opens are left out, even though their text contains 10.",
      terms: ["granted-access", "lsass", "credential-dumping"],
      expected: () => { const m = {};
        WIN().EVENTS.filter((e) => e.id === 10 && /\\lsass\.exe$/i.test(e.data.TargetImage) && (parseInt(e.data.GrantedAccess, 16) & 0x10)).forEach((e) => {
          const k = [e.host, e.data.SourceImage.split("\\").pop().toLowerCase(), e.data.GrantedAccess].join(","); m[k] = (m[k] || 0) + 1; });
        return Object.keys(m).sort(cmp).map((k) => `${k},${m[k]}`); } },
  ];

  /* ---------------- checking pasted output ---------------- */
  const norm = (line) => line.trim().replace(/[\s,]+/g, " ").toLowerCase();
  function check(ex, pasted, expectedLines) {
    const want = expectedLines.map(norm);
    const got = pasted.split(/\r?\n/).map(norm).filter(Boolean);
    if (!got.length) return { state: "empty" };
    const wantSet = new Set(want);
    const header = got.length === want.length + 1 && !wantSet.has(got[0]) && got.slice(1).every((g) => wantSet.has(g));
    const lines = header ? got.slice(1) : got;
    const right = lines.filter((g) => wantSet.has(g));
    const extra = lines.filter((g) => !wantSet.has(g));
    const dupes = lines.length - new Set(lines).size;
    const missing = [...wantSet].filter((w) => !lines.includes(w)).length;
    const setOk = !extra.length && !missing && !dupes;
    const orderOk = setOk && (!ex.output.ordered || lines.every((g, i) => g === want[i]));
    return { state: setOk && orderOk ? "pass" : "fail", header, right: new Set(right).size, total: want.length, extra, missing, dupes, orderOk: setOk ? orderOk : null };
  }

  window.SLC_WRITE = { EXERCISES, FILES, COLS, REPORT, rowsOf, norm, check, buildFile: (name, R) => FILES[name].build(R) };

  /* ---------------- the page ---------------- */
  window.SLC_EXTS = (window.SLC_EXTS || []).concat(function (api) {
    const { h, term, chip, state, render, loadTables } = api;
    const SS = { paste: {}, hints: {}, sol: {}, result: {} };
    let R = null;
    const events = () => JSON.parse(localStorage.getItem("slc-events") || "{}");
    function download(name, text) {
      const url = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
      const a = document.createElement("a"); a.href = url; a.download = name; document.body.append(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 2000);
      api.logEvent("write-dl:" + name);
    }
    const kb = (s) => (s.length < 1024 ? s.length + " bytes" : (s.length / 1024).toFixed(1) + " KB");

    function renderWrite() {
      if (!window.LAB_TABLES) {
        loadTables().then(() => render()).catch(() => {});
        return h("div", { class: "page" }, h("h1", null, "Write scripts"), h("p", { class: "empty" }, "Loading the lab tables..."));
      }
      R = R || rowsOf(window.LAB_TABLES.datasets.data);
      const ev = events();
      const ex = EXERCISES.find((x) => x.id === state.writeId);
      if (!ex) {
        const langs = [...new Set(EXERCISES.map((x) => x.group || x.lang))];
        return h("div", { class: "page" },
          h("div", { class: "pagehead" }, h("div", null, h("h1", null, "Write scripts"),
            h("p", null, "Small scripts an analyst writes on shift, each one a ticket from the senior analyst. Download the input files (built from the lab's synthetic logs) and a starter script, write the missing part, run it on your own computer, and paste what it prints. The page checks your answer against the data."),
            h("p", { class: "faint" }, "This page never runs code. You run your script yourself, where you can see exactly what it does. Python 3 and Bash are already on macOS and Linux."))),
          langs.map((lg) => h("section", { class: "section" }, h("header", null, h("h2", null, lg === "Python" ? [term("python", "Python"), " (standard library only)"] : lg === "Bash" ? term("bash", "Bash") : [term("windows-event-log", lg), " (Python)"])),
            h("div", { class: "practice" }, EXERCISES.filter((x) => (x.group || x.lang) === lg).map((x) => h("a", { class: "panel pcard", href: "#/write/" + x.id },
              h("div", { class: "pc-top" }, chip(x.level === "start here" ? "accent" : x.level === "stretch" ? "warn" : "neutral", x.level), ev["write:" + x.id] ? chip("ok", "solved") : null),
              h("b", null, x.title), h("p", null, x.ticket)))))));
      }
      const exp = ex.expected(R);
      const res = SS.result[ex.id];
      const solved = !!ev["write:" + ex.id];
      const nHints = SS.hints[ex.id] || 0;
      const ext = ex.lang === "Python" ? "py" : "sh";
      const run = ex.lang === "Python" ? "python3 solve.py" : "bash solve.sh";
      const files = ex.files.map((n) => ({ name: n, text: FILES[n].build(R), what: FILES[n].what }));
      const doCheck = () => {
        const r = check(ex, SS.paste[ex.id] || "", exp); SS.result[ex.id] = r;
        if (r.state === "pass") api.logEvent("write:" + ex.id); else if (r.state === "fail") api.logEvent("write-try:" + ex.id);
        render();
      };
      const feedback = !res ? null : res.state === "empty" ? h("p", { class: "warnbox" }, "Paste the lines your script printed first.")
        : res.state === "pass" ? h("div", { class: "okbox" }, h("b", null, "Correct. "), ex.after)
        : h("div", { class: "warnbox" }, h("b", null, `${res.right} of ${res.total} expected lines found. `),
            res.missing ? `${res.missing} missing. ` : "", res.dupes ? `${res.dupes} repeated. ` : "",
            res.orderOk === false ? "All the right lines, in the wrong order: check how you sort. " : "",
            res.header ? "Your first line looks like a header; the task asks for none. " : "",
            res.extra.length ? [h("span", null, `${res.extra.length} line${res.extra.length > 1 ? "s" : ""} not in the answer, for example: `), h("code", null, res.extra[0])] : null,
            h("p", { class: "faint" }, "Lines are compared ignoring case, spacing and commas versus spaces."));
      return h("div", { class: "page" },
        h("p", { class: "crumbs" }, h("a", { href: "#/write" }, "Write scripts"), " / ", ex.lang),
        h("div", { class: "pagehead" }, h("div", null, h("h1", null, ex.title),
          h("p", { class: "ticket" }, h("b", null, "Ticket from your senior: "), ex.ticket),
          h("p", null, ex.why),
          h("p", { class: "faint" }, "Ideas: ", ex.terms.map((t) => [term(t), " "]))),
          solved ? chip("ok", "solved") : null),
        h("div", { class: "write-grid" },
          h("section", { class: "panel card" },
            h("h3", null, "1. Get the files"),
            h("ul", { class: "filelist" }, files.map((f) => h("li", null,
              h("button", { type: "button", class: "btn small", onclick: () => download(f.name, f.text) }, "Download " + f.name),
              h("span", { class: "faint" }, " " + kb(f.text) + ". " + f.what),
              h("details", null, h("summary", null, "Preview the first lines"), h("pre", { class: "filepeek" }, f.text.split("\n").slice(0, 4).join("\n")))))),
            h("p", null, h("button", { type: "button", class: "btn small primary", onclick: () => download("solve." + ext, ex.starter) }, "Download the starter, solve." + ext)),
            h("h3", { class: "mt" }, "2. Write and run it"),
            h("ol", { class: "runsteps" },
              h("li", null, "Put all the files in one new folder, for example ", h("code", null, "soc-practice"), " in Downloads."),
              h("li", null, "Open ", h("code", null, "solve." + ext), " in any text editor and fill in each TODO."),
              h("li", null, "In Terminal: ", h("code", null, "cd ~/Downloads/soc-practice"), " then ", h("code", null, run), "."),
              h("li", null, "Error? Read the last line first: it names the problem and the line number."))),
          h("section", { class: "panel card" },
            h("h3", null, "3. Paste the output"),
            h("p", null, ex.output.spec),
            h("p", { class: "faint" }, "Format: ", h("code", null, ex.output.example)),
            h("label", { class: "sr-only", for: "paste-" + ex.id }, "Your script's output"),
            h("textarea", { id: "paste-" + ex.id, class: "mono paste", rows: "8", spellcheck: "false", placeholder: "Paste what your script printed",
              oninput: (e) => { SS.paste[ex.id] = e.target.value; }, onkeydown: (e) => { if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) { e.preventDefault(); doCheck(); } } }, SS.paste[ex.id] || ""),
            h("p", null, h("button", { type: "button", class: "btn primary", onclick: doCheck }, "Check my answer"), h("span", { class: "faint" }, "  or Cmd+Enter")),
            feedback)),
        h("div", { class: "cards" },
          h("section", { class: "panel card" }, h("h3", null, "Stuck?"),
            ex.hints.slice(0, nHints).map((t, i) => h("p", { class: "hint" }, h("b", null, `Hint ${i + 1}. `), t)),
            nHints < ex.hints.length ? h("p", null, h("button", { type: "button", class: "btn small", onclick: () => { SS.hints[ex.id] = nHints + 1; render(); } }, `Show hint ${nHints + 1} of ${ex.hints.length}`)) : null,
            h("div", { class: "mt" }, SS.sol[ex.id] || solved
              ? [h("h3", null, "Reference solution"), h("pre", { class: "kqlbox" }, ex.solution), h("p", { class: "faint" }, "Different code that prints the same lines is just as right.")]
              : h("button", { type: "button", class: "btn small", onclick: () => { SS.sol[ex.id] = true; api.logEvent("write-sol:" + ex.id); render(); } }, "Show the reference solution"))),
          h("section", { class: "panel card" }, h("h3", null, "What a reviewer checks"), h("ul", { class: "lookfor" }, ex.review.map((x) => h("li", null, x))),
            h("h3", { class: "mt" }, "Stretch"), h("p", null, ex.stretch))),
        h("div", { class: "lesson-done" }, (() => { const i = EXERCISES.indexOf(ex); const nx = EXERCISES[i + 1];
          return nx ? h("a", { href: "#/write/" + nx.id }, "Next: " + nx.title) : h("a", { href: "#/write" }, "All exercises"); })()));
    }
    return { write: renderWrite };
  });
})();
