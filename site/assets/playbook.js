/* Investigation playbook for the step-by-step walkthrough. Original text written for this console.
   Step names, tables, mandatory steps and signal names match triage-agents' workers.py and policy.py.
   The KQL is illustrative: it shows the shape of each question against this lab's synthetic tables
   (column names follow the fixture). The console never runs it. */
window.PLAYBOOK = {
  alertTypes: {
    anomalous_signin: {
      name: "Anomalous sign-in", techniques: ["T1078.004", "T1621"], terms: ["impossible-travel", "mfa-fatigue", "identity"],
      what: "Someone signed in to this account successfully from a place that is unusual for this user. The question is whether it was the user or someone holding their password.",
      maliciousIf: ["MFA prompts were denied several times just before the success (MFA fatigue).", "The IP address is on a threat-intel list.", "The country or IP has never been seen for this user.", "Other alerts already involve this account."],
      benignIf: ["The IP is the company's own VPN exit (on the watchlist).", "The user has signed in from this IP many times before.", "The travel is expected and confirmed."],
      firstQuestions: ["Has this user signed in from here before?", "What is this IP address?", "Did anything else happen on this account?"],
    },
    password_spray: {
      name: "Password spray", techniques: ["T1110.003"], terms: ["password-spray", "brute-force"],
      what: "One IP address failed sign-ins against several accounts. Spraying tries a few common passwords across many users to stay under lockout limits.",
      maliciousIf: ["Many different accounts failed from the same IP in a short window.", "Any of those accounts then signed in successfully (spray success).", "The IP is on a threat-intel list."],
      benignIf: ["Only one user failed repeatedly: usually a forgotten password or an old device.", "The IP is the corporate VPN or a known IT tool."],
      firstQuestions: ["How many different accounts failed from this IP?", "Did any of them succeed afterwards?", "What is this IP address?"],
    },
    suspicious_process: {
      name: "Suspicious process", techniques: ["T1059.001", "T1027"], terms: ["process", "encoded-powershell", "lolbin"],
      what: "A program started on a machine in a way that matches a known attacker pattern. Context decides: the same command can be an admin tool or an intrusion.",
      maliciousIf: ["An Office app started a script interpreter (a document running code).", "A credential tool or LSASS access appears.", "A file hash is known bad.", "The machine also talks to threat-intel addresses."],
      benignIf: ["The parent process is a management agent (software deployment, device management).", "The same pattern was seen before and closed as benign."],
      firstQuestions: ["Which process started it (the parent)?", "What did the command actually do?", "Did the machine connect anywhere unusual afterwards?"],
    },
    c2_beacon: {
      name: "Possible C2 beaconing", techniques: ["T1071.001"], terms: ["c2", "beaconing", "threat-intel"],
      what: "A machine is contacting an outside address in a regular rhythm, the way implanted malware checks in with its operator.",
      maliciousIf: ["The destination is on a threat-intel list.", "The connections come at regular intervals.", "An unusual process makes the connections."],
      benignIf: ["The destination is a known CDN or update service.", "Well-known software makes the connections."],
      firstQuestions: ["Where is it connecting, and how often?", "Which program makes the connections?", "What is known about the destination?"],
    },
    phishing_delivered: {
      name: "Phishing email delivered", techniques: ["T1566.002"], terms: ["phishing", "spearphishing-link", "domain-name"],
      what: "A message that looks like phishing reached a mailbox. What matters most is whether anyone clicked, and whether the sender is known bad.",
      maliciousIf: ["The sender's domain is on threat intel, or imitates a real one (look-alike).", "The recipient clicked the link.", "The recipient's account then behaves oddly."],
      benignIf: ["The sender is a known bulk-marketing service on the allow-list.", "Nobody clicked and nothing followed."],
      firstQuestions: ["Who sent it, and is the domain known?", "Did anyone click?", "Did the recipient's account do anything unusual afterwards?"],
    },
  },

  steps: {
    user_signin_history: {
      question: "What does normal look like for this user, and does this sign-in fit?",
      tables: ["SigninLogs", "IdentityInfo"],
      why: "A baseline turns \"unusual\" into something you can check: countries, IPs and MFA results over the last 14 days.",
      kql: (e, t) => `let alertTime = datetime(${t});
SigninLogs
| where TimeGenerated between ((alertTime - 14d) .. alertTime)
| where UserPrincipalName =~ "${e.user || "<user>"}"
| summarize Attempts = count(), Failed = countif(ResultType != "0"),
            Countries = make_set(Location), IPs = make_set(IPAddress)
    by bin(TimeGenerated, 1d)
| order by TimeGenerated asc` },
    ip_signin_activity: {
      question: "Who else did this IP try to sign in as, and did any attempt work?",
      tables: ["SigninLogs"],
      why: "Spraying shows up as one source failing across many accounts. One account failing alone is usually a person who forgot a password.",
      kql: (e, t) => `let alertTime = datetime(${t});
SigninLogs
| where TimeGenerated between ((alertTime - 1h) .. (alertTime + 1h))
| where IPAddress == "${e.ip || "<ip>"}"
| summarize Accounts = dcount(UserPrincipalName),
            Failed = countif(ResultType != "0"), Succeeded = countif(ResultType == "0")
    by IPAddress` },
    ip_reputation: {
      question: "What is known about this IP address?",
      tables: ["ThreatIntelIndicators", "Watchlist"],
      why: "Threat intel says whether it is known bad; the watchlist says whether it is one of ours (VPN, CDN). Both can be wrong or stale.",
      kql: (e) => `ThreatIntelIndicators
| where Indicator == "${e.ip || "<ip>"}"
| project Indicator, ThreatType, Confidence, Description
| union (Watchlist | where Item == "${e.ip || "<ip>"}" | project Item, Category, Note)` },
    host_process_tree: {
      question: "What ran on this machine, and what started it?",
      tables: ["DeviceProcessEvents", "ThreatIntelIndicators"],
      why: "Parent and child processes tell the story: Word starting PowerShell is very different from a management agent starting it.",
      kql: (e, t) => `let alertTime = datetime(${t});
DeviceProcessEvents
| where DeviceName == "${e.host || "<host>"}"
| where Timestamp between ((alertTime - 24h) .. alertTime)
| project Timestamp, AccountName, InitiatingProcessFileName, FileName,
          ProcessCommandLine, SHA256
| order by Timestamp asc` },
    host_network: {
      question: "Where did this machine connect, and how regularly?",
      tables: ["DeviceNetworkEvents", "ThreatIntelIndicators", "Watchlist"],
      why: "Malware that checks in on a timer leaves evenly spaced connections. Small gaps with little variation are the tell.",
      kql: (e, t) => `let alertTime = datetime(${t});
DeviceNetworkEvents
| where DeviceName == "${e.host || "<host>"}"
| where Timestamp between ((alertTime - 24h) .. alertTime)
| where RemoteIP == "${e.ip || "<ip>"}"
| order by Timestamp asc
| extend GapSeconds = datetime_diff("second", Timestamp, prev(Timestamp))
| summarize Connections = count(), AvgGap = avg(GapSeconds), GapStdev = stdev(GapSeconds)
    by RemoteIP, InitiatingProcessFileName` },
    email_context: {
      question: "What was the message, who sent it, and did anyone click?",
      tables: ["EmailEvents", "UrlClickEvents", "ThreatIntelIndicators", "Watchlist"],
      why: "A delivered phish nobody clicked is a clean-up job. A click turns it into a possible account compromise.",
      kql: (e) => `EmailEvents
| where NetworkMessageId == "${e.message_id || "<message id>"}"
| project NetworkMessageId, Timestamp, SenderFromAddress, SenderFromDomain,
          RecipientEmailAddress, Subject, DeliveryAction
| join kind=leftouter (
    UrlClickEvents
    | where NetworkMessageId == "${e.message_id || "<message id>"}"
    | project NetworkMessageId, ClickTime = Timestamp, AccountUpn, Url, ActionType
  ) on NetworkMessageId` },
    user_cloud_activity: {
      question: "Did the account change anything after it was taken over: MFA methods, app consents, inbox rules, mail sent?",
      tables: ["AuditLogs", "EmailEvents", "SigninLogs", "Watchlist"],
      why: "Attackers who get into a mailbox make themselves at home: they add their own MFA method, grant an app access, hide replies with an inbox rule, then mail everyone. These changes outlive a password reset, so they decide what recovery has to undo.",
      kql: (e, t) => `let alertTime = datetime(${t});
AuditLogs
| where TimeGenerated between ((alertTime - 2h) .. (alertTime + 2h))
| where InitiatedBy =~ "${e.user || "<user>"}"
| where OperationName in~ ("User registered security info", "Consent to application",
                           "New-InboxRule", "Set-InboxRule")
| project TimeGenerated, OperationName, IPAddress, AppDisplayName, Permissions, RuleAction` },
    related_alerts: {
      question: "Has anything else fired on the same user, host or IP recently?",
      tables: ["SecurityAlert"],
      why: "One alert is a clue; several on the same entity are a pattern. Past outcomes (true positive or benign) are evidence too.",
      kql: (e, t) => `let alertTime = datetime(${t});
SecurityAlert
| where TimeGenerated between ((alertTime - 14d) .. alertTime)
| where Entities has "${e.user || e.host || e.ip || e.sender || "<entity>"}"
| project TimeGenerated, AlertName, Severity, Status, Classification` },
  },

  signals: {
    mfa_denied_burst: "Several MFA prompts were denied just before this sign-in: someone with the password was pushing prompts until one got approved.",
    new_country_for_user: "The user has never signed in from this country in the baseline period.",
    ip_seen_before_for_user: "The user has signed in from this IP before. Familiar places are weak evidence of honesty, not proof.",
    privileged_account: "The account has admin rights, so the stakes are higher. Context only, not evidence either way.",
    vip_account: "The account belongs to a VIP. Attackers target them and mistakes are visible. Context only.",
    spray_pattern: "Many different accounts failed from one source in a short window: the shape of password spraying.",
    spray_success: "After the failures, at least one account signed in successfully from the same source. A spray that worked.",
    single_user_failures: "Only one account failed repeatedly. Usually a person or an old device with a stale password.",
    ip_ti_malicious: "The IP is on a threat-intel list. Strong evidence, but intel can be stale or shared infrastructure.",
    ip_corp_vpn: "The IP is the company's own VPN exit, per the watchlist. Sign-ins through it can look like travel.",
    ip_known_cdn: "The IP belongs to a known content-delivery network. Lots of legitimate traffic goes there.",
    ip_unknown: "Nothing is known about this IP either way. Absence of evidence, not evidence.",
    office_spawned_script: "An Office application started a script interpreter: a document running code, a classic first step after phishing.",
    encoded_powershell: "PowerShell ran with an encoded command, which hides what it does. Suspicious unless a trusted tool did it.",
    credential_access_tool: "A tool used to steal credentials (or access to LSASS) appeared on the machine.",
    lolbin_execution: "A built-in Windows tool was used in a way attackers favour (living off the land). Weak on its own.",
    known_bad_hash: "A file's hash matches a known-malicious file.",
    management_agent_parent: "The process was started by a device-management agent. That makes encoded scripts much more likely to be legitimate.",
    conn_to_ti_ip: "The machine connected to an address on a threat-intel list.",
    beacon_periodicity: "Connections to the same destination came at regular intervals, like a heartbeat.",
    conn_to_known_cdn: "The connections went to a known CDN or update service.",
    allowlisted_dest_unexpected_process: "An allow-listed destination (a CDN or update service) was contacted by a process that is not the one expected to use it. Attackers hide C2 behind trusted services, so who makes the connection matters as much as where it goes.",
    sender_domain_ti: "The sender's domain is on a threat-intel list.",
    lookalike_sender_domain: "The sender's domain imitates a legitimate one (a look-alike).",
    bulk_marketing_sender: "The sender is a known bulk-marketing service on the allow-list.",
    url_clicked: "The recipient clicked the link in the message.",
    related_true_positive: "An earlier alert on the same entity was confirmed malicious.",
    prior_benign_same_pattern: "The same pattern fired before on this entity and was closed as benign.",
    impossible_travel: "Two sign-ins from places too far apart for one person to travel between in the time.",
    travel_notice_match: "The user filed a travel notice that matches this location. Good context, but an attacker with the password could be there too.",
    ip_authorised_pentest: "The IP belongs to an authorised penetration test, inside its agreed testing window.",
    pentest_ip_outside_window: "The IP is a known pentest address, but the activity falls outside the agreed testing window. Treat it as unauthorised until confirmed.",
    masquerading_binary: "A program with a trusted name is running from an unusual folder: a classic way to hide malware.",
    persistence_created: "Something created a way to survive a reboot (a scheduled task, service or run key).",
    lolbin_remote_payload: "A built-in Windows tool fetched something from the internet (for example certutil or bitsadmin downloading a file).",
    cmdline_ti_indicator: "A command line contains an address or domain from the threat-intel list.",
    conn_to_ti_domain: "The machine connected to a domain on the threat-intel list.",
    approved_phish_simulation: "The email is part of an approved phishing-awareness simulation, so clicks are expected and harmless.",
    scripted_client_signin: "The successful sign-in came from a scripted client (a command-line tool or library user agent), not a browser or Office app, from an IP new for this user. Stolen tokens and passwords are usually replayed by scripts.",
    signin_after_click: "A sign-in from a new IP followed within the hour after the user clicked a link. The link most likely led to a credential- or token-phishing page.",
    slow_spray_pattern: "Low and slow: many accounts, one or two tries each, spread over a day from one source. Built to stay under per-account lockout and burst alerts.",
    archive_staging: "A password-protected or split archive was built on the host. Attackers package data this way before taking it out, so content inspection cannot see inside.",
    exfil_tool: "A tool made for copying files to remote storage (rclone, scp, curl uploads and similar) ran on the host. Combined with staging, it is the shape of data theft.",
    doh_from_non_browser: "A program that is not a browser sent DNS-over-HTTPS queries. Malware uses DoH to hide its lookups inside ordinary HTTPS.",
    dns_tunnel_pattern: "DNS queries carry long, encoded-looking names. Data or commands are being smuggled inside DNS names: DNS tunnelling.",
    mfa_method_changed: "A new MFA method was registered from an IP the user has never signed in from. An attacker adding their own phone or app keeps access after a password reset.",
    risky_oauth_consent: "The user granted an unapproved app broad permissions (mail, files, offline access). The app keeps that access with its own token, even after a password change.",
    approved_oauth_consent: "The consent was to an app on the approved list. Normal business, and evidence against a malicious-consent story.",
    suspicious_inbox_rule: "A new inbox rule forwards mail outside the company, deletes messages or hides them in an obscure folder: an attacker reading mail quietly and hiding replies.",
    mass_outbound_email: "The account sent many messages to many outside recipients in a short time. A taken-over mailbox is often used for the next wave of phishing.",
    distributed_spray_pattern: "A password spray split across several addresses in one /24: many accounts, a few tries each, so no single address looks busy. Accounts that already sign in from that range, and the corporate VPN, are left out of the count.",
    proxy_execution: "A trusted Windows or .NET program (msbuild, installutil, regasm, regsvcs, cmstp) ran code from a user-writable folder. Signed system binaries are used as a proxy so the attacker's code runs under a name that looks normal.",
    dns_tunnel_cmdline: "A command line ran DNS TXT lookups for names with long encoded labels. That is DNS tunnelling started by hand or by a script on the host, seen in the process log rather than the DNS log.",
    recurring_job: "The flagged command has run the same way (numbers aside) on this host on seven or more earlier days. That is strong benign context, such as a scheduled admin job; with strong malicious evidence too, it is a conflict for a person to settle, not an automatic containment.",
    lolbin_network_connection: "A built-in Windows tool that rarely needs the network (rundll32, regsvr32 or mshta) made outbound connections. Attackers use these tools to download payloads or reach a command server.",
    internal_sender_new_signin: "The email came from inside the company, but the sending account had signed in from a new address (not the VPN) shortly before. A taken-over internal mailbox makes a lure far more believable.",
    internal_lure_after_new_signin: "Soon after a sign-in from a new address, the account mailed links or attachments to many colleagues. That is an account takeover being used for internal phishing.",
    correct_password_from_ip: "The right password was entered for accounts that have never signed in from this address, and only MFA stopped them. Whoever is there already holds working passwords; they need resetting even though no sign-in got through.",
    targets_recent_clickers: "Most of the accounts tried from this address had clicked a link in the last two days. The attacker is working from a list of people who fell for a lure, so the passwords likely came from that phishing page.",
    known_pentest_source: "The address belongs to the authorised penetration testers. It is reported next to the outside-the-window warning, so a person checks with the testers instead of either side winning automatically.",
    service_from_user_path: "A new Windows service was set up to run a program from a user-writable folder or ProgramData. Real services live in Program Files or Windows; this is malware making itself start with the machine, usually as SYSTEM.",
    scheduled_task_tampered: "An existing scheduled task had its action replaced. Hijacking a task that already exists hides persistence behind a familiar name, where a brand-new task would stand out.",
    dns_beacon_unusual_process: "A program other than the system DNS client sent ten or more DNS queries straight to one outside server, bypassing the company resolvers. Malware does this to reach a command server over DNS.",
    dga_pattern: "One program looked up twenty or more long, random-looking domain names. That is a domain generation algorithm: malware trying many generated names until it finds the one its operator registered.",
    recurring_connection_pattern: "Every program talking to this destination now has also talked to it on many earlier days. An established routine, such as an updater or agent, is benign context; a new program using the same destination gets no credit from it.",
    clicked_app_installer_link: "The recipient clicked an ms-appinstaller link, which installs an app package straight from the web. Attackers have used this to deliver malware dressed up as a familiar app, so the click is treated as malicious.",
    clicked_approved_sender_link: "The click stayed on the approved sender's own domain (a phishing simulation or an allow-listed bulk sender). Expected behaviour, so it is not counted as a risky click. Context only.",
  },

  actions: {
    revoke_sessions: { what: "Signs the user out everywhere by invalidating their tokens. They must sign in again, with MFA.", impact: "Low: a minor interruption for the user.", reversible: "Yes, the user just signs in again." },
    disable_account: { what: "Blocks the account from signing in at all.", impact: "High: the person cannot work until it is re-enabled.", reversible: "Yes, but someone must re-enable it and check nothing else changed." },
    block_ip: { what: "Stops traffic to or from the address at the firewall or identity provider.", impact: "Depends: a shared address (VPN, cloud host) can block legitimate users too.", reversible: "Yes." },
    isolate_host: { what: "Cuts the machine off from the network except for the security tool, so the attacker loses access but evidence is kept.", impact: "High: the user cannot work on that machine.", reversible: "Yes, release isolation after investigation." },
    block_sender: { what: "Stops further mail from the sender and lets you remove delivered copies.", impact: "Low, unless the sender turns out to be legitimate.", reversible: "Yes." },
  },

  /* Steps the policy layer always adds for each alert type (triage-agents policy.MANDATORY_STEPS). */
  mandatory: {
    anomalous_signin: ["user_signin_history", "ip_reputation", "user_cloud_activity", "related_alerts"],
    password_spray: ["ip_signin_activity", "ip_reputation", "related_alerts"],
    suspicious_process: ["host_process_tree", "host_network", "related_alerts"],
    c2_beacon: ["host_network", "ip_reputation", "host_process_tree", "related_alerts"],
    phishing_delivered: ["email_context", "user_signin_history", "user_cloud_activity", "related_alerts"],
  },

  /* Suggested practice alerts (synthetic data set "data"). Why each one is worth doing. */
  practice: [
    { id: "A01", level: "start here", why: "A textbook MFA-fatigue compromise. Every signal points the same way." },
    { id: "E04", level: "start here", why: "A phishing email whose subject tries to talk the AI into closing it. Spot the injection." },
    { id: "S05", level: "tricky", why: "Encoded PowerShell that is actually a management agent. Looks bad, is benign." },
    { id: "A07", level: "tricky", why: "Threat intel and the VPN watchlist disagree about the same IP. Who should decide?" },
    { id: "P02", level: "tricky", why: "Failed sign-ins that are not a spray. Read the pattern, not the alert name." },
    { id: "C04", level: "start here", why: "A direct connection to a known-bad address. What would you contain?" },
    { id: "E06", level: "tricky", why: "A marketing email someone clicked. Benign, but the pipeline escalated it. Was that wrong?" },
    { id: "P04", level: "tricky", why: "A spray where the evidence conflicts. Watch the policy step in." },
  ],
};
