/* A small synthetic identity and cloud control-plane data set for the Hunt page ("lab/cloud").
   Written for this console, not taken from triage-agents. It tells one story on top of quiet,
   seeded background activity, so that each hunt has a real signal and at least one look-alike:

     2026-11-16  WEB-APP01's java process calls an out-of-band interaction service twice
                 (the shape a blind injection probe leaves)
     2026-11-17  a developer workstation keeps a reverse tunnel open all day; a build runner
                 posts to a public webhook-capture service late in the evening
     2026-11-18  01:20-01:50  a password spray rotates over four addresses, four accounts each,
                 so no single address crosses a per-source threshold; one account signs in
                 02:11  that account adds a new secret to an existing service principal
                 02:20  the service principal signs in from an address it has never used
                 02:24  it assigns itself a privileged directory role, then one more to the user
                 02:30-02:44  a burst of control-plane operations from that new address

   Look-alikes: VPN users who mistype a password, a scheduled secret rotation, an older role
   assignment made by an administrator, a deployment pipeline that bursts every weekday from its
   known runner, a user working from a new home address, and an approved chat webhook.

   Synthetic values only: outside addresses from the RFC 5737 documentation ranges, inside
   addresses from 10.20.0.0/16 (RFC 1918), names under .example. Row IDs start with "C" so they
   never collide with the lab tables' IDs. Deterministic: a seeded generator, no clock, no network.
   Field names follow the Microsoft Sentinel tables they imitate, simplified (TargetResource is one
   string here; the real AuditLogs column is a nested list). */
(function () {
  "use strict";
  let seed = 0x5eed2611;
  const rnd = () => { seed |= 0; seed = (seed + 0x6d2b79f5) | 0; let t = Math.imul(seed ^ (seed >>> 15), 1 | seed); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
  const pick = (xs) => xs[Math.floor(rnd() * xs.length)];
  const pad = (n, w) => String(n).padStart(w || 2, "0");
  const at = (day, h, m, s) => `2026-11-${pad(day)}T${pad(h)}:${pad(m)}:${pad(s || 0)}Z`;
  const DAYS = []; for (let d = 3; d <= 19; d++) DAYS.push(d);
  const weekday = (d) => { const w = new Date(Date.UTC(2026, 10, d)).getUTCDay(); return w >= 1 && w <= 5; };
  const D = "@corp.example";

  // ------------------------------------------------------------ people, devices, addresses
  const PEOPLE = [
    ["alice.nguyen", "Operations", "198.51.100.11"], ["bob.okafor", "Finance", "198.51.100.12"], ["carol.silva", "Sales", "198.51.100.13"],
    ["dan.kowalski", "Engineering", "198.51.100.14"], ["erin.tanaka", "HR", "198.51.100.15"], ["frank.mensah", "Finance", "198.51.100.16"],
    ["grace.lee", "Legal", "198.51.100.17"], ["henry.adams", "Sales", "198.51.100.18"], ["ivy.patel", "Marketing", "198.51.100.19"],
    ["jack.moreau", "Operations", "198.51.100.20"], ["kai.berg", "Engineering", "198.51.100.21"], ["lena.fischer", "IT", "198.51.100.22"],
    ["mo.haddad", "Engineering", "198.51.100.23"], ["nora.quinn", "IT", "198.51.100.24"], ["omar.reyes", "Sales", "198.51.100.25"],
    ["pia.lund", "HR", "198.51.100.26"], ["quinn.harper", "Cloud Platform", "198.51.100.27"], ["raj.mehta", "Finance", "198.51.100.28"],
    ["sara.cohen", "Marketing", "198.51.100.29"], ["tom.walsh", "Engineering", "198.51.100.30"],
  ].map(([u, dept, home]) => ({ upn: u + D, dept, home }));
  const PRIV = new Set(["nora.quinn" + D, "lena.fischer" + D, "quinn.harper" + D]);
  const VPN = "192.0.2.11";
  const BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36";
  const EDGE = BROWSER + " Edg/131.0";
  const APPS = ["Microsoft Teams", "Office 365 Exchange Online", "SharePoint Online", "Azure Portal"];
  const SPRAY = { ips: ["203.0.113.201", "203.0.113.202", "203.0.113.203", "203.0.113.204"], loc: ["NL", "SG", "BR", "US"], ua: "BAV2ROPC", app: "Office 365 Exchange Online", client: "Other clients" };
  const SP = "PayrollSync-Prod", SP_HOME = "10.20.6.21", ATTACK_IP = "203.0.113.45", RUNNER = "10.20.8.15";
  const VICTIM = "quinn.harper" + D;

  // ------------------------------------------------------------ builders (every row of a table has the same keys)
  const T = { SigninLogs: [], AADServicePrincipalSignInLogs: [], AuditLogs: [], AzureActivity: [], DeviceNetworkEvents: [], DeviceInfo: [], IdentityInfo: [], Watchlist: [] };
  const signin = (t, upn, ip, ok, extra) => T.SigninLogs.push(Object.assign({
    TimeGenerated: t, UserPrincipalName: upn, AppDisplayName: pick(APPS), ClientAppUsed: "Browser", IPAddress: ip,
    Location: ip === VPN ? "NL" : "US", ResultType: ok ? "0" : "50126", ResultDescription: ok ? "Success" : "Invalid username or password.",
    UserAgent: pick([BROWSER, EDGE]) }, extra || {}));
  const spSignin = (t, ip, ok, resource) => T.AADServicePrincipalSignInLogs.push({
    TimeGenerated: t, ServicePrincipalName: SP, AppId: "6f1d2c3b-0000-4a1e-9e55-000000000001", IPAddress: ip,
    Location: ip.startsWith("10.") ? "" : "DE", ResourceDisplayName: resource || "Microsoft Graph", ResultType: ok ? "0" : "7000215",
    ResultDescription: ok ? "Success" : "Invalid client secret provided." });
  const audit = (t, by, ip, op, target, detail, category) => T.AuditLogs.push({
    TimeGenerated: t, OperationName: op, Category: category, InitiatedBy: by, IPAddress: ip, TargetResource: target,
    Detail: detail, AppDisplayName: "", Permissions: "", RuleAction: "", Result: "success" });
  const azure = (t, caller, ip, op, rg, resource) => T.AzureActivity.push({
    TimeGenerated: t, Caller: caller, CallerIpAddress: ip, OperationNameValue: op, ResourceProviderValue: op.split("/")[0].toUpperCase(),
    ResourceGroup: rg, Resource: resource, ActivityStatusValue: "Success", CategoryValue: "Administrative" });
  const conn = (t, host, proc, ip, port, url) => T.DeviceNetworkEvents.push({
    Timestamp: t, DeviceName: host, InitiatingProcessFileName: proc, RemoteIP: ip, RemotePort: port, RemoteUrl: url || "", ActionType: "ConnectionSuccess" });

  // ------------------------------------------------------------ identity background: ordinary sign-ins and typos
  for (const d of DAYS) {
    if (!weekday(d)) continue;
    for (const p of PEOPLE) {
      const n = 1 + Math.floor(rnd() * 2);
      for (let i = 0; i < n; i++) {
        const ip = rnd() < 0.55 ? VPN : p.home;
        signin(at(d, 7 + Math.floor(rnd() * 10), Math.floor(rnd() * 60)), p.upn, ip, true);
      }
    }
    // a couple of people mistype a password each day, then get it right a minute later
    for (let i = 0; i < 2; i++) {
      const p = pick(PEOPLE); const h = 8 + Math.floor(rnd() * 8), m = Math.floor(rnd() * 58);
      const ip = rnd() < 0.5 ? VPN : p.home;
      signin(at(d, h, m), p.upn, ip, false); signin(at(d, h, m + 1), p.upn, ip, true);
    }
  }
  // The cloud admins use the portal from the VPN; quinn.harper usually works mid-morning.
  for (const d of DAYS) if (weekday(d)) signin(at(d, 9, 40), VICTIM, VPN, true, { AppDisplayName: "Azure Portal" });

  // ------------------------------------------------------------ the spray (2026-11-18 01:20-01:50), four sources, four accounts each
  const targets = PEOPLE.filter((p) => p.upn !== VICTIM).map((p) => p.upn).slice(0, 15);
  targets.splice(11, 0, VICTIM); // the third source (203.0.113.203) gets the right password on its last try
  SPRAY.ips.forEach((ip, s) => {
    for (let k = 0; k < 4; k++) {
      const upn = targets[s * 4 + k];
      const ok = upn === VICTIM;
      signin(at(18, 1, 20 + s * 8 + k * 2, 7 * k), upn, ip, ok, { AppDisplayName: SPRAY.app, ClientAppUsed: SPRAY.client, Location: SPRAY.loc[s], UserAgent: SPRAY.ua });
    }
  });
  // with the password, the attacker opens a session to manage applications
  signin(at(18, 2, 6), VICTIM, "203.0.113.203", true, { AppDisplayName: "Microsoft Graph Command Line Tools", ClientAppUsed: "Mobile Apps and Desktop clients", Location: "US", UserAgent: "python-requests/2.31" });

  // ------------------------------------------------------------ directory audit: background, then the attack
  audit(at(3, 10, 12), "nora.quinn" + D, VPN, "Add member to role", "HRPortal-Prod", "Role: Directory Readers; Member type: ServicePrincipal", "RoleManagement");
  audit(at(4, 11, 2), "nora.quinn" + D, VPN, "Update service principal", SP, "Changed: Notes ('Payroll export to the finance share')", "ApplicationManagement");
  audit(at(5, 9, 30), "Key Rotation Runbook", RUNNER, "Update application – Certificates and secrets management", "HRPortal-Prod", "Added password credential 'rotated-2026-11'; removed 'rotated-2026-10'", "ApplicationManagement");
  audit(at(10, 14, 5), "nora.quinn" + D, VPN, "Add service principal credentials", "BuildAgent-CI", "KeyType: AsymmetricX509Cert; DisplayName: ci-2026-11; change ticket CHG-1182", "ApplicationManagement");
  audit(at(12, 14, 0), "nora.quinn" + D, VPN, "Add member to role", "lena.fischer" + D, "Role: Helpdesk Administrator; Member type: User", "RoleManagement");
  audit(at(13, 16, 45), "lena.fischer" + D, VPN, "Reset user password", "pia.lund" + D, "Self-service request HD-3307", "UserManagement");
  audit(at(16, 10, 15), "Key Rotation Runbook", RUNNER, "Update application – Certificates and secrets management", "ExpenseFlow", "Added password credential 'rotated-2026-11'; removed 'rotated-2026-10'", "ApplicationManagement");
  audit(at(18, 2, 11), VICTIM, "203.0.113.203", "Add service principal credentials", SP, "KeyType: Password; DisplayName: sync-2; EndDate: 2028-11-18", "ApplicationManagement");
  audit(at(18, 2, 24), SP, ATTACK_IP, "Add member to role", SP, "Role: Privileged Role Administrator; Member type: ServicePrincipal", "RoleManagement");
  audit(at(18, 2, 26), SP, ATTACK_IP, "Add member to role", VICTIM, "Role: Global Administrator; Member type: User", "RoleManagement");

  // ------------------------------------------------------------ service principal sign-ins: one home, then a new source
  for (const d of DAYS) spSignin(at(d, 3, 0, 5), SP_HOME, true, "Azure Resource Manager");
  spSignin(at(18, 2, 19, 40), ATTACK_IP, false);
  spSignin(at(18, 2, 20, 2), ATTACK_IP, true);
  spSignin(at(18, 2, 29, 51), ATTACK_IP, true, "Azure Resource Manager");

  // ------------------------------------------------------------ control plane (AzureActivity)
  const DEPLOY = ["Microsoft.Resources/deployments/write", "Microsoft.Web/sites/write", "Microsoft.Web/sites/config/write", "Microsoft.Storage/storageAccounts/write", "Microsoft.Network/applicationGateways/write", "Microsoft.Insights/components/write"];
  for (const d of DAYS) {
    azure(at(d, 3, 0, 30), SP, SP_HOME, "Microsoft.Storage/storageAccounts/listKeys/action", "rg-payroll", "stpayrollexport01");
    if (!weekday(d)) continue;
    const n = 10 + Math.floor(rnd() * 6); // the pipeline bursts every weekday, from its known runner
    for (let i = 0; i < n; i++) azure(at(d, 14, 2 + i, Math.floor(rnd() * 60)), "deploy-pipeline", RUNNER, pick(DEPLOY), pick(["rg-web", "rg-api"]), pick(["app-portal", "app-api", "stwebassets01"]));
    if (rnd() < 0.6) azure(at(d, 10, Math.floor(rnd() * 60)), "nora.quinn" + D, VPN, pick(["Microsoft.Compute/virtualMachines/restart/action", "Microsoft.Network/networkSecurityGroups/read", "Microsoft.Resources/subscriptions/resourceGroups/read"]), pick(["rg-web", "rg-ops"]), pick(["vm-jump01", "nsg-web", "rg-ops"]));
  }
  // a user on a new home connection: a new source, but two reads are not a burst
  azure(at(18, 9, 10), "tom.walsh" + D, "198.51.100.77", "Microsoft.Resources/subscriptions/resourceGroups/read", "rg-api", "rg-api");
  azure(at(18, 9, 12), "tom.walsh" + D, "198.51.100.77", "Microsoft.Web/sites/read", "rg-api", "app-api");
  const BURST = [
    ...Array(6).fill(["Microsoft.Resources/subscriptions/resourceGroups/read", "rg-*", "subscription"]),
    ["Microsoft.Storage/storageAccounts/listKeys/action", "rg-payroll", "stpayrollexport01"], ["Microsoft.Storage/storageAccounts/listKeys/action", "rg-web", "stwebassets01"],
    ["Microsoft.Storage/storageAccounts/listKeys/action", "rg-data", "stdatalake01"], ["Microsoft.Storage/storageAccounts/listKeys/action", "rg-data", "stbackup01"],
    ["Microsoft.Authorization/roleAssignments/write", "rg-data", "stdatalake01"], ["Microsoft.Authorization/roleAssignments/write", "subscription", "subscription"],
    ["Microsoft.Insights/diagnosticSettings/delete", "rg-data", "stdatalake01"], ["Microsoft.Insights/diagnosticSettings/delete", "rg-payroll", "kv-payroll"],
    ["Microsoft.Network/networkSecurityGroups/securityRules/write", "rg-ops", "nsg-jump"], ["Microsoft.Compute/virtualMachines/write", "rg-ops", "vm-sync-02"],
    ["Microsoft.Compute/virtualMachines/write", "rg-ops", "vm-sync-03"], ["Microsoft.Compute/virtualMachines/runCommand/action", "rg-ops", "vm-jump01"],
    ["Microsoft.Compute/virtualMachines/runCommand/action", "rg-ops", "vm-jump01"], ["Microsoft.KeyVault/vaults/accessPolicies/write", "rg-payroll", "kv-payroll"],
    ["Microsoft.Compute/snapshots/write", "rg-ops", "snap-dc01-os"], ["Microsoft.Compute/snapshots/beginGetAccess/action", "rg-ops", "snap-dc01-os"],
  ];
  BURST.forEach(([op, rg, res], i) => azure(at(18, 2, 30 + Math.floor(i * 14 / BURST.length), (i * 23) % 60), SP, ATTACK_IP, op, rg, res));

  // ------------------------------------------------------------ endpoint network events: background and three odd destinations
  const HOSTS = [["WS-ALICE01", "Workstation", "alice.nguyen", "low"], ["WS-BOB01", "Workstation", "bob.okafor", "low"], ["WS-CAROL01", "Workstation", "carol.silva", "low"],
    ["WS-DEV03", "Workstation", "mo.haddad", "medium"], ["WS-QUINN01", "Workstation", "quinn.harper", "medium"], ["BLD-RUNNER01", "Server", "", "high"],
    ["BLD-RUNNER02", "Server", "", "high"], ["WEB-APP01", "Server", "", "high"], ["SRV-PAYSYNC01", "Server", "", "high"]];
  const EVERYDAY = [["msedge.exe", "192.0.2.201", 443, "https://telemetry.browser.example/ping"], ["teams.exe", "198.51.100.200", 443, "https://teams.chat.example/api"],
    ["vendorupdate.exe", "192.0.2.200", 443, "https://update.vendor.example/check"], ["git.exe", "10.20.1.30", 443, "https://git.corp.example/"]];
  for (const d of DAYS) {
    if (!weekday(d)) continue;
    for (const [host, type] of HOSTS) {
      if (type !== "Workstation") continue;
      for (let i = 0; i < 4; i++) { const [p, ip, port, url] = pick(EVERYDAY); conn(at(d, 8 + Math.floor(rnd() * 9), Math.floor(rnd() * 60), Math.floor(rnd() * 60)), host, p, ip, port, url); }
    }
    for (const r of ["BLD-RUNNER01", "BLD-RUNNER02"]) {
      conn(at(d, 13, 58), r, "git", "10.20.1.30", 443, "https://git.corp.example/");
      conn(at(d, 14, 0), r, "curl", "198.51.100.210", 443, "https://pkgs.mirror.example/simple/");
    }
    conn(at(d, 14, 20), "BLD-RUNNER01", "curl", "198.51.100.220", 443, "https://hooks.chat.example/build-status"); // approved: build notices to the team chat
    conn(at(d, 11, 5), "WEB-APP01", "java", "10.20.3.40", 5432, "");
  }
  for (const d of DAYS) conn(at(d, 3, 0, 20), "SRV-PAYSYNC01", "PayrollSync.exe", "198.51.100.230", 443, "https://management.cloud.example/");
  // 2026-11-16: two out-of-band callbacks from the public web server's java process
  conn(at(16, 13, 5, 12), "WEB-APP01", "java", "203.0.113.150", 80, "http://q7k2x9.oast-callback.example/");
  conn(at(16, 13, 7, 40), "WEB-APP01", "java", "203.0.113.150", 80, "http://zz81mf.oast-callback.example/a");
  // 2026-11-17: a reverse tunnel held open all working day from a developer workstation
  for (let m = 9 * 60; m <= 17 * 60; m += 10) conn(at(17, Math.floor(m / 60), m % 60, 3), "WS-DEV03", "tunnel-agent.exe", "203.0.113.160", 443, "https://edge-eu.tunnel-relay.example/");
  // 2026-11-17 late evening: a build step posts twice to a public webhook-capture inbox
  conn(at(17, 22, 41, 2), "BLD-RUNNER02", "curl", "203.0.113.140", 443, "https://hooks.webhook-inbox.example/7f3c9a1e");
  conn(at(17, 22, 41, 6), "BLD-RUNNER02", "curl", "203.0.113.140", 443, "https://hooks.webhook-inbox.example/7f3c9a1e");

  // ------------------------------------------------------------ context tables
  HOSTS.forEach(([name, type, user, crit]) => T.DeviceInfo.push({ DeviceName: name, DeviceType: type, PrimaryUser: user ? user + D : "", Criticality: crit }));
  PEOPLE.forEach((p) => T.IdentityInfo.push({ AccountUPN: p.upn, Department: p.dept, HomeCountry: "US", IsPrivileged: PRIV.has(p.upn), IsVIP: false }));
  [["corp_vpn", VPN, "ip", "Corporate VPN egress"],
   ["automation", RUNNER, "ip", "CI runner pool (deploy-pipeline, Key Rotation Runbook)"],
   ["automation", SP_HOME, "ip", "SRV-PAYSYNC01, home of the PayrollSync-Prod service principal"],
   ["egress_service", "webhook-inbox.example", "domain", "Public webhook-capture service: anyone with the link reads what is posted"],
   ["egress_service", "oast-callback.example", "domain", "Out-of-band interaction service: scanners and testers use it to confirm blind injection"],
   ["egress_service", "tunnel-relay.example", "domain", "Reverse-tunnel service: exposes an inside port to the internet"],
   ["approved_egress", "chat.example", "domain", "Team chat; build notices are approved (change CHG-0907)"],
  ].forEach(([Category, Item, ItemType, Note]) => T.Watchlist.push({ Category, Item, ItemType, Note }));

  // ------------------------------------------------------------ order, number, freeze
  const PREFIX = { SigninLogs: "CSI", AADServicePrincipalSignInLogs: "CSP", AuditLogs: "CAU", AzureActivity: "CAZ", DeviceNetworkEvents: "CNE", DeviceInfo: "CDV", IdentityInfo: "CID", Watchlist: "CWL" };
  const timeOf = (r) => r.TimeGenerated || r.Timestamp || "";
  for (const [name, rows] of Object.entries(T)) {
    rows.sort((a, b) => (timeOf(a) < timeOf(b) ? -1 : timeOf(a) > timeOf(b) ? 1 : 0));
    rows.forEach((r, i) => { r.RowId = `${PREFIX[name]}-${pad(i + 1, 5)}`; });
  }
  window.SLC_CLOUD = {
    name: "lab/cloud",
    notice: "Synthetic identity and cloud control-plane logs written for this console (cloudlab.js). No real tenant.",
    tables: T,
    // the facts the hunts rely on, for tests and for the page text
    story: { sprayIps: SPRAY.ips, sprayUa: SPRAY.ua, victim: VICTIM, sp: SP, spHome: SP_HOME, attackIp: ATTACK_IP, runner: RUNNER,
      egress: { webhook: "BLD-RUNNER02", oast: "WEB-APP01", tunnel: "WS-DEV03" } },
  };
})();
