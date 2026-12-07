/* Layout audit for the security lab console.
   Paste into the browser devtools console on any page of the console, then run:
     await slcAudit()                       // every page, at the current window width
   Resize the window (or use device emulation) and run again for each width you care about.
   It reports, per page:
     - text that overlaps other text (HTML and SVG chart labels)
     - text that escapes its chip, button, card or panel
     - SVG chart labels that run past the chart's edge
     - the page being wider than the window
     - with the SOP coach open: page text under the side coach, or content that cannot scroll clear
       of the docked coach
   Text is measured as it shows: clipped to any scrolling box (the Hunt table list, file previews), and
   folded <details> are opened first so their content is checked too. */
async function slcAudit(pages) {
  const R = "run-20261202T190336279401Z-baseline";
  pages = pages || ["shift", "sops/SOP-05", "overview", "triage", `triage/${R}/E04`, `investigate/${R}/A01/4`, "cases", "hunt/h05", "hunt/h15", "hunt/h16", "hunt/h18", "proof",
    "rag", "coverage", "homelab", "network", "toolbox", "scripts", "scripts/cradle", "scripts/sigma-ex01", "scripts/kql-ex01",
    "scripts/wazuh-setup", "write", "write/w02", "write/w05", "write/w08", "write/w09", "write/b01", "write/win03", "scripts/win-4625", "scripts/sysmon-implant", "winlogs", "write/pk01", "packets", "packets/handshake", "packets/dns", "packets/tls", "packets/download", "packets/beacon", "packets/scan", "learn"];
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const cls = (e) => (e.className && e.className.baseVal !== undefined ? e.className.baseVal : e.className) || "";
  const res = {};
  for (const pg of pages) {
    location.hash = "#/" + pg; await sleep(700); window.scrollTo(0, 0);
    document.querySelectorAll("main details").forEach((d) => { d.open = true; }); // check folded content too
    await sleep(50);
    const W = document.documentElement.clientWidth, boxes = [], issues = [];
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT); let n;
    while ((n = walker.nextNode())) {
      if (!n.textContent.trim()) continue;
      const p = n.parentElement;
      if (!p || p.closest("#tip,script,style,noscript,[hidden],.sr-only")) continue;
      if (p.closest("details:not([open])") && !p.closest("summary")) continue;
      const cs = getComputedStyle(p); if (cs.visibility === "hidden" || cs.display === "none") continue;
      const r = document.createRange(); r.selectNodeContents(n);
      for (const rc of r.getClientRects()) if (rc.width >= 2 && rc.height >= 2) boxes.push({ rc, el: p, t: n.textContent.trim().slice(0, 30) });
    }
    boxes.filter((b) => b.el.closest("svg")).forEach((b) => { const sr = b.el.closest("svg").getBoundingClientRect();
      if (b.rc.right > sr.right + 1 || b.rc.left < sr.left - 1 || b.rc.top < sr.top - 1 || b.rc.bottom > sr.bottom + 1) issues.push(`chart label past edge: "${b.t}"`); });
    // Clip each text box to every scrolling or clipping ancestor; drop it if nothing is left showing.
    const clip = (b) => { let { left, right, top, bottom } = b.rc;
      for (let e = b.el; e && e !== document.body; e = e.parentElement) { const cs = getComputedStyle(e);
        if (cs.overflowX !== "visible" || cs.overflowY !== "visible") { const r = e.getBoundingClientRect();
          left = Math.max(left, r.left); right = Math.min(right, r.right); top = Math.max(top, r.top); bottom = Math.min(bottom, r.bottom);
          if (right - left <= 1 || bottom - top <= 1) return null; } }
      return { ...b, rc: { left, right, top, bottom } }; };
    const vb = boxes.map(clip).filter(Boolean);
    for (let i = 0; i < vb.length; i++) for (let j = i + 1; j < vb.length; j++) {
      const a = vb[i], b = vb[j]; if (a.el === b.el) continue;
      const x = Math.min(a.rc.right, b.rc.right) - Math.max(a.rc.left, b.rc.left), y = Math.min(a.rc.bottom, b.rc.bottom) - Math.max(a.rc.top, b.rc.top);
      if (x > 3 && y > 3 && !!a.el.closest(".topbar,.nav,#coach") === !!b.el.closest(".topbar,.nav,#coach")) issues.push(`overlap: "${a.t}" and "${b.t}"`);
    }
    for (const bx of vb) {
      if (bx.el.closest("table.results,.schema")) continue;
      const box = bx.el.closest(".chip,.btn,.filter,.callbtn,.phasebtn,.invstep,.rowbtn,.mode,.stage,.tchip,.src,.cm-cell,.panel,.card,.brand,.daybtn,.coach-pill");
      if (!box) continue; const br = box.getBoundingClientRect();
      if (bx.rc.right > br.right + 2 || bx.rc.left < br.left - 2 || bx.rc.bottom > br.bottom + 2 || bx.rc.top < br.top - 2) issues.push(`escapes .${cls(box).split(" ").join(".")}: "${bx.t}"`);
    }
    const coach = document.querySelector("#coach:not([hidden]):not(.min)");
    if (coach) {
      const cr = coach.getBoundingClientRect(); const docked = cr.bottom >= innerHeight - 20 && cr.width > innerWidth * 0.5;
      if (!docked) vb.filter((b) => !b.el.closest("#coach,.topbar,.nav")).forEach((b) => {
        if (b.rc.top < innerHeight && b.rc.bottom > 0 && b.rc.right > cr.left + 1 && b.rc.left < cr.right - 1 && b.rc.bottom > cr.top + 1 && b.rc.top < cr.bottom - 1) issues.push(`under the coach: "${b.t}"`); });
      else { const pad = parseFloat(getComputedStyle(document.querySelector("main")).paddingBottom); if (pad < cr.height) issues.push(`page bottom padding ${pad}px is less than the docked coach (${Math.round(cr.height)}px)`); }
    }
    if (document.documentElement.scrollWidth > W + 1) issues.push(`page wider than the window: ${document.documentElement.scrollWidth}px`);
    if (issues.length) res[pg] = [...new Set(issues)].slice(0, 10);
  }
  console.log(Object.keys(res).length ? res : `clean at ${innerWidth}px`);
  return res;
}
