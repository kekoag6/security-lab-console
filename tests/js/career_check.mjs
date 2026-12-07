// Checks the Career content and the bundled homelab guide against everything they refer to.
import { readFileSync } from "node:fs";
import vm from "node:vm";
const root = new URL("../../site/", import.meta.url);
const ctx = { window: {}, atob, TextDecoder, console };
vm.createContext(ctx);
for (const f of ["data/snapshot.js", "assets/hunts.js", "assets/mentor.js", "assets/scripts.js", "assets/write.js", "assets/career.js"])
  vm.runInContext(readFileSync(new URL(f, root), "utf8"), ctx);
const W = ctx.window, S = W.SNAPSHOT, C = W.SLC_CAREER;
const fails = [];
const PAGES = ["overview", "shift", "triage", "investigate", "cases", "hunt", "rag", "coverage", "homelab", "ragwalk", "network", "packets", "toolbox", "sops", "scripts", "write", "winlogs", "learn", "career", "brief"];
const g = S.homelab.guide;
if (!g || g.error) fails.push("the lab guide is missing from the snapshot: " + (g && g.error));
const parts = new Set((g && g.parts || []).map((p) => p.id));
const stepIds = new Set((g && g.parts || []).flatMap((p) => p.steps.map((s) => s.id)));
const guideSkills = new Set(Object.keys((g && g.skills) || {}));
const skills = new Set([...guideSkills, ...Object.keys(C.CONSOLE_SKILLS)]);
const hunts = new Set(W.HUNTS.map((x) => x.id)), writes = new Set(W.SLC_WRITE.EXERCISES.map((x) => x.id));
const lessons = new Set(W.SLC_SCRIPT_LESSONS.map((x) => x.id)), sops = new Set(W.SLC_MENTOR_DATA.SOPS.map((x) => x.id));
const ds = S.triage.datasets;
const tiers = C.TIERS.map((t) => t.id);
const ids = new Set();
for (const p of C.PROJECTS) {
  const w = "project " + p.id;
  if (ids.has(p.id)) fails.push(w + ": duplicate id"); ids.add(p.id);
  if (!tiers.includes(p.tier) || p.tier === "onboarding") fails.push(w + ": bad tier " + p.tier);
  if (!p.title || !p.ticket || !p.why || !p.tasks.length) fails.push(w + ": incomplete");
  for (const k of p.skills) if (!skills.has(k)) fails.push(`${w}: unknown skill ${k}`);
  for (const t of p.tasks) {
    const c = t.check || {};
    if (!t.href || !PAGES.includes(t.href.replace(/^#\//, "").split("/")[0])) fails.push(`${w}: bad link ${t.href}`);
    if (c.hunt && !hunts.has(c.hunt)) fails.push(`${w}: unknown hunt ${c.hunt}`);
    if (c.write && !writes.has(c.write)) fails.push(`${w}: unknown exercise ${c.write}`);
    if (c.script && !lessons.has(c.script)) fails.push(`${w}: unknown lesson ${c.script}`);
    if (c.sop && !sops.has(c.sop)) fails.push(`${w}: unknown SOP ${c.sop}`);
    if (c.visit && !PAGES.includes(c.visit)) fails.push(`${w}: unknown page ${c.visit}`);
    if (c.inv && !ds.data.alerts[c.inv]) fails.push(`${w}: unknown alert ${c.inv}`);
    if (c.invDs && (!ds[c.invDs.ds] || Object.values(ds[c.invDs.ds].alerts).filter((a) => !c.invDs.types || c.invDs.types.includes(a.AlertType)).length < c.invDs.n)) fails.push(`${w}: data set ${c.invDs.ds} cannot supply ${c.invDs.n} alerts${c.invDs.types ? " of " + c.invDs.types : ""}`);
    for (const sid of c.labSteps || []) if (!stepIds.has(sid)) fails.push(`${w}: unknown homelab step ${sid}`);
    if (t.href.startsWith("#/homelab/") && !stepIds.has(t.href.split("/")[2])) fails.push(`${w}: link to unknown homelab step ${t.href}`);
    for (const lp of [c.labPart, ...(c.labParts || [])].filter(Boolean)) if (!parts.has(lp)) fails.push(`${w}: unknown homelab part ${lp}`);
    if (!Object.keys(c).length) fails.push(`${w}: task without a check`);
  }
}
for (const t of C.TIERS.slice(1, -1)) if (!C.PROJECTS.some((p) => p.tier === t.id && p.core)) fails.push(`tier ${t.id} has no core project, so promotion would be automatic`);
for (const [k, id] of C.DRILLS) if (!(k === "hunt" ? hunts : writes).has(id)) fails.push(`drill ${k} ${id} does not exist`);
for (const [t, list] of Object.entries(C.QUEUE_DS)) for (const d of list) if (!ds[d]) fails.push(`queue for ${t}: unknown data set ${d}`);
for (const t of tiers) if (!C.QUEUE_DS[t]) fails.push(`tier ${t} has no shift queue`);
for (const t of Object.keys(C.QUEUE_TYPES)) if (!tiers.includes(t)) fails.push(`queue types for unknown tier ${t}`);
// the guide: every step has what the page renders, and refers to known places and skills
let steps = 0;
for (const p of (g && g.parts) || []) for (const s of p.steps) {
  steps++;
  if (!s.title || !s.where) fails.push(`guide step ${s.id}: no title or place`);
  if (!(g.places || {})[s.where]) fails.push(`guide step ${s.id}: unknown place ${s.where}`);
  for (const k of s.skills) if (!guideSkills.has(k)) fails.push(`guide step ${s.id}: unknown skill ${k}`);
  if (!["done", "current", "todo"].includes(s.status)) fails.push(`guide step ${s.id}: bad status`);
}
console.log(JSON.stringify({ projects: C.PROJECTS.length, tiers: C.TIERS.length, guideSteps: steps, failures: fails }));
process.exitCode = fails.length ? 1 : 0;
