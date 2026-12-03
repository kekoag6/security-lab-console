// Loads the guide pages (assets/homelab.js) and renders the index and every step of each bundled guide:
// the homelab guide and the detection-rag walkthrough. Usage: node guide_check.mjs [snapshot.json]
// (default: the built site/data/snapshot.js). Prints {guides: {page: {steps, rendered, error}}, failures}.
import { readFileSync } from "node:fs";
import vm from "node:vm";
const root = new URL("../../site/", import.meta.url);
const store = {};
const ctx = { window: {}, console, setTimeout: () => 0,
  localStorage: { getItem: (k) => store[k] ?? null, setItem: (k, v) => { store[k] = String(v); } } };
vm.createContext(ctx);
if (process.argv[2]) ctx.window.SNAPSHOT = JSON.parse(readFileSync(process.argv[2], "utf8"));
else vm.runInContext(readFileSync(new URL("data/snapshot.js", root), "utf8"), ctx);
vm.runInContext(readFileSync(new URL("assets/homelab.js", root), "utf8"), ctx);

const h = (tag, attrs, ...kids) => ({ tag, attrs: attrs || {}, kids: kids.flat(Infinity).filter((k) => k !== null && k !== undefined && k !== false) });
const text = (n) => (typeof n === "object" ? n.kids.map(text).join("") : String(n));
const links = (n, out = []) => { if (typeof n === "object") { if (n.attrs.href) out.push(n.attrs.href); n.kids.forEach((k) => links(k, out)); } return out; };
const state = { snap: ctx.window.SNAPSHOT };
const events = [];
const api = { h, state, render: () => {}, logEvent: (e) => events.push(e),
  term: (k, t) => t || k, chip: (kind, t) => h("span", { class: "chip " + kind }, t) };
const EXT = ctx.window.SLC_EXTS.reduce((acc, fn) => Object.assign(acc, fn({ ...api, ext: acc })), {});

const fails = [], guides = {};
for (const [page, stepKey, get] of [["homelab", "labStep", (s) => (s.homelab || {}).guide], ["ragwalk", "ragStep", (s) => (s.rag || {}).walkthrough]]) {
  if (typeof EXT[page] !== "function") { fails.push(`${page}: no view registered`); continue; }
  const g = get(state.snap);
  state[stepKey] = null;
  let index;
  try { index = EXT[page](); } catch (e) { fails.push(`${page}: index threw ${e.message}`); continue; }
  if (!g || g.error) { guides[page] = { steps: 0, rendered: 0, error: (g && g.error) || "absent" };
    if (!/not in this snapshot|left out of this build/.test(text(index))) fails.push(`${page}: no notice for a missing guide`); continue; }
  const all = g.parts.flatMap((p) => p.steps);
  const idx = new Set(links(index));
  let rendered = 0;
  for (const st of all) {
    if (!idx.has(`#/${page}/${st.id}`)) fails.push(`${page}: index has no link to ${st.id}`);
    state[stepKey] = st.id;
    try { const v = EXT[page](); if (text(v).includes(st.title)) rendered++; else fails.push(`${page}: step ${st.id} did not render its title`); }
    catch (e) { fails.push(`${page}: step ${st.id} threw ${e.message}`); }
  }
  state[stepKey] = null;
  guides[page] = { steps: all.length, rendered };
}
if (!EXT.lab || typeof EXT.lab.steps !== "function") fails.push("homelab: the lab API used by Career is missing");
if (events.some((e) => e.startsWith("lab-view:")) && events.some((e) => e.startsWith("ragwalk-view:")) === false && guides.ragwalk && guides.ragwalk.steps)
  fails.push("ragwalk: step views are not logged under their own prefix");
console.log(JSON.stringify({ guides, failures: fails }));
