// Renders the Daily brief page from a briefs JSON file (argv[2]) with a stub h() and checks the markdown
// subset and that nothing from a brief becomes HTML. Prints {rendered, failures}.
import { readFileSync } from "node:fs";
import vm from "node:vm";
const root = new URL("../../site/", import.meta.url);
const ctx = { window: {}, console };
vm.createContext(ctx);
ctx.window.SLC_BRIEFS = JSON.parse(readFileSync(process.argv[2], "utf8"));
vm.runInContext(readFileSync(new URL("assets/briefs.js", root), "utf8"), ctx);
const h = (tag, attrs, ...kids) => ({ tag, attrs: attrs || {}, kids: kids.flat(Infinity).filter((k) => k !== null && k !== undefined && k !== false) });
const text = (n) => (typeof n === "object" ? n.kids.map(text).join("") : String(n));
const tags = (n, out = []) => { if (typeof n === "object") { out.push(n.tag); n.kids.forEach((k) => tags(k, out)); } return out; };
const find = (n, pred, out = []) => { if (typeof n === "object") { if (pred(n)) out.push(n); n.kids.forEach((k) => find(k, pred, out)); } return out; };
const state = { page: "brief", briefDate: null };
const EXT = ctx.window.SLC_EXTS.reduce((acc, fn) => Object.assign(acc, fn({ h, state, render: () => {}, ext: acc })), {});
const fails = [];
const check = (cond, msg) => { if (!cond) fails.push(msg); };
const briefs = ctx.window.SLC_BRIEFS.briefs;
const rendered = {};
for (const b of briefs) {
  state.briefDate = b.date;
  const v = EXT.brief();
  const t = text(v);
  rendered[b.date] = { error: !!b.error, tags: [...new Set(tags(v))].sort(), text: t, sections: find(v, (n) => n.tag === "section").length };
  check(find(v, (n) => n.attrs["aria-current"] === "page" && n.attrs.href === "#/brief/" + b.date).length === 1, `${b.date}: day link not marked current`);
  check(find(v, (n) => n.tag === "a" && /^#\/brief\//.test(n.attrs.href || "")).length === briefs.length, `${b.date}: not every day is linked`);
  for (const n of find(v, () => true)) for (const k of Object.keys(n.attrs)) check(!/html/i.test(k), `${b.date}: element with an ${k} attribute`);
}
state.briefDate = "1999-01-01";
check(text(EXT.brief()).includes(briefs[0].title || briefs[0].date) || !!briefs[0].error, "an unknown date does not fall back to the newest brief");
console.log(JSON.stringify({ rendered, failures: fails }));
