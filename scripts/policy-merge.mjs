#!/usr/bin/env node
// policy-merge.mjs - three-way merge of one vendored rule set, by rule id.
// Used by scripts/refresh-policies.sh; reads JSON only, runs nothing.
//
// Usage: node scripts/policy-merge.mjs <base.json> <theirs.json> <ours.json> [<out.json>]
//   base    the upstream release policies/.upstream-version names
//   theirs  the newer upstream release
//   ours    the vendored file (upstream plus the local edits README.md lists)
//   out     where to write the merge (nothing is written without it)
//
// Per id: an upstream change is taken where ours equals the base; a local
// edit is kept where upstream did not change the rule; both changed (and
// differently) is a conflict, and ours is kept. Prints one line per change and
// a last line `summary <taken> <kept> <conflicts>`. Exit 0, or 2 on bad input.
import { readFileSync, writeFileSync } from "node:fs";

const [basePath, theirsPath, oursPath, outPath] = process.argv.slice(2);
if (!basePath || !theirsPath || !oursPath) {
  console.error("usage: policy-merge.mjs <base.json> <theirs.json> <ours.json> [<out.json>]");
  process.exit(2);
}

function load(path) {
  let rules;
  try {
    rules = JSON.parse(readFileSync(path, "utf8"));
  } catch (e) {
    console.error(`policy-merge: ${path}: ${e.message}`);
    process.exit(2);
  }
  if (!Array.isArray(rules) || rules.some((r) => !r || typeof r.id !== "string" || typeof r.pattern !== "string")) {
    console.error(`policy-merge: ${path} is not a list of rules with an id and a pattern`);
    process.exit(2);
  }
  const byId = new Map();
  for (const r of rules) {
    if (byId.has(r.id)) {
      console.error(`policy-merge: ${path}: duplicate id ${r.id}`);
      process.exit(2);
    }
    byId.set(r.id, r);
  }
  return { rules, byId };
}

// Key order does not make two rules different.
const canon = (r) =>
  r === undefined ? undefined : JSON.stringify(Object.fromEntries(Object.entries(r).sort(([a], [b]) => (a < b ? -1 : 1))));
const same = (a, b) => canon(a) === canon(b);

const base = load(basePath);
const theirs = load(theirsPath);
const ours = load(oursPath);
const out = [];
const placed = new Set();
let taken = 0;
let kept = 0;
let conflicts = 0;

function decide(id) {
  const b = base.byId.get(id);
  const t = theirs.byId.get(id);
  const o = ours.byId.get(id);
  if (same(t, b)) {
    // Upstream left it alone: ours stands (a local edit, or the same rule).
    if (o !== undefined && !same(o, b)) {
      kept++;
      console.log(`kept-local ${id}`);
    }
    return o;
  }
  if (same(o, b)) {
    // Only upstream changed it: added, changed or removed.
    taken++;
    console.log(`${b === undefined ? "added" : t === undefined ? "removed" : "changed"} ${id}`);
    return t;
  }
  if (same(o, t)) return o;
  conflicts++;
  console.log(`conflict ${id}: upstream ${t === undefined ? "removed" : "changed"} a rule with a local edit; the local one is kept`);
  return o;
}

for (const r of theirs.rules) {
  const rule = decide(r.id);
  placed.add(r.id);
  if (rule !== undefined) out.push(rule);
}
// Rules upstream no longer has (removed, or local ones), in our order.
for (const r of ours.rules) {
  if (placed.has(r.id)) continue;
  placed.add(r.id);
  const rule = base.byId.has(r.id) ? decide(r.id) : r;
  if (!base.byId.has(r.id)) console.log(`local ${r.id}`);
  if (rule !== undefined) out.push(rule);
}
if (outPath) writeFileSync(outPath, JSON.stringify(out, null, 2) + "\n");
console.log(`summary ${taken} ${kept} ${conflicts}`);
