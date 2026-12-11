// The checklist and the frameworks it maps to. Data lives in ../data so it can be read without code.

import { readFileSync } from "node:fs";
import { csvRow } from "./text.js";

const read = (name) => JSON.parse(readFileSync(new URL(`../data/${name}`, import.meta.url), "utf8"));

let cache = null;

/** Load and check the data files. Throws if the data is inconsistent. */
export function loadCatalog() {
  if (cache) return cache;
  const { frameworks, checked } = read("frameworks.json");
  const controls = read("controls.json");
  const fwById = new Map(frameworks.map((f) => [f.id, f]));
  const seen = new Set();
  for (const item of controls.items) {
    if (seen.has(item.id)) throw new Error(`Duplicate checklist item ${item.id}`);
    seen.add(item.id);
    if (!controls.areas[item.area]) throw new Error(`${item.id}: unknown area ${item.area}`);
    for (const s of item.scope) if (!controls.scopes[s]) throw new Error(`${item.id}: unknown scope ${s}`);
    for (const [fw, refs] of Object.entries(item.maps)) {
      const f = fwById.get(fw);
      if (!f || !f.mapped) throw new Error(`${item.id}: maps to unknown or unmapped framework ${fw}`);
      if (!Array.isArray(refs) || !refs.length) throw new Error(`${item.id}: empty mapping for ${fw}`);
    }
  }
  cache = Object.freeze({ checked, frameworks, fwById, scopes: controls.scopes, areas: controls.areas, items: controls.items });
  return cache;
}

/** A short label for one mapped control, such as "CSF PR.AA-03" or "JO-CTR 6b-2". */
export function refLabel(frameworkId, ref, lang = "en") {
  const f = loadCatalog().fwById.get(frameworkId);
  const note = f?.refNotes?.[ref]?.[lang];
  return `${f ? f.short : frameworkId} ${ref}${note ? ` (${note})` : ""}`;
}

/** All mapped control labels of an item, in framework order. */
export function itemRefs(item, frameworkIds, lang = "en") {
  const { frameworks } = loadCatalog();
  const out = [];
  for (const f of frameworks) {
    if (frameworkIds && !frameworkIds.includes(f.id)) continue;
    for (const ref of item.maps[f.id] ?? []) out.push(refLabel(f.id, ref, lang));
  }
  return out;
}

/** Check a list of framework ids or scopes given on the command line. */
export function checkFrameworks(ids) {
  const { fwById } = loadCatalog();
  for (const id of ids) {
    const f = fwById.get(id);
    if (!f) throw new Error(`Unknown framework: ${id}. Run "security-compliance-kit frameworks" to list them.`);
    if (!f.mapped) throw new Error(`${id} is listed for reference but not mapped in this version.`);
  }
  return ids;
}

export function checkScopes(scopes) {
  // "all" marks items for every business; it is not a situation a user chooses.
  const choices = Object.keys(loadCatalog().scopes).filter((s) => s !== "all");
  for (const s of scopes) if (!choices.includes(s)) throw new Error(`Unknown scope: ${s}. Use: ${choices.join(", ")}`);
  return scopes;
}

/**
 * Items for the given scopes and frameworks.
 * scopes: the user's situation; "all" items always apply. Empty or missing = every item.
 * frameworks: keep only items mapped to at least one of them.
 */
export function selectItems({ scopes, frameworks } = {}) {
  const { items } = loadCatalog();
  return items.filter((item) => {
    if (scopes?.length && !item.scope.some((s) => s === "all" || scopes.includes(s))) return false;
    if (frameworks?.length && !frameworks.some((f) => item.maps[f])) return false;
    return true;
  });
}

const HEAD = {
  en: { title: "Security checklist", id: "ID", item: "Item", do: "What to do", evidence: "Evidence to keep", controls: "Supports", scope: "Applies when" },
  ar: { title: "قائمة التحقق الأمنية", id: "الرمز", item: "البند", do: "ما المطلوب", evidence: "الدليل الذي يُحفظ", controls: "يدعم", scope: "ينطبق عندما" },
};

const NOTE = {
  en: "This checklist is a working aid. Ticking an item is not proof that a law or standard is met. The identifiers point to the official documents; read them for the exact requirement.",
  ar: "هذه القائمة أداة عمل. ووضع علامة على البند ليس دليلاً على استيفاء قانون أو معيار. وتشير الرموز إلى الوثائق الرسمية، فارجع إليها لمعرفة المتطلب بدقة.",
};

/** The checklist as Markdown in one language. */
export function checklistMarkdown(items, lang, { frameworks } = {}) {
  const { areas, scopes } = loadCatalog();
  const h = HEAD[lang];
  const lines = [`# ${h.title}`, "", NOTE[lang], ""];
  let area = null;
  for (const item of items) {
    if (item.area !== area) {
      area = item.area;
      lines.push(`## ${areas[area][lang]}`, "");
    }
    lines.push(`### ${item.id} ${item.title[lang]}`, "");
    lines.push(`- [ ] ${item.do[lang]}`);
    lines.push(`- **${h.evidence}:** ${item.evidence[lang]}`);
    lines.push(`- **${h.scope}:** ${item.scope.map((s) => scopes[s][lang]).join(lang === "ar" ? "، " : ", ")}`);
    lines.push(`- **${h.controls}:** ${itemRefs(item, frameworks, lang).join(lang === "ar" ? "، " : ", ") || "-"}`, "");
  }
  return lines.join("\n");
}

/** The checklist as CSV with both languages, one row per item. */
export function checklistCsv(items, { frameworks } = {}) {
  const rows = [csvRow(["id", "area", "scope", "title_en", "title_ar", "do_en", "do_ar", "evidence_en", "evidence_ar", "supports", "status", "evidence_location", "checked_on"])];
  for (const item of items) {
    rows.push(csvRow([item.id, item.area, item.scope.join(" "), item.title.en, item.title.ar, item.do.en, item.do.ar, item.evidence.en, item.evidence.ar, itemRefs(item, frameworks).join("; "), "", "", ""]));
  }
  return `${rows.join("\r\n")}\r\n`;
}

/** The frameworks as Markdown in one language. */
export function frameworksMarkdown(lang) {
  const { frameworks, checked } = loadCatalog();
  const t = lang === "ar"
    ? { title: "الأطر والمعايير", binds: "من تُلزم", reuse: "شروط الاستخدام", depth: "عمق الربط", version: "الإصدار", checked: `رُوجعت في ${checked}.` }
    : { title: "Frameworks", binds: "Who it binds", reuse: "Reuse", depth: "Mapping depth", version: "Version", checked: `Checked on ${checked}.` };
  const lines = [`# ${t.title}`, "", t.checked, ""];
  for (const f of frameworks) {
    lines.push(`## ${f.short}: ${f.name[lang]}`, "", `- ${t.version}: ${f.version}`, `- ${f.url}`, `- ${t.binds}: ${f.binds[lang]}`, `- ${t.reuse}: ${f.reuse[lang]}`, `- ${t.depth}: ${f.depth[lang]}`, "");
  }
  return lines.join("\n");
}
