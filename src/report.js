// Evidence report: what was checked, what was found, item by item and per framework.
// It never states that anything is compliant or certified.

import { statSync } from "node:fs";
import { basename, isAbsolute, relative, resolve, sep } from "node:path";
import { loadCatalog, refLabel, selectItems } from "./catalog.js";
import { insideReal, isSecretName, runChecks } from "./evidence.js";
import { KIT_VERSION } from "./version.js";
import { escapeHtml, escapeMd, oneLine } from "./text.js";

export const ITEM_STATUSES = ["evidence-found", "declared-file", "declared", "partial", "contradiction", "gap", "no-evidence", "not-applicable", "not-answered"];

export const STATUS_LABELS = {
  "evidence-found": { en: "Evidence found by an automatic check", ar: "وُجد دليل بفحص تلقائي" },
  "declared-file": { en: "Self-declared, evidence file present (not opened)", ar: "إقرار ذاتي، وملف الدليل موجود (لم يُفتح)" },
  declared: { en: "Self-declared, not verified", ar: "إقرار ذاتي غير متحقق منه" },
  partial: { en: "Partly in place", ar: "مطبّق جزئياً" },
  contradiction: { en: "Answer and automatic check disagree", ar: "الإجابة تخالف نتيجة الفحص التلقائي" },
  gap: { en: "Gap", ar: "فجوة" },
  "no-evidence": { en: "No evidence found", ar: "لم يوجد دليل" },
  "not-applicable": { en: "Not applicable (declared)", ar: "لا ينطبق (بإقرار)" },
  "not-answered": { en: "Not answered", ar: "لم يُجب عنه" },
};

const CHECK_LABELS = {
  pass: { en: "found", ar: "موجود" },
  fail: { en: "problem", ar: "مشكلة" },
  absent: { en: "not found", ar: "غير موجود" },
  "n/a": { en: "not applicable", ar: "لا ينطبق" },
  "not-checked": { en: "not checked", ar: "لم يُفحص" },
};

export const DISCLAIMER = {
  en: "This report lists the evidence that was checked and what was found. It is not an audit, not a certification, and not a statement that any law, regulation or standard is met. Self-declared answers were not verified. Ask a qualified auditor or lawyer before relying on it.",
  ar: "يسرد هذا التقرير الأدلة التي فُحصت وما وُجد منها. وليس تدقيقاً ولا شهادة ولا إقراراً باستيفاء أي قانون أو نظام أو معيار. والإجابات الذاتية لم يُتحقق منها. استشر مدققاً أو محامياً مؤهلاً قبل الاعتماد عليه.",
};

const ANSWER_STATUSES = ["yes", "partial", "no", "na"];

/** Check an answers object. Returns { errors, warnings }. */
export function validateAnswers(answers) {
  const errors = [];
  const warnings = [];
  const { items, scopes } = loadCatalog();
  if (!answers || typeof answers !== "object" || Array.isArray(answers)) return { errors: ["The answers file must be a JSON object."], warnings };
  if (answers.scope !== undefined) {
    if (!Array.isArray(answers.scope)) errors.push('"scope" must be a list, for example ["website", "software"].');
    else for (const s of answers.scope) if (!scopes[s]) errors.push(`Unknown scope "${s}". Use: ${Object.keys(scopes).join(", ")}.`);
  }
  if (answers.date !== undefined && !/^\d{4}-\d{2}-\d{2}$/.test(String(answers.date))) errors.push('"date" must be YYYY-MM-DD.');
  const list = answers.answers ?? {};
  if (typeof list !== "object" || Array.isArray(list)) {
    errors.push('"answers" must be an object keyed by item ID, for example { "PRT-01": { "status": "yes" } }.');
    return { errors, warnings };
  }
  const ids = new Set(items.map((i) => i.id));
  for (const [id, a] of Object.entries(list)) {
    if (!ids.has(id)) {
      warnings.push(`Answer for unknown item ${id} was ignored.`);
      continue;
    }
    if (!a || typeof a !== "object" || !ANSWER_STATUSES.includes(a.status)) errors.push(`${id}: "status" must be one of ${ANSWER_STATUSES.join(", ")}.`);
    for (const k of ["evidence", "note"]) if (a && a[k] !== undefined && typeof a[k] !== "string") errors.push(`${id}: "${k}" must be text.`);
  }
  return { errors, warnings };
}

/**
 * Where an answer's evidence points. A relative path inside the project folder is checked for existence only;
 * it is never opened. Links and junctions must stay inside the folder, and a folder (or the project root) is not
 * accepted as evidence. Returns { kind: "file" | "missing-file" | "directory" | "secret-name" | "outside" | "text" | "link", value }.
 */
export function locateEvidence(dir, value) {
  const v = oneLine(value ?? "");
  if (!v) return null;
  if (/^https?:\/\//i.test(v)) return { kind: "link", value: v };
  if (/^[a-z][a-z0-9+.-]*:/i.test(v) && !/^[a-z]:[\\/]/i.test(v)) return { kind: "text", value: v };
  const looksLikePath = v === "." || v === ".." || /[\\/]/.test(v) || /\.[A-Za-z0-9]{1,8}$/.test(v);
  if (!looksLikePath || /\s{2,}/.test(v)) return { kind: "text", value: v };
  if (isAbsolute(v)) return { kind: "outside", value: v };
  const full = resolve(dir, v);
  const rel = relative(resolve(dir), full);
  if (rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) return { kind: "outside", value: v };
  if (isSecretName(full)) return { kind: "secret-name", value: v };
  let st;
  try {
    st = statSync(full);
  } catch {
    return { kind: "missing-file", value: v };
  }
  const real = insideReal(dir, full);
  if (!real) return { kind: "outside", value: v };
  if (isSecretName(real)) return { kind: "secret-name", value: v };
  if (!st.isFile()) return { kind: "directory", value: v };
  return { kind: "file", value: v };
}

/**
 * One status per item. The first rule that matches decides (the same order is written in the README).
 * Only an automatic check can give "evidence-found"; a file named in an answer is not opened, so it stays a declaration.
 */
export function decide(item, checks, answer, located) {
  const autos = item.auto.map((id) => checks[id]).filter((c) => c && ["pass", "fail", "absent"].includes(c.status));
  const fail = autos.some((c) => c.status === "fail");
  const anyPass = autos.some((c) => c.status === "pass");
  const allPass = autos.length > 0 && autos.every((c) => c.status === "pass");
  const a = answer?.status;
  if (fail && a === "yes") return "contradiction";
  if (fail) return "gap";
  if (a === "no" && anyPass) return "contradiction";
  if (a === "no") return "gap";
  if (a === "na") return "not-applicable";
  if (a === "partial") return "partial";
  if (allPass) return "evidence-found";
  if (a === "yes") return located?.kind === "file" ? "declared-file" : "declared";
  if (anyPass) return "partial";
  if (autos.length) return "no-evidence";
  return "not-answered";
}

const counts = (list) => Object.fromEntries(ITEM_STATUSES.map((s) => [s, list.filter((x) => x.status === s).length]));

/**
 * Build the report object.
 * options: { answers, now, frameworks: [ids], scopes: [ids], securityTxt, git }
 */
export function buildReport(dir, options = {}) {
  const catalog = loadCatalog();
  const answers = options.answers ?? null;
  const now = options.now ?? new Date();
  const scopes = options.scopes?.length ? options.scopes : answers?.scope ?? [];
  const fwIds = options.frameworks?.length ? options.frameworks : catalog.frameworks.filter((f) => f.mapped).map((f) => f.id);
  const checkList = runChecks(dir, { now, securityTxt: options.securityTxt, git: options.git });
  const checks = Object.fromEntries(checkList.map((c) => [c.id, c]));
  const items = selectItems({ scopes, frameworks: fwIds }).map((item) => {
    const answer = answers?.answers?.[item.id] ?? null;
    const located = answer ? locateEvidence(dir, answer.evidence) : null;
    return {
      id: item.id,
      area: item.area,
      title: item.title,
      status: decide(item, checks, answer, located),
      checks: item.auto.filter((id) => checks[id]).map((id) => ({ id, status: checks[id].status })),
      answer: answer ? { status: answer.status, note: answer.note ? oneLine(answer.note) : null } : null,
      evidence: located,
      refs: Object.fromEntries(fwIds.filter((f) => item.maps[f]).map((f) => [f, item.maps[f]])),
    };
  });
  const frameworks = fwIds.map((id) => {
    const f = catalog.fwById.get(id);
    const mapped = items.filter((i) => i.refs[id]);
    const byRef = new Map();
    for (const i of mapped) for (const ref of i.refs[id]) byRef.set(ref, [...(byRef.get(ref) ?? []), { id: i.id, status: i.status }]);
    return { id, short: f.short, name: f.name, url: f.url, depth: f.depth, items: mapped.length, counts: counts(mapped), refs: [...byRef].map(([ref, list]) => ({ ref, label: refLabel(id, ref), labelAr: refLabel(id, ref, "ar"), items: list })) };
  });
  return {
    tool: "security-compliance-kit",
    version: KIT_VERSION,
    generated: now.toISOString(),
    folder: basename(resolve(dir)),
    organisation: answers?.organisation ? oneLine(answers.organisation) : null,
    assessedBy: answers?.assessedBy ? oneLine(answers.assessedBy) : null,
    assessmentDate: answers?.date ?? null,
    scopes,
    checks: checkList,
    items,
    counts: counts(items),
    frameworks,
    unmapped: catalog.frameworks.filter((f) => !f.mapped).map((f) => ({ id: f.id, short: f.short, name: f.name, url: f.url })),
    disclaimer: DISCLAIMER,
  };
}

/** True when an item has a gap or a contradiction, for --fail-on-gap. */
export const hasGap = (report) => report.counts.gap > 0 || report.counts.contradiction > 0;

const T = {
  en: {
    title: "Security evidence report", folder: "Folder", org: "Organisation", by: "Assessed by", date: "Assessment date", generated: "Generated", scope: "Scope", allScopes: "all items (no scope given)",
    summary: "Summary", checks: "Automatic checks", check: "Check", result: "Result", details: "Details", items: "Checklist items", item: "Item", status: "Status", answer: "Answer", evidence: "Evidence", note: "Note",
    perFw: "By framework", control: "Control", unmapped: "Listed but not mapped in this version", count: "Items", tool: "Made with security-compliance-kit",
    related: "Checklist items related to this control", ev: { file: "file found in the folder (not opened)", directory: "a folder, not a file, so not used", "missing-file": "file not found", "secret-name": "named like a secret, so not used", outside: "outside the folder, not checked", text: "note (not verified)", link: "link (not opened)" },
  },
  ar: {
    title: "تقرير الأدلة الأمنية", folder: "المجلد", org: "المنشأة", by: "أعدّه", date: "تاريخ التقييم", generated: "تاريخ الإنشاء", scope: "النطاق", allScopes: "كل البنود (لم يُحدَّد نطاق)",
    summary: "الملخص", checks: "الفحوص التلقائية", check: "الفحص", result: "النتيجة", details: "التفاصيل", items: "بنود القائمة", item: "البند", status: "الحالة", answer: "الإجابة", evidence: "الدليل", note: "ملاحظة",
    perFw: "حسب الإطار", control: "الضابط", unmapped: "مذكورة لكنها غير مربوطة في هذا الإصدار", count: "عدد البنود", tool: "أُعدّ بأداة security-compliance-kit",
    related: "بنود القائمة المرتبطة بهذا الضابط", ev: { file: "ملف موجود في المجلد (لم يُفتح)", directory: "مجلد لا ملف، فلم يُستعمل", "missing-file": "الملف غير موجود", "secret-name": "اسمه يشبه الأسرار فلم يُستعمل", outside: "خارج المجلد ولم يُفحص", text: "ملاحظة (غير متحقق منها)", link: "رابط (لم يُفتح)" },
  },
};

const ANSWER_LABELS = { yes: { en: "yes", ar: "نعم" }, partial: { en: "partly", ar: "جزئياً" }, no: { en: "no", ar: "لا" }, na: { en: "not applicable", ar: "لا ينطبق" } };

function markdownOne(r, lang) {
  const t = T[lang];
  const lines = [`# ${t.title}`, "", `> ${r.disclaimer[lang]}`, ""];
  lines.push(`- ${t.folder}: ${escapeMd(r.folder)}`);
  if (r.organisation) lines.push(`- ${t.org}: ${escapeMd(r.organisation)}`);
  if (r.assessedBy) lines.push(`- ${t.by}: ${escapeMd(r.assessedBy)}`);
  if (r.assessmentDate) lines.push(`- ${t.date}: ${escapeMd(r.assessmentDate)}`);
  lines.push(`- ${t.generated}: ${r.generated}`, `- ${t.scope}: ${r.scopes.length ? r.scopes.join(", ") : t.allScopes}`, "");
  lines.push(`## ${t.summary}`, "", `| ${t.status} | ${t.count} |`, "|---|---|");
  for (const s of ITEM_STATUSES) lines.push(`| ${STATUS_LABELS[s][lang]} | ${r.counts[s]} |`);
  lines.push("", `## ${t.checks}`, "", `| ${t.check} | ${t.result} | ${t.details} |`, "|---|---|---|");
  for (const c of r.checks) lines.push(`| ${c.id} | ${CHECK_LABELS[c.status][lang]} | ${escapeMd(c[lang])}${c.details.length ? `<br>${c.details.map(escapeMd).join("<br>")}` : ""} |`);
  lines.push("", `## ${t.items}`, "", `| ${t.item} | ${t.status} | ${t.answer} | ${t.evidence} |`, "|---|---|---|---|");
  for (const i of r.items) {
    const ans = i.answer ? `${ANSWER_LABELS[i.answer.status]?.[lang] ?? ""}${i.answer.note ? `: ${escapeMd(i.answer.note)}` : ""}` : "-";
    const auto = i.checks.map((c) => `${c.id}: ${CHECK_LABELS[c.status][lang]}`);
    const ev = i.evidence ? [`${escapeMd(i.evidence.value)} (${t.ev[i.evidence.kind]})`] : [];
    lines.push(`| ${i.id} ${escapeMd(i.title[lang])} | ${STATUS_LABELS[i.status][lang]} | ${ans} | ${[...auto, ...ev].join("<br>") || "-"} |`);
  }
  lines.push("", `## ${t.perFw}`, "");
  for (const f of r.frameworks) {
    lines.push(`### ${f.short}: ${f.name[lang]}`, "", `${f.url}`, "", f.depth[lang], "");
    lines.push(ITEM_STATUSES.filter((s) => f.counts[s]).map((s) => `${STATUS_LABELS[s][lang]}: ${f.counts[s]}`).join(" · ") || "-", "");
    lines.push(`| ${t.control} | ${t.related} |`, "|---|---|");
    for (const ref of f.refs) lines.push(`| ${escapeMd(lang === "ar" ? ref.labelAr : ref.label)} | ${ref.items.map((x) => `${x.id} (${STATUS_LABELS[x.status][lang]})`).join(", ")} |`);
    lines.push("");
  }
  if (r.unmapped.length) {
    lines.push(`## ${t.unmapped}`, "");
    for (const f of r.unmapped) lines.push(`- ${f.short}: ${f.name[lang]} (${f.url})`);
    lines.push("");
  }
  lines.push(`${t.tool} ${r.version}.`, "");
  return lines.join("\n");
}

/** The report as Markdown: "en", "ar" or "both" (English, then Arabic). */
export function reportMarkdown(r, lang = "both") {
  if (lang === "both") return `${markdownOne(r, "en")}\n---\n\n<div dir="rtl" lang="ar">\n\n${markdownOne(r, "ar")}\n</div>\n`;
  return lang === "ar" ? `<div dir="rtl" lang="ar">\n\n${markdownOne(r, "ar")}\n</div>\n` : markdownOne(r, "en");
}

function htmlOne(r, lang) {
  const t = T[lang];
  const e = escapeHtml;
  const cls = (s) => `s-${s}`;
  const parts = [`<section lang="${lang}" dir="${lang === "ar" ? "rtl" : "ltr"}">`, `<h1>${e(t.title)}</h1>`, `<p class="note">${e(r.disclaimer[lang])}</p>`, "<ul>"];
  parts.push(`<li>${e(t.folder)}: ${e(r.folder)}</li>`);
  if (r.organisation) parts.push(`<li>${e(t.org)}: ${e(r.organisation)}</li>`);
  if (r.assessedBy) parts.push(`<li>${e(t.by)}: ${e(r.assessedBy)}</li>`);
  if (r.assessmentDate) parts.push(`<li>${e(t.date)}: ${e(r.assessmentDate)}</li>`);
  parts.push(`<li>${e(t.generated)}: ${e(r.generated)}</li>`, `<li>${e(t.scope)}: ${e(r.scopes.length ? r.scopes.join(", ") : t.allScopes)}</li>`, "</ul>");
  parts.push(`<h2>${e(t.summary)}</h2><table><tr><th>${e(t.status)}</th><th>${e(t.count)}</th></tr>`);
  for (const s of ITEM_STATUSES) parts.push(`<tr><td class="${cls(s)}">${e(STATUS_LABELS[s][lang])}</td><td>${r.counts[s]}</td></tr>`);
  parts.push(`</table><h2>${e(t.checks)}</h2><table><tr><th>${e(t.check)}</th><th>${e(t.result)}</th><th>${e(t.details)}</th></tr>`);
  for (const c of r.checks) parts.push(`<tr><td>${e(c.id)}</td><td>${e(CHECK_LABELS[c.status][lang])}</td><td>${e(c[lang])}${c.details.map((d) => `<br><code>${e(d)}</code>`).join("")}</td></tr>`);
  parts.push(`</table><h2>${e(t.items)}</h2><table><tr><th>${e(t.item)}</th><th>${e(t.status)}</th><th>${e(t.answer)}</th><th>${e(t.evidence)}</th></tr>`);
  for (const i of r.items) {
    const ans = i.answer ? `${e(ANSWER_LABELS[i.answer.status]?.[lang] ?? "")}${i.answer.note ? `: ${e(i.answer.note)}` : ""}` : "-";
    const ev = [...i.checks.map((c) => `${e(c.id)}: ${e(CHECK_LABELS[c.status][lang])}`), ...(i.evidence ? [`${e(i.evidence.value)} (${e(t.ev[i.evidence.kind])})`] : [])];
    parts.push(`<tr><td>${e(i.id)} ${e(i.title[lang])}</td><td class="${cls(i.status)}">${e(STATUS_LABELS[i.status][lang])}</td><td>${ans}</td><td>${ev.join("<br>") || "-"}</td></tr>`);
  }
  parts.push(`</table><h2>${e(t.perFw)}</h2>`);
  for (const f of r.frameworks) {
    parts.push(`<details><summary>${e(f.short)}: ${e(f.name[lang])} (${f.items})</summary><p>${e(f.url)}<br>${e(f.depth[lang])}</p><table><tr><th>${e(t.control)}</th><th>${e(t.related)}</th></tr>`);
    for (const ref of f.refs) parts.push(`<tr><td>${e(lang === "ar" ? ref.labelAr : ref.label)}</td><td>${ref.items.map((x) => `${e(x.id)} <span class="${cls(x.status)}">${e(STATUS_LABELS[x.status][lang])}</span>`).join(", ")}</td></tr>`);
    parts.push("</table></details>");
  }
  if (r.unmapped.length) parts.push(`<h2>${e(t.unmapped)}</h2><ul>${r.unmapped.map((f) => `<li>${e(f.short)}: ${e(f.name[lang])} (${e(f.url)})</li>`).join("")}</ul>`);
  parts.push(`<p class="small">${e(t.tool)} ${e(r.version)}.</p></section>`);
  return parts.join("\n");
}

const CSS = `body{font-family:system-ui,"Segoe UI",Tahoma,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;color:#1b1b1b;line-height:1.5}
table{border-collapse:collapse;width:100%;margin:.5rem 0 1.5rem}th,td{border:1px solid #c9c9c9;padding:.35rem .5rem;vertical-align:top;text-align:start}
th{background:#f1f1f1}.note{background:#fff7e0;border:1px solid #e0c060;padding:.6rem}.small{color:#555;font-size:.9em}
.s-evidence-found{color:#0b6b2e}.s-gap,.s-contradiction{color:#a3171b;font-weight:600}.s-declared,.s-declared-file,.s-partial{color:#7a5300}.s-no-evidence,.s-not-answered{color:#444}
code{font-size:.85em;word-break:break-all}hr{margin:3rem 0}@media print{details{display:block}details>*{display:block}}`;

/** The report as one HTML page: "en", "ar" or "both". No scripts and no outside resources. */
export function reportHtml(r, lang = "both") {
  const body = lang === "both" ? `${htmlOne(r, "en")}\n<hr>\n${htmlOne(r, "ar")}` : htmlOne(r, lang);
  const dir = lang === "ar" ? "rtl" : "ltr";
  return `<!DOCTYPE html>\n<html lang="${lang === "ar" ? "ar" : "en"}" dir="${dir}">\n<head>\n<meta charset="utf-8">\n<meta name="viewport" content="width=device-width, initial-scale=1">\n<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">\n<title>${escapeHtml(T[lang === "ar" ? "ar" : "en"].title)}</title>\n<style>${CSS}</style>\n</head>\n<body>\n${body}\n</body>\n</html>\n`;
}
