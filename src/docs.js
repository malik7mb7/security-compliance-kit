// Draft documents from a small profile file: SECURITY.md, security.txt, policies, checklist and report form.
// Every document says which checklist items and controls it supports. Nothing here is legal advice.

import { mkdirSync, readFileSync, realpathSync } from "node:fs";
import { dirname, resolve, sep } from "node:path";
import { itemRefs, loadCatalog, selectItems, checkFrameworks, checkScopes, checklistCsv, checklistMarkdown } from "./catalog.js";
import { insideReal } from "./evidence.js";
import { buildSecurityTxt, validateSecurityTxt } from "./securitytxt.js";
import { planWrite, stamp, writeOut } from "./stamp.js";
import { render } from "./template.js";
import { csvRow, escapeHtml, isoDay, oneLine } from "./text.js";
import { KIT_VERSION } from "./version.js";

/** Written into every generated file; a file without it is never overwritten unless forced. */
export const MARKER = "security-compliance-kit";

const tpl = (name) => readFileSync(new URL(`../templates/${name}`, import.meta.url), "utf8");

const EMAIL = /^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/;
const TIMELINE_DEFAULTS = { ack: 7, triage: 14, update: 30, fix: 90, embargo: 90 };

const isHttps = (v) => {
  try {
    const u = new URL(v);
    return u.protocol === "https:" && !u.username && !u.password;
  } catch {
    return false;
  }
};

const bilingual = (v) => v && typeof v === "object" && typeof v.en === "string" && v.en.trim() && typeof v.ar === "string" && v.ar.trim();

/** Check a profile object. Returns { errors, warnings, profile } with defaults filled in. */
export function checkProfile(input) {
  const errors = [];
  if (!input || typeof input !== "object" || Array.isArray(input)) return { errors: ["The profile must be a JSON object."], warnings: [], profile: null };
  const p = structuredClone(input);
  if (!bilingual(p.organisation)) errors.push('"organisation" needs "en" and "ar" names.');
  if (!isHttps(p.website)) errors.push('"website" must be an https:// address, for example "https://example.com".');
  if (!p.contact || !EMAIL.test(String(p.contact.email ?? ""))) errors.push('"contact.email" must be an email address for security reports.');
  for (const key of ["url"]) if (p.contact?.[key] !== undefined && !isHttps(p.contact[key])) errors.push(`"contact.${key}" must be an https:// address.`);
  if (p.contact?.phone !== undefined && !/^\+[0-9 ]{6,20}$/.test(String(p.contact.phone))) errors.push('"contact.phone" must start with + and the country code, for example "+962 79 000 0001".');
  for (const key of ["policyUrl", "advisoryUrl", "encryptionUrl", "acknowledgmentsUrl", "hiringUrl"]) {
    if (p[key] !== undefined && !isHttps(p[key])) errors.push(`"${key}" must be an https:// address.`);
  }
  if (!bilingual(p.owner)) errors.push('"owner" needs "en" and "ar" (a name or a role, such as "Managing director").');
  if (p.deputy !== undefined && !bilingual(p.deputy)) errors.push('"deputy" needs "en" and "ar".');
  if (p.scope !== undefined && !(p.scope && Array.isArray(p.scope.en) && Array.isArray(p.scope.ar) && p.scope.en.length && p.scope.ar.length)) {
    errors.push('"scope" needs "en" and "ar" lists of what is in scope, such as the website and the apps.');
  }
  if (p.situation !== undefined && !Array.isArray(p.situation)) errors.push('"situation" must be a list, such as ["website"].');
  else {
    try {
      checkScopes(p.situation ?? []);
    } catch (e) {
      errors.push(e.message);
    }
  }
  if (p.frameworks !== undefined && !Array.isArray(p.frameworks)) errors.push('"frameworks" must be a list, such as ["nca-ecc-2024"].');
  else {
    try {
      checkFrameworks(p.frameworks ?? []);
    } catch (e) {
      errors.push(e.message);
    }
  }
  const t = { ...TIMELINE_DEFAULTS, ...(p.timelines ?? {}) };
  for (const [k, v] of Object.entries(t)) {
    if (!Object.hasOwn(TIMELINE_DEFAULTS, k)) errors.push(`Unknown timeline "${k}". Use: ${Object.keys(TIMELINE_DEFAULTS).join(", ")}.`);
    else if (!Number.isInteger(v) || v < 1 || v > 365) errors.push(`"timelines.${k}" must be a whole number of days from 1 to 365.`);
  }
  const warnings = [];
  if (Number.isInteger(t.ack) && t.ack > 7) warnings.push('"timelines.ack" is over 7 days. The draft standard prEN 40000-1-3 proposes 7 days as the longest time to acknowledge a report.');
  const days = p.expiresDays ?? 180;
  if (!Number.isInteger(days) || days < 1 || days > 365) errors.push('"expiresDays" must be from 1 to 365 (RFC 9116 recommends less than a year).');
  const months = p.reviewMonths ?? 6;
  if (!Number.isInteger(months) || months < 1 || months > 12) errors.push('"reviewMonths" must be from 1 to 12.');
  if (p.languages !== undefined && !(Array.isArray(p.languages) && p.languages.every((l) => /^[a-z]{2,3}(-[A-Za-z0-9]{2,8})*$/.test(l)))) {
    errors.push('"languages" must be a list of language tags, such as ["ar", "en"].');
  }
  if (p.formAction !== undefined) {
    const sameHost = isHttps(p.formAction) && isHttps(p.website) && new URL(p.formAction).host === new URL(p.website).host;
    const relative = typeof p.formAction === "string" && /^\/[^/\\]/.test(p.formAction);
    if (!sameHost && !relative) errors.push('"formAction" must be a path on your own site (such as "/security/report") or an https:// address on the same host as "website".');
  }
  if (errors.length) return { errors, warnings, profile: null };
  const site = new URL(p.website).origin;
  const profile = {
    ...p,
    website: site,
    deputy: p.deputy ?? { en: "[name or role]", ar: "[الاسم أو الدور]" },
    scope: p.scope ?? { en: [site], ar: [site] },
    situation: p.situation ?? [],
    frameworks: p.frameworks ?? [],
    timelines: t,
    expiresDays: days,
    reviewMonths: months,
    languages: p.languages ?? ["ar", "en"],
    policyUrl: p.policyUrl ?? `${site}/security/policy`,
    advisoryUrl: p.advisoryUrl ?? `${site}/security/advisories`,
  };
  return { errors: [], warnings, profile };
}

/**
 * The Arabic counted noun: 3-10 take the plural, 11-99 the accusative singular, and a number ending in
 * 00 (100, 200, 300) the genitive singular. Other numbers over 100 follow their last two digits.
 */
function countedAr(n, one, two, plural, acc, gen) {
  if (n === 1) return one;
  if (n === 2) return two;
  const r = n % 100;
  if (r === 0) return `${n} ${gen}`;
  if (r === 1 || r === 2) return `${n} ${gen}`;
  return r <= 10 ? `${n} ${plural}` : `${n} ${acc}`;
}
/** "7 days" and the Arabic counted form ("7 أيام", "14 يوماً", "100 يوم"). */
export const daysEn = (n) => `${n} ${n === 1 ? "day" : "days"}`;
export const daysAr = (n) => countedAr(n, "يوم", "يومين", "أيام", "يوماً", "يوم");
export const monthsEn = (n) => (n === 1 ? "month" : `${n} months`);
export const monthsAr = (n) => countedAr(n, "شهر", "شهرين", "أشهر", "شهراً", "شهر");

/** The documents this kit writes, with the checklist items each one supports. */
export const DOCUMENTS = [
  { id: "security-md", path: "SECURITY.md", kind: "md" },
  { id: "security-txt", path: ".well-known/security.txt", kind: "txt" },
  { id: "vdp", path: "policies/vulnerability-disclosure-policy.en.md", kind: "md", lang: "en", template: "vdp.en.md", credit: true },
  { id: "vdp", path: "policies/vulnerability-disclosure-policy.ar.md", kind: "md", lang: "ar", template: "vdp.ar.md", credit: true },
  { id: "advisory", path: "policies/security-advisory-template.en.md", kind: "md", lang: "en", template: "advisory.en.md", credit: true },
  { id: "advisory", path: "policies/security-advisory-template.ar.md", kind: "md", lang: "ar", template: "advisory.ar.md", credit: true },
  { id: "incident", path: "policies/incident-response-plan.en.md", kind: "md", lang: "en", template: "incident.en.md" },
  { id: "incident", path: "policies/incident-response-plan.ar.md", kind: "md", lang: "ar", template: "incident.ar.md" },
  { id: "infosec-policy", path: "policies/information-security-policy.en.md", kind: "md", lang: "en", template: "infosec-policy.en.md" },
  { id: "infosec-policy", path: "policies/information-security-policy.ar.md", kind: "md", lang: "ar", template: "infosec-policy.ar.md" },
  { id: "asset-inventory", path: "asset-inventory.csv", kind: "csv", keep: true },
  { id: "report-form", path: "report-vulnerability.html", kind: "html" },
  { id: "checklist", path: "checklist/checklist.en.md", kind: "md", lang: "en" },
  { id: "checklist", path: "checklist/checklist.ar.md", kind: "md", lang: "ar" },
  { id: "checklist", path: "checklist/checklist.csv", kind: "csv" },
];

/** Checklist items (and their control labels) that a document supports. */
export function supportsOf(docId, frameworks) {
  return loadCatalog().items.filter((i) => i.docs.includes(docId)).map((i) => ({ id: i.id, refs: itemRefs(i, frameworks?.length ? frameworks : undefined) }));
}

function header(doc, profile, today) {
  const supports = doc.id === "checklist"
    ? "every item listed below"
    : supportsOf(doc.id, profile.frameworks).map((s) => `${s.id} (${s.refs.join(", ")})`).join("; ") || "-";
  const lines = [
    `Draft written by ${MARKER} ${KIT_VERSION} on ${today}. Review it and change it to fit how you really work before you use or publish it.`,
    "It is not legal advice and does not show that any law or standard is met.",
    `Supports checklist items: ${supports}.`,
  ];
  if (doc.credit) lines.push("Adapted from the ENISA SME Vulnerability Kit templates (CC BY 4.0); see the note at the end.");
  return lines;
}

// Bidirectional control characters can make text display in a different order from how it is stored.
const BIDI = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g;
const noBidi = (v) => String(v ?? "").replace(BIDI, "");
// Values from the profile go into Markdown as plain text: no tags, and no links, images or emphasis.
const mdValue = (v) => oneLine(noBidi(v)).replace(/[<>&\\[\]()*_`!|~]/g, (c) => ({ "<": "&lt;", ">": "&gt;", "&": "&amp;" })[c] ?? `\\${c}`);
const htmlValue = (v) => escapeHtml(noBidi(v));

function viewOf(profile, today) {
  const t = profile.timelines;
  return {
    org: { name: profile.organisation },
    contact: profile.contact,
    encryptionUrl: profile.encryptionUrl,
    policyUrl: profile.policyUrl,
    advisoryUrl: profile.advisoryUrl,
    owner: profile.owner,
    deputy: profile.deputy,
    scope: profile.scope,
    today,
    ten: Object.fromEntries(Object.entries(t).map(([k, v]) => [k, daysEn(v)])),
    tar: Object.fromEntries(Object.entries(t).map(([k, v]) => [k, daysAr(v)])),
    reviewMonths: String(profile.reviewMonths),
    reviewMonthsEn: monthsEn(profile.reviewMonths),
    reviewMonthsAr: monthsAr(profile.reviewMonths),
    govJo: profile.situation.includes("gov-contractor-jo"),
    formAction: profile.formAction,
  };
}

function assetInventoryCsv() {
  const rows = [
    ["asset", "type", "owner", "location_or_provider", "holds_sensitive_data", "data_kind", "supported_until", "mfa_on", "backed_up", "last_reviewed", "notes"],
    ["Example: office laptop 1", "device", "", "", "yes/no", "", "", "", "", "", "Delete the example rows."],
    ["Example: company email", "cloud service", "", "", "yes/no", "", "", "", "", "", ""],
    ["Example: website hosting", "cloud service", "", "", "yes/no", "", "", "", "", "", ""],
  ];
  return `${rows.map(csvRow).join("\r\n")}\r\n`;
}

/**
 * Build every document in memory. Returns [{ path, content, id }].
 * options: { now }
 */
export function buildDocuments(profileInput, { now = new Date() } = {}) {
  const { errors, profile } = checkProfile(profileInput);
  if (errors.length) {
    const e = new Error(`The profile has problems:\n- ${errors.join("\n- ")}`);
    e.problems = errors;
    throw e;
  }
  const today = isoDay(now);
  const view = viewOf(profile, today);
  const items = selectItems({ scopes: profile.situation, frameworks: profile.frameworks });
  const out = [];
  for (const doc of DOCUMENTS) {
    const head = header(doc, profile, today);
    let content;
    if (doc.id === "security-md") {
      content = render(tpl("SECURITY.md"), view, mdValue).text;
    } else if (doc.id === "security-txt") {
      const contacts = [`mailto:${profile.contact.email}`];
      if (profile.contact.url) contacts.push(profile.contact.url);
      if (profile.contact.phone) contacts.push(`tel:${profile.contact.phone.replace(/ /g, "")}`);
      content = buildSecurityTxt({
        contacts,
        expires: new Date(Date.parse(today) + profile.expiresDays * 86400000),
        encryption: profile.encryptionUrl,
        acknowledgments: profile.acknowledgmentsUrl,
        policy: profile.policyUrl,
        hiring: profile.hiringUrl,
        languages: profile.languages,
        canonical: `${profile.website}/.well-known/security.txt`,
      });
      const check = validateSecurityTxt(content, { now });
      if (!check.valid) throw new Error(`Internal error: the generated security.txt is not valid: ${check.errors.map((x) => x.message).join("; ")}`);
      out.push({ id: doc.id, path: doc.path, content: stamp(content.replace(/\n\n/, `\n# ${head.join("\n# ")}\n\n`), doc.path) });
      continue;
    } else if (doc.id === "checklist" && doc.kind === "md") {
      content = checklistMarkdown(items, doc.lang, { frameworks: profile.frameworks.length ? profile.frameworks : undefined });
      if (doc.lang === "ar") content = `<div dir="rtl" lang="ar">\n\n${content}\n</div>\n`;
    } else if (doc.id === "checklist") {
      out.push({ id: doc.id, path: doc.path, content: checklistCsv(items, { frameworks: profile.frameworks.length ? profile.frameworks : undefined }) });
      continue;
    } else if (doc.id === "asset-inventory") {
      out.push({ id: doc.id, path: doc.path, content: assetInventoryCsv() });
      continue;
    } else if (doc.id === "report-form") {
      const html = render(tpl("report-form.html"), view, htmlValue).text;
      content = html.replace("<html", `<!-- ${head.map((l) => l.replace(/--/g, "-")).join("\n     ")} -->\n<html`);
      out.push({ id: doc.id, path: doc.path, content: stamp(content, doc.path) });
      continue;
    } else {
      content = render(tpl(doc.template), view, mdValue).text;
    }
    out.push({ id: doc.id, path: doc.path, content: stamp(`<!--\n${head.map((l) => l.replace(/--/g, "-")).join("\n")}\n-->\n\n${content}`, doc.path) });
  }
  return out;
}

/**
 * Write the documents into a folder. A file is replaced only if it is missing, still exactly as the kit wrote it
 * (its stamp hash matches), or force is set. Otherwise the new version is written next to it as "<name>.new"
 * and the user's file is left alone. The asset inventory, which the user fills in, is kept as it is.
 * Returns { written, unchanged, newFiles, kept, skipped }.
 */
export function writeDocuments(outDir, docs, { force = false } = {}) {
  mkdirSync(outDir, { recursive: true });
  const root = realpathSync(outDir);
  const done = { written: [], unchanged: [], newFiles: [], kept: [], skipped: [] };
  for (const d of docs) {
    const full = resolve(root, d.path);
    if (!full.startsWith(root + sep)) throw new Error(`Refusing to write outside the output folder: ${d.path}`);
    mkdirSync(dirname(full), { recursive: true });
    // A link or junction inside the output folder must not lead the write somewhere else.
    if (!insideReal(root, dirname(full))) throw new Error(`Refusing to write outside the output folder: ${d.path}`);
    const plan = planWrite(full, d.content, { force });
    if (plan === "unchanged") {
      done.unchanged.push(d.path);
      continue;
    }
    if (plan === "write") {
      writeOut(full, d.content);
      done.written.push(d.path);
      continue;
    }
    if (d.keep ?? DOCUMENTS.find((x) => x.path === d.path)?.keep) {
      done.kept.push(d.path);
      continue;
    }
    const alt = `${full}.new`;
    if (planWrite(alt, d.content) === "conflict") {
      done.skipped.push(d.path);
      continue;
    }
    writeOut(alt, d.content);
    done.newFiles.push(`${d.path}.new`);
  }
  return done;
}