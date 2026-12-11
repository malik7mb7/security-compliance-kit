import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { loadCatalog, refLabel, selectItems, checklistCsv, checklistMarkdown, frameworksMarkdown, checkFrameworks, checkScopes } from "../src/catalog.js";
import { DOCUMENTS } from "../src/docs.js";
import { KIT_VERSION } from "../src/version.js";

const catalog = loadCatalog();

// Action identifiers printed in NIST SP 1300 (CSF 2.0 Small Business Quick-Start Guide).
const SP1300 = new Set("DE.AE-06 DE.CM-02 DE.CM-06 DE.CM-09 GV.OC-01 GV.OC-03 GV.PO-01 GV.RM-03 GV.RM-04 GV.RR-01 GV.RR-02 GV.SC-06 ID.AM-01 ID.AM-07 ID.IM-01 ID.IM-04 ID.RA-01 PR.AA-01 PR.AA-03 PR.AA-05 PR.AT-01 PR.DS-01 PR.DS-11 PR.PS-02 RC.RP-01 RC.RP-02 RC.RP-03 RC.RP-06 RS.AN-03 RS.CO-02 RS.MA-01 RS.MA-03".split(" "));
// CSF 2.0 subcategories used that SP 1300 does not print, and the CSF 2.0 category codes.
const CSF_EXTRA = new Set(["ID.AM-02", "ID.AM-04", "PR.AT-02", "RS.CO-03", "ID.RA-05", "ID.RA-08", "PR.PS-04", "GV.SC-05", "DE.CM-03", "RS.MI-01"]);
const CSF_CATEGORIES = new Set("GV.OC GV.RM GV.RR GV.PO GV.OV GV.SC ID.AM ID.RA ID.IM PR.AA PR.AT PR.DS PR.PS PR.IR DE.CM DE.AE RS.MA RS.AN RS.CO RS.MI RC.RP RC.CO".split(" "));
// ECC-2:2024 subdomains: 1-1..1-10, 2-1..2-15, 3-1, 4-1, 4-2 (28 in all).
const ECC = new Set([...Array.from({ length: 10 }, (_, i) => `1-${i + 1}`), ...Array.from({ length: 15 }, (_, i) => `2-${i + 1}`), "3-1", "4-1", "4-2"]);
// CGESP-1:2019 guideline numbers.
const CGESP = new Set(["1-1", "1-2", "1-3", ...Array.from({ length: 8 }, (_, i) => `2-${i + 1}`), "3-1", "3-2", "3-3", "4-1", "4-2", "5-1", "5-2", "5-3", "5-4", "6-1", "6-2", "6-3", "6-4", ...Array.from({ length: 8 }, (_, i) => `7-${i + 1}`)]);
const JO_CTR = new Set([...Array.from({ length: 9 }, (_, i) => `6b-${i + 1}`), ...Array.from({ length: 9 }, (_, i) => `6c-${i + 1}`)]);
const JO_NCF = new Set(["Foundational Capabilities", "Security in National Cyber Responsibility", "Security in Architecture & Portfolio", "Security in Development", "Security in Delivery", "Security in Operations"]);
const CRA = new Set(["Art.13(17)", "Art.14", ...Array.from({ length: 8 }, (_, i) => `I-II(${i + 1})`)]);
const CHECK_IDS = new Set(["security-md", "security-txt", "sbom", "lockfile", "gitignore-secrets", "tracked-secret-names", "dependency-updates"]);

const refsOf = (fw) => catalog.items.flatMap((i) => i.maps[fw] ?? []);

test("the data loads and every item is complete in both languages", () => {
  assert.ok(catalog.items.length >= 30);
  for (const item of catalog.items) {
    for (const k of ["title", "do", "evidence"]) {
      assert.ok(item[k].en.trim() && item[k].ar.trim(), `${item.id} ${k}`);
      assert.match(item[k].ar, /[؀-ۿ]/, `${item.id} ${k}.ar is Arabic`);
    }
    assert.ok(Object.keys(item.maps).length >= 1, `${item.id} maps to at least one framework`);
    for (const c of item.auto) assert.ok(CHECK_IDS.has(c), `${item.id}: unknown check ${c}`);
  }
});

test("documents named by items exist", () => {
  const docIds = new Set(DOCUMENTS.map((d) => d.id));
  for (const item of catalog.items) for (const d of item.docs) assert.ok(docIds.has(d), `${item.id}: unknown document ${d}`);
});

test("every framework reference uses an identifier from the official document", () => {
  for (const r of refsOf("nist-csf-2.0")) assert.ok(SP1300.has(r) || CSF_EXTRA.has(r), `CSF ${r}`);
  // Only subcategory identifiers (such as DE.CM-01), never a bare category, are used as mappings.
  for (const r of refsOf("nist-csf-2.0")) assert.ok(!CSF_CATEGORIES.has(r), `CSF ${r} is a category`);
  for (const r of refsOf("nca-ecc-2024")) assert.ok(ECC.has(r), `ECC ${r}`);
  for (const r of refsOf("nca-cgesp-2019")) assert.ok(CGESP.has(r), `CGESP ${r}`);
  for (const r of refsOf("jo-ncsc-ctr-2023")) assert.ok(JO_CTR.has(r), `JO-CTR ${r}`);
  for (const r of refsOf("jo-ncf")) assert.ok(JO_NCF.has(r), `JO-NCF ${r}`);
  for (const r of refsOf("eu-cra")) assert.ok(CRA.has(r), `CRA ${r}`);
  for (const r of refsOf("cis-v8.1")) assert.ok(/^([1-9]|1[0-8])$/.test(r), `CIS ${r}: control numbers only`);
  for (const r of refsOf("asvs-5.0")) assert.ok(/^V([1-9]|1[0-7])$/.test(r), `ASVS ${r}: chapter numbers only`);
});

test("listed-only frameworks are not mapped", () => {
  for (const f of catalog.frameworks.filter((x) => !x.mapped)) assert.equal(refsOf(f.id).length, 0, f.id);
  assert.throws(() => checkFrameworks(["uae-ia"]), /not mapped/);
  assert.throws(() => checkFrameworks(["nope"]), /Unknown framework/);
  assert.throws(() => checkScopes(["mars"]), /Unknown scope/);
});

test("selecting by scope and framework", () => {
  const all = selectItems();
  assert.equal(all.length, catalog.items.length);
  const basic = selectItems({ scopes: [] });
  assert.ok(basic.some((i) => i.id === "GOVD-01"), "no scope given means every item");
  const web = selectItems({ scopes: ["website"] });
  assert.ok(web.some((i) => i.id === "WEB-01"));
  assert.ok(!web.some((i) => i.id === "GOVD-01"));
  assert.ok(web.some((i) => i.id === "GOV-01"), "items for every business are kept");
  const jo = selectItems({ frameworks: ["jo-ncsc-ctr-2023"] });
  assert.ok(jo.length > 0 && jo.every((i) => i.maps["jo-ncsc-ctr-2023"]));
});

test("checklist output in both languages and CSV", () => {
  const items = selectItems({ scopes: ["website"] });
  const en = checklistMarkdown(items, "en");
  const ar = checklistMarkdown(items, "ar");
  assert.match(en, /^# Security checklist/);
  assert.match(en, /- \[ \] /);
  assert.match(ar, /^# قائمة التحقق الأمنية/);
  assert.match(ar, /كل منشأة/);
  const csv = checklistCsv(items);
  const lines = csv.trimEnd().split("\r\n");
  assert.equal(lines.length, items.length + 1);
  assert.ok(lines[0].startsWith("id,area,scope,title_en,title_ar"));
  const onlyCsf = checklistMarkdown(items, "en", { frameworks: ["nist-csf-2.0"] });
  assert.ok(!/ECC \d/.test(onlyCsf));
});

test("framework list shows reuse terms and depth", () => {
  const md = frameworksMarkdown("en");
  assert.match(md, /CIS/);
  assert.match(md, /Mapping depth/);
  assert.match(frameworksMarkdown("ar"), /عمق الربط/);
});

test("the code version matches package.json", () => {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(KIT_VERSION, pkg.version);
});

test("corrected mappings from the review are in place", () => {
  const { items } = loadCatalog();
  const get = (id) => items.find((i) => i.id === id).maps;
  assert.ok(get("VUL-01")["nist-csf-2.0"].includes("ID.RA-08"));
  assert.ok(get("VUL-02")["nist-csf-2.0"].includes("ID.RA-08"));
  assert.ok(get("DET-01")["nist-csf-2.0"].includes("PR.PS-04"));
  assert.ok(get("RSP-01")["nist-csf-2.0"].includes("ID.IM-04"));
  assert.ok(get("GOV-04")["nist-csf-2.0"].includes("GV.SC-05"));
  assert.ok(get("REC-02")["nca-ecc-2024"].includes("2-13"));
  // CIS Control 16 has no Implementation Group 1 safeguards, so it is labelled.
  assert.equal(refLabel("cis-v8.1", "16"), "CIS 16 (beyond IG1)");
  assert.equal(refLabel("cis-v8.1", "16", "ar"), "CIS 16 (خارج IG1)");
  assert.equal(refLabel("cis-v8.1", "4"), "CIS 4");
});
test("\"all\" and inherited names are not scopes a user can give", () => {
  for (const bad of ["all", "constructor", "__proto__", "toString"]) assert.throws(() => checkScopes([bad]), /Unknown scope/, bad);
  assert.throws(() => checkScopes(["moon"]), (e) => /Use: website, /.test(e.message) && !/\ball\b/.test(e.message));
  assert.throws(() => checkFrameworks(["constructor"]), /Unknown framework/);
  assert.deepEqual(checkScopes(["website"]), ["website"]);
});
