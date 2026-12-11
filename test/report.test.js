import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, symlinkSync } from "node:fs";
import { join } from "node:path";
import { buildReport, decide, hasGap, locateEvidence, reportHtml, reportMarkdown, validateAnswers } from "../src/report.js";
import { NOW, project } from "./helpers.js";

// Words a report must never use about the user's state.
const BANNED = [/\bcompliant\b/i, /\bcompliance\b/i, /\bcertified\b/i, /\bcertificate\b/i, /\bpasse[sd] (the )?audit/i, /متوافق/, /ممتثل/, /امتثال/, /حاصل على شهادة/];

const ANSWERS = {
  organisation: "Example Studio <b>",
  assessedBy: "Owner",
  date: "2026-12-01",
  scope: ["website"],
  answers: {
    "GOV-01": { status: "yes", evidence: "policy.md" },
    "GOV-02": { status: "yes", note: "Listed in the office file." },
    "PRT-01": { status: "partial" },
    "PRT-02": { status: "no" },
    "PRT-11": { status: "na" },
    "IDN-01": { status: "yes", evidence: ".env" },
    "IDN-02": { status: "yes", evidence: "../outside.md" },
    "VUL-01": { status: "yes" },
  },
};

test("answers are validated", () => {
  assert.deepEqual(validateAnswers(ANSWERS).errors, []);
  assert.match(validateAnswers({ answers: { "GOV-01": { status: "done" } } }).errors[0], /must be one of/);
  assert.match(validateAnswers({ scope: ["moon"] }).errors[0], /Unknown scope/);
  assert.match(validateAnswers({ date: "1 Dec" }).errors[0], /YYYY-MM-DD/);
  assert.match(validateAnswers({ answers: { "ZZZ-9": { status: "yes" } } }).warnings[0], /unknown item/);
  assert.match(validateAnswers([]).errors[0], /JSON object/);
});

test("evidence paths are checked for existence only, never for secrets or outside the folder", () => {
  const p = project({ "policy.md": "x", ".env": "FAKE=not-real" });
  try {
    assert.equal(locateEvidence(p.dir, "policy.md").kind, "file");
    assert.equal(locateEvidence(p.dir, "missing.md").kind, "missing-file");
    assert.equal(locateEvidence(p.dir, ".env").kind, "secret-name");
    assert.equal(locateEvidence(p.dir, "../outside.md").kind, "outside");
    assert.equal(locateEvidence(p.dir, "https://example.com/policy").kind, "link");
    assert.equal(locateEvidence(p.dir, "Signed copy in the office file").kind, "text");
    // A folder, or the project itself, is not evidence.
    assert.equal(locateEvidence(p.dir, "./").kind, "directory");
    assert.equal(locateEvidence(p.dir, ".").kind, "directory");
    mkdirSync(join(p.dir, "docs"));
    assert.equal(locateEvidence(p.dir, "docs/").kind, "directory");
    assert.equal(locateEvidence(p.dir, ""), null);
  } finally {
    p.cleanup();
  }
});

test("item status combines automatic checks and answers", () => {
  const p = project({ "policy.md": "x", ".well-known/security.txt": "Contact: mailto:security@example.com\nExpires: 2026-01-01T00:00:00Z\n" });
  try {
    const r = buildReport(p.dir, { answers: ANSWERS, now: NOW, git: () => [] });
    const s = Object.fromEntries(r.items.map((i) => [i.id, i.status]));
    assert.equal(s["GOV-01"], "declared-file", "a yes with a file found is a declaration; the file is not opened");
    assert.equal(s["GOV-02"], "declared", "a yes without a file is self-declared");
    assert.equal(s["PRT-01"], "partial");
    assert.equal(s["PRT-02"], "gap");
    assert.equal(s["PRT-11"], "not-applicable");
    assert.equal(s["IDN-01"], "declared", "a secret-named file is not used as evidence");
    assert.equal(s["IDN-02"], "declared", "a path outside the folder is not checked");
    assert.equal(s["VUL-01"], "contradiction", "a yes that a failed check disagrees with is a contradiction");
    assert.equal(s["VUL-02"], "no-evidence");
    assert.equal(s["GOV-03"], "not-answered");
    assert.ok(!r.items.some((i) => i.id.startsWith("GOVD")), "scope from the answers file is used");
    assert.equal(r.counts.gap, 1);
    assert.equal(r.counts.contradiction, 1);
    const ecc = r.frameworks.find((f) => f.id === "nca-ecc-2024");
    assert.ok(ecc.refs.length > 0 && ecc.items > 0);
    assert.ok(r.unmapped.some((f) => f.id === "uae-ia"));
  } finally {
    p.cleanup();
  }
});

test("reports in every format and language never claim compliance or certification", () => {
  const p = project({ "SECURITY.md": "security@example.com" });
  try {
    const r = buildReport(p.dir, { answers: ANSWERS, now: NOW, git: () => [] });
    const outputs = [reportMarkdown(r, "en"), reportMarkdown(r, "ar"), reportMarkdown(r, "both"), reportHtml(r, "en"), reportHtml(r, "ar"), reportHtml(r, "both")];
    for (const out of outputs) {
      // The disclaimer itself says what the report is not; take it out before looking for claims.
      const body = out.replace(r.disclaimer.en, "").replace(r.disclaimer.ar, "").replace(/security-compliance-kit/g, "");
      for (const w of BANNED) assert.ok(!w.test(body), `found ${w} in a report`);
      assert.ok(out.includes(r.disclaimer.en) || out.includes(r.disclaimer.ar));
    }
    const json = JSON.stringify(r).replace(r.disclaimer.en, "").replace(r.disclaimer.ar, "").replace(/security-compliance-kit/g, "");
    for (const w of BANNED) assert.ok(!w.test(json), `found ${w} in JSON`);
  } finally {
    p.cleanup();
  }
});

test("the HTML report escapes user text and loads nothing from outside", () => {
  const p = project({});
  try {
    const r = buildReport(p.dir, { answers: ANSWERS, now: NOW, git: () => [] });
    const html = reportHtml(r, "both");
    assert.ok(html.includes("Example Studio &lt;b&gt;"));
    assert.ok(!html.includes("Example Studio <b>"));
    assert.ok(!/<script|src=|<link/i.test(html));
    assert.match(html, /default-src 'none'/);
    assert.match(reportHtml(r, "ar"), /<html lang="ar" dir="rtl">/);
    const md = reportMarkdown(r, "en");
    assert.ok(md.includes("Example Studio \\<b\\>"));
  } finally {
    p.cleanup();
  }
});

test("frameworks can be narrowed", () => {
  const p = project({});
  try {
    const r = buildReport(p.dir, { now: NOW, frameworks: ["nca-cgesp-2019"], git: () => [] });
    assert.deepEqual(r.frameworks.map((f) => f.id), ["nca-cgesp-2019"]);
    assert.ok(r.items.every((i) => i.refs["nca-cgesp-2019"]));
  } finally {
    p.cleanup();
  }
});

test("an answer and an automatic check that disagree are shown as a contradiction", () => {
  const item = { auto: ["security-txt"] };
  const pass = { "security-txt": { status: "pass" } };
  const fail = { "security-txt": { status: "fail" } };
  assert.equal(decide(item, pass, { status: "no" }), "contradiction", "a no is not turned into evidence found");
  assert.equal(decide(item, fail, { status: "yes" }), "contradiction");
  assert.equal(decide(item, fail, { status: "na" }), "gap", "a failed check wins over not applicable");
  assert.equal(decide(item, {}, { status: "no" }), "gap");
  assert.equal(decide(item, pass, { status: "partial" }), "partial");
  assert.equal(decide(item, pass, undefined), "evidence-found");
  assert.equal(decide({ auto: [] }, {}, { status: "yes" }, { kind: "file" }), "declared-file");
  assert.equal(decide({ auto: [] }, {}, { status: "yes" }, { kind: "directory" }), "declared");
  assert.ok(hasGap({ counts: { gap: 0, contradiction: 1 } }));
});

test("evidence links and junctions that lead out of the folder are not counted", () => {
  const p = project({});
  const outside = project({ "policy.md": "x" });
  try {
    try {
      symlinkSync(outside.dir, join(p.dir, "linked"), "junction");
    } catch {
      return;
    }
    assert.equal(locateEvidence(p.dir, "linked/policy.md").kind, "outside");
  } finally {
    p.cleanup();
    outside.cleanup();
  }
});
test("bidirectional control characters from answers do not reach the report", () => {
  const p = project({});
  try {
    const r = buildReport(p.dir, { answers: { organisation: "Acme \u202Edetaerc\u202C", answers: {} }, now: NOW, git: () => [] });
    for (const text of [reportMarkdown(r, "en"), reportHtml(r, "both")]) assert.ok(!/[\u202A-\u202E\u2066-\u2069]/.test(text));
  } finally {
    p.cleanup();
  }
});
