import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { buildDocuments, checkProfile, daysAr, DOCUMENTS, monthsAr, supportsOf, writeDocuments } from "../src/docs.js";
import { validateSecurityTxt } from "../src/securitytxt.js";
import { NOW, project } from "./helpers.js";

const PROFILE = JSON.parse(readFileSync(new URL("../examples/profile.json", import.meta.url), "utf8"));
const byPath = (docs) => Object.fromEntries(docs.map((d) => [d.path, d.content]));

test("the example profile is accepted and defaults are filled", () => {
  const { errors, profile } = checkProfile(PROFILE);
  assert.deepEqual(errors, []);
  assert.equal(profile.policyUrl, "https://example.com/security/policy");
  assert.equal(profile.timelines.ack, 5);
  assert.equal(profile.timelines.embargo, 90);
});

test("profile mistakes are reported together", () => {
  const { errors } = checkProfile({
    organisation: { en: "X" },
    website: "http://example.com",
    contact: { email: "not-an-email", url: "http://example.com/report" },
    owner: { en: "Owner", ar: "المالك" },
    timelines: { ack: 30, weird: 3 },
    expiresDays: 900,
    formAction: "https://evil.example/collect",
    situation: ["moon"],
  });
  const all = errors.join("\n");
  for (const part of ['"organisation"', '"website"', '"contact.email"', '"contact.url"', 'Unknown timeline "weird"', '"expiresDays"', '"formAction"', "Unknown scope"]) assert.ok(all.includes(part), part);
  assert.match(checkProfile(null).errors[0], /JSON object/);
});

test("Arabic counted forms for days and months", () => {
  assert.equal(daysAr(1), "يوم");
  assert.equal(daysAr(2), "يومين");
  assert.equal(daysAr(7), "7 أيام");
  assert.equal(daysAr(14), "14 يوماً");
  assert.equal(monthsAr(6), "6 أشهر");
  assert.equal(monthsAr(12), "12 شهراً");
  assert.equal(daysAr(100), "100 يوم");
  assert.equal(daysAr(200), "200 يوم");
  assert.equal(daysAr(103), "103 أيام");
  assert.equal(daysAr(365), "365 يوماً");
});

test("every document is written, with its draft notice and the items it supports", () => {
  const docs = buildDocuments(PROFILE, { now: NOW });
  assert.deepEqual(docs.map((d) => d.path), DOCUMENTS.map((d) => d.path));
  const files = byPath(docs);
  for (const d of docs) {
    if (d.path.endsWith(".csv")) continue;
    assert.ok(d.content.includes("security-compliance-kit"), `${d.path} carries the marker`);
    assert.ok(!/\{\{|\}\}/.test(d.content), `${d.path} has no template tags left`);
  }
  assert.match(files["SECURITY.md"], /Supports checklist items: VUL-02 \(.*CRA I-II\(5\)/);
  assert.match(files["SECURITY.md"], /within 5 days/);
  assert.match(files["SECURITY.md"], /خلال 5 أيام/);
  assert.match(files["policies/vulnerability-disclosure-policy.en.md"], /CC BY 4\.0/);
  assert.match(files["policies/vulnerability-disclosure-policy.ar.md"], /CC BY 4\.0/);
  assert.match(files["policies/vulnerability-disclosure-policy.ar.md"], /الموقع https:\/\/example\.com ونطاقاته الفرعية/);
  assert.match(files["policies/information-security-policy.en.md"], /every 6 months/);
  assert.ok(!files["policies/information-security-policy.en.md"].includes("Jordanian government"), "the government section needs that situation");
  assert.match(files["checklist/checklist.ar.md"], /^<!--[\s\S]*<div dir="rtl" lang="ar">/);
  assert.ok(files["asset-inventory.csv"].startsWith("asset,type,owner"));
});

test("the generated security.txt passes RFC 9116 and expires at the chosen day", () => {
  const txt = byPath(buildDocuments(PROFILE, { now: NOW }))[".well-known/security.txt"];
  const r = validateSecurityTxt(txt, { now: NOW, path: ".well-known/security.txt" });
  assert.equal(r.valid, true);
  assert.match(txt, /^Expires: 2027-06-09T00:00:00Z$/m);
  assert.match(txt, /^Contact: mailto:security@example\.com$/m);
  assert.match(txt, /^Canonical: https:\/\/example\.com\/\.well-known\/security\.txt$/m);
});

test("the government section appears for Jordanian government contractors", () => {
  const files = byPath(buildDocuments({ ...PROFILE, situation: ["gov-contractor-jo"] }, { now: NOW }));
  assert.match(files["policies/information-security-policy.en.md"], /Work for Jordanian government bodies/);
  assert.match(files["policies/information-security-policy.ar.md"], /العمل لصالح الجهات الحكومية الأردنية/);
  assert.match(files["checklist/checklist.en.md"], /GOVD-01/);
});

test("the report form posts by email unless a same-site address is given, and escapes values", () => {
  const plain = byPath(buildDocuments({ ...PROFILE, organisation: { en: "A <b> & Co", ar: "أ" } }, { now: NOW }))["report-vulnerability.html"];
  assert.match(plain, /action="mailto:security@example\.com" enctype="text\/plain"/);
  assert.ok(plain.includes("A &lt;b&gt; &amp; Co"));
  assert.ok(!/<script/i.test(plain));
  const posted = byPath(buildDocuments({ ...PROFILE, formAction: "/security/report" }, { now: NOW }))["report-vulnerability.html"];
  assert.match(posted, /<form method="post" action="\/security\/report"/);
  assert.ok(!posted.includes("mailto:"));
});

test("supportsOf lists items and controls for a document", () => {
  const s = supportsOf("security-txt");
  assert.deepEqual(s.map((x) => x.id), ["VUL-01"]);
  assert.ok(s[0].refs.some((r) => r.startsWith("CRA")));
  assert.ok(supportsOf("security-txt", ["nca-ecc-2024"])[0].refs.every((r) => r.startsWith("ECC")));
});

test("files the user wrote or changed are never overwritten; the new draft goes next to them", () => {
  const p = project({ "SECURITY.md": "# Our own policy\n", "asset-inventory.csv": "mine\n" });
  try {
    const docs = buildDocuments(PROFILE, { now: NOW });
    const first = writeDocuments(p.dir, docs);
    assert.deepEqual(first.newFiles, ["SECURITY.md.new"]);
    assert.deepEqual(first.kept, ["asset-inventory.csv"]);
    assert.equal(readFileSync(join(p.dir, "asset-inventory.csv"), "utf8"), "mine\n");
    assert.equal(readFileSync(join(p.dir, "SECURITY.md"), "utf8"), "# Our own policy\n");
    // Running again with the same drafts changes nothing.
    const again = writeDocuments(p.dir, docs);
    assert.ok(again.unchanged.includes("policies/vulnerability-disclosure-policy.en.md"));
    assert.ok(again.unchanged.includes("checklist/checklist.csv"));
    assert.deepEqual(again.written, []);
    // A later run with different content replaces an untouched draft...
    const later = buildDocuments(PROFILE, { now: new Date("2027-01-15T00:00:00Z") });
    const vdp = "policies/vulnerability-disclosure-policy.en.md";
    assert.ok(writeDocuments(p.dir, later).written.includes(vdp));
    // ...but not a draft the user edited, even though it still names the kit.
    const full = join(p.dir, vdp);
    const edited = readFileSync(full, "utf8").replace("## 1.", "## 1. (edited by us)");
    writeFileSync(full, edited);
    const third = writeDocuments(p.dir, buildDocuments(PROFILE, { now: new Date("2027-02-15T00:00:00Z") }));
    assert.ok(third.newFiles.includes(`${vdp}.new`));
    assert.equal(readFileSync(full, "utf8"), edited);
    // A stamp line copied into another file does not make it replaceable.
    writeFileSync(full, `${edited.split("\n")[0]}\nsomething else\n`);
    assert.ok(writeDocuments(p.dir, later).newFiles.includes(`${vdp}.new`));
    const forced = writeDocuments(p.dir, docs, { force: true });
    assert.equal(forced.newFiles.length + forced.kept.length + forced.skipped.length, 0);
    assert.match(readFileSync(join(p.dir, "SECURITY.md"), "utf8"), /^<!-- security-compliance-kit sha256:[0-9a-f]{64} -->\n/);
  } finally {
    p.cleanup();
  }
});

test("timelines.ack over 7 days is a warning, not an error", () => {
  const r = checkProfile({ ...PROFILE, timelines: { ack: 10 } });
  assert.deepEqual(r.errors, []);
  assert.match(r.warnings.join("\n"), /prEN 40000-1-3/);
});

test("profile values cannot add links, markup or reversed text to the drafts", () => {
  const org = { en: "Acme \u202Edetaerc\u202C [click](https://evil.example) <img src=x>", ar: "أكمي" };
  const files = byPath(buildDocuments({ ...PROFILE, organisation: org }, { now: NOW }));
  for (const [path, content] of Object.entries(files)) {
    assert.ok(!/[\u202A-\u202E\u2066-\u2069]/.test(content), `${path} has no bidi controls`);
    if (path.endsWith(".md")) assert.ok(!content.includes("](https://evil.example)"), `${path} has no injected link`);
    assert.ok(!content.includes("<img"), `${path} has no injected tag`);
  }
});
test("a document path cannot leave the output folder", () => {
  const p = project({});
  try {
    assert.throws(() => writeDocuments(p.dir, [{ path: "../escape.md", content: "x" }]), /outside the output folder/);
    writeFileSync(join(p.dir, "keep.txt"), "x");
  } finally {
    p.cleanup();
  }
});

test("drafts checked out with Windows line endings are still the kit's own", () => {
  const p = project({});
  try {
    const docs = buildDocuments(PROFILE, { now: NOW });
    writeDocuments(p.dir, docs);
    const vdp = "policies/vulnerability-disclosure-policy.en.md";
    const full = join(p.dir, vdp);
    writeFileSync(full, readFileSync(full, "utf8").replace(/\n/g, "\r\n"));
    const again = writeDocuments(p.dir, docs);
    assert.deepEqual(again.newFiles, []);
    assert.ok(again.unchanged.includes(vdp) || again.written.includes(vdp));
    const later = writeDocuments(p.dir, buildDocuments(PROFILE, { now: new Date("2027-01-15T00:00:00Z") }));
    assert.ok(later.written.includes(vdp));
    assert.deepEqual(later.newFiles, []);
    // A byte order mark added by an editor does not count as a change either.
    writeFileSync(full, `\uFEFF${readFileSync(full, "utf8")}`);
    assert.deepEqual(writeDocuments(p.dir, docs).newFiles, []);
  } finally {
    p.cleanup();
  }
});

test("situation and frameworks must be lists", () => {
  const s = checkProfile({ ...PROFILE, situation: "website" }).errors.join("\n");
  assert.match(s, /"situation" must be a list, such as \["website"\]/);
  assert.doesNotMatch(s, /Unknown scope: w/);
  const f = checkProfile({ ...PROFILE, frameworks: 5 }).errors.join("\n");
  assert.match(f, /"frameworks" must be a list/);
  assert.doesNotMatch(f, /not iterable/);
});

test("report form: every English part carries lang=\"en\"", () => {
  const html = readFileSync(new URL("../templates/report-form.html", import.meta.url), "utf8");
  for (const m of html.matchAll(/<[a-z]+ [^>]*class="[^"]*\ben\b[^"]*"[^>]*>/g)) {
    assert.match(m[0], /lang="en"/, m[0]);
    assert.match(m[0], /dir="ltr"/, m[0]);
  }
  for (const m of html.matchAll(/<[a-z]+ [^>]*lang="en"[^>]*>/g)) assert.match(m[0], /class="[^"]*\ben\b/, m[0]);
});
