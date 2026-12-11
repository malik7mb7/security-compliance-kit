import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { main } from "../src/cli.js";
import { captureIo, NPM_LOCK, project } from "./helpers.js";

const EXAMPLES = new URL("../examples/", import.meta.url);
const example = (name) => fileURLToPath(new URL(name, EXAMPLES));

test("help, version, unknown commands and bad options", () => {
  let io = captureIo();
  assert.equal(main([], io), 0);
  assert.match(io.stdout, /Usage: security-compliance-kit/);
  assert.match(io.stdout, /does not certify anything/);
  io = captureIo();
  assert.equal(main(["--version"], io), 0);
  assert.match(io.stdout, /^\d+\.\d+\.\d+/);
  io = captureIo();
  assert.equal(main(["audit"], io), 2);
  io = captureIo();
  assert.equal(main(["checklist", "--colour"], io), 2);
  io = captureIo();
  assert.equal(main(["checklist", "--scope", "moon"], io), 2);
  assert.match(io.stderr, /Unknown scope/);
  io = captureIo();
  assert.equal(main(["checklist", "--lang", "fr"], io), 2);
  io = captureIo();
  assert.equal(main(["check", "--format", "pdf"], io), 2);
});

test("checklist prints Markdown in Arabic or CSV", () => {
  let io = captureIo();
  assert.equal(main(["checklist", "--scope", "website", "--lang", "ar"], io), 0);
  assert.match(io.stdout, /قائمة التحقق الأمنية/);
  io = captureIo();
  assert.equal(main(["checklist", "--framework", "jo-ncsc-ctr-2023", "--csv"], io), 0);
  assert.match(io.stdout, /^id,area,scope/);
  assert.match(io.stdout, /JO-CTR 6b-/);
  io = captureIo();
  assert.equal(main(["checklist", "--csv", "--lang", "ar"], io), 2);
});

test("frameworks lists sources", () => {
  const io = captureIo();
  assert.equal(main(["frameworks"], io), 0);
  assert.match(io.stdout, /https:\/\/nca\.gov\.sa/);
});

test("docs then check: the generated files are found as evidence", () => {
  const p = project({});
  try {
    let io = captureIo();
    assert.equal(main(["docs", example("profile.json"), "--out", p.dir], io), 0, io.stderr);
    assert.match(io.stdout, /wrote \.well-known\/security\.txt/);
    io = captureIo();
    assert.equal(main(["securitytxt", join(p.dir, ".well-known", "security.txt")], io), 0, io.stdout);
    assert.match(io.stdout, /no errors against RFC 9116/);
    io = captureIo();
    const out = join(p.dir, "report.html");
    assert.equal(main(["check", p.dir, "--answers", example("answers.json"), "--out", out], io), 0, io.stderr);
    const html = readFileSync(out, "utf8");
    assert.match(html, /<!DOCTYPE html>/);
    assert.match(html, /security-md/);
    assert.match(io.stderr, /Evidence found \d+/);
    io = captureIo();
    assert.equal(main(["check", p.dir, "--answers", example("answers.json"), "--format", "json", "--fail-on-gap"], io), 3);
    const report = JSON.parse(io.stdout);
    assert.ok(report.counts.gap >= 1);
    io = captureIo();
    assert.equal(main(["docs", example("profile.json"), "--out", p.dir], io), 0, "running docs again replaces its own files");
  } finally {
    p.cleanup();
  }
});

test("docs reports profile problems with exit code 1", () => {
  const p = project({ "profile.json": { organisation: { en: "X", ar: "س" } } });
  try {
    const io = captureIo();
    assert.equal(main(["docs", join(p.dir, "profile.json"), "--out", join(p.dir, "out")], io), 1);
    assert.match(io.stderr, /Error: "website"/);
    assert.ok(!existsSync(join(p.dir, "out")));
  } finally {
    p.cleanup();
  }
});

test("securitytxt: errors give exit code 1, JSON output on request", () => {
  const p = project({ "security.txt": "Expires: soon\n" });
  try {
    let io = captureIo();
    assert.equal(main(["securitytxt", join(p.dir, "security.txt")], io), 1);
    assert.match(io.stdout, /Contact is required/);
    io = captureIo();
    assert.equal(main(["securitytxt", join(p.dir, "security.txt"), "--json"], io), 1);
    assert.equal(JSON.parse(io.stdout).valid, false);
    io = captureIo();
    assert.equal(main(["securitytxt", join(p.dir, "missing.txt")], io), 1);
    assert.match(io.stderr, /Cannot read/);
  } finally {
    p.cleanup();
  }
});

test("sbom writes a file and will not replace a file it did not write", () => {
  const p = project({ "package-lock.json": NPM_LOCK, "mine.json": "{}" });
  try {
    let io = captureIo();
    const out = join(p.dir, "sbom.cdx.json");
    assert.equal(main(["sbom", p.dir, "--prod", "--out", out], io), 0, io.stderr);
    const bom = JSON.parse(readFileSync(out, "utf8"));
    assert.equal(bom.specVersion, "1.6");
    assert.ok(!bom.components.some((c) => c.name === "test-runner-demo"));
    assert.match(io.stderr, /without development dependencies/);
    io = captureIo();
    assert.equal(main(["sbom", p.dir, "--out", out], io), 0, "its own file can be replaced");
    io = captureIo();
    assert.equal(main(["sbom", p.dir, "--out", join(p.dir, "mine.json")], io), 1);
    assert.match(io.stderr, /not an unchanged file written by this tool/);
    assert.equal(main(["sbom", p.dir, "--out", join(p.dir, "mine.json"), "--force"], captureIo()), 0);
    // An SBOM the user edited is not replaced.
    const edited = JSON.parse(readFileSync(out, "utf8"));
    edited.components.pop();
    writeFileSync(out, JSON.stringify(edited));
    assert.equal(main(["sbom", p.dir, "--out", out], captureIo()), 1);
    // Secret-named targets are refused even with --force, and never read.
    writeFileSync(join(p.dir, ".env"), "TOKEN=x\n");
    io = captureIo();
    assert.equal(main(["sbom", p.dir, "--out", join(p.dir, ".env"), "--force"], io), 1);
    assert.match(io.stderr, /looks like a secrets file/);
    assert.equal(readFileSync(join(p.dir, ".env"), "utf8"), "TOKEN=x\n");
  } finally {
    p.cleanup();
  }
});

test("check refuses a broken answers file", () => {
  const p = project({});
  try {
    writeFileSync(join(p.dir, "answers.json"), JSON.stringify({ answers: { "GOV-01": { status: "maybe" } } }));
    let io = captureIo();
    assert.equal(main(["check", p.dir, "--answers", join(p.dir, "answers.json")], io), 1);
    assert.match(io.stderr, /must be one of/);
    writeFileSync(join(p.dir, "bad.json"), "{");
    io = captureIo();
    assert.equal(main(["check", p.dir, "--answers", join(p.dir, "bad.json")], io), 1);
    assert.match(io.stderr, /not valid JSON/);
  } finally {
    p.cleanup();
  }
});

test("the bin file runs the CLI", () => {
  const bin = readFileSync(new URL("../bin/security-compliance-kit.js", import.meta.url), "utf8");
  assert.match(bin, /^#!\/usr\/bin\/env node/);
  assert.match(bin, /process\.exitCode = main\(\)/);
});
