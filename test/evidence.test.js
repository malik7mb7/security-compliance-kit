import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { checkDependencyUpdates, checkGitignore, checkLockfiles, checkSbom, checkSecurityMd, checkSecurityTxt, checkTrackedSecretNames, insideReal, isSecretName, runChecks } from "../src/evidence.js";
import { parseIndex } from "../src/gitindex.js";
import { NOW, NPM_LOCK, project } from "./helpers.js";

const TXT = "Contact: mailto:security@example.com\nExpires: 2027-06-01T00:00:00Z\n";

test("secret-like names are recognised; example files are not", () => {
  for (const n of [".env", ".env.local", "config/.env.production", "server.key", "cert.pem", "id_rsa", "id_ed25519", "store.p12", "credentials.json", ".netrc", "a\\b\\.env"]) assert.ok(isSecretName(n), n);
  for (const n of [".env.example", ".env.sample", "README.md", "package.json", "keys.md", "public.pem.txt"]) assert.ok(!isSecretName(n), n);
});

test("SECURITY.md: found with a contact, found without one, missing", () => {
  const a = project({ ".github/SECURITY.md": "# Security\n\nWrite to security@example.com.\n" });
  const b = project({ "SECURITY.md": "# Security\n\nPlease report problems.\n" });
  const c = project({});
  try {
    assert.equal(checkSecurityMd(a.dir).status, "pass");
    assert.deepEqual(checkSecurityMd(a.dir).details, [".github/SECURITY.md"]);
    assert.equal(checkSecurityMd(b.dir).status, "fail");
    assert.equal(checkSecurityMd(c.dir).status, "absent");
  } finally {
    a.cleanup();
    b.cleanup();
    c.cleanup();
  }
});

test("security.txt: valid, expired, in a web root folder, or missing", () => {
  const a = project({ ".well-known/security.txt": TXT });
  const b = project({ "public/.well-known/security.txt": "Contact: mailto:security@example.com\nExpires: 2026-01-01T00:00:00Z\n" });
  const c = project({});
  try {
    const ra = checkSecurityTxt(a.dir, { now: NOW });
    assert.equal(ra.status, "pass");
    assert.match(ra.en, /expires on 2027-06-01/);
    const rb = checkSecurityTxt(b.dir, { now: NOW });
    assert.equal(rb.status, "fail");
    assert.match(rb.en, /expired/);
    assert.equal(checkSecurityTxt(c.dir, { now: NOW }).status, "absent");
  } finally {
    a.cleanup();
    b.cleanup();
    c.cleanup();
  }
});

test("SBOM: a CycloneDX or SPDX JSON file counts; other JSON does not", () => {
  const a = project({ "sbom/app.cdx.json": { bomFormat: "CycloneDX", specVersion: "1.6", components: [{}, {}] } });
  const b = project({ "spdx.json": { spdxVersion: "SPDX-2.3", packages: [{}] } });
  const c = project({ "bom.json": { hello: "world" } });
  try {
    const ra = checkSbom(a.dir);
    assert.equal(ra.status, "pass");
    assert.match(ra.en, /CycloneDX 1\.6, 2 components/);
    assert.equal(checkSbom(b.dir).status, "pass");
    assert.equal(checkSbom(c.dir).status, "absent");
  } finally {
    a.cleanup();
    b.cleanup();
    c.cleanup();
  }
});

test("lockfiles: present, missing, or not needed", () => {
  const a = project({ "package.json": { dependencies: { x: "1" } }, "package-lock.json": NPM_LOCK });
  const b = project({ "package.json": { dependencies: { x: "1" } }, "composer.json": { require: { php: ">=8.1", "demo/http": "^5" } } });
  const c = project({ "package.json": { name: "no-deps" }, "composer.json": { require: { php: ">=8.1" } } });
  try {
    assert.equal(checkLockfiles(a.dir).status, "pass");
    const rb = checkLockfiles(b.dir);
    assert.equal(rb.status, "fail");
    assert.match(rb.en, /package\.json, composer\.json/);
    assert.equal(checkLockfiles(c.dir).status, "n/a");
  } finally {
    a.cleanup();
    b.cleanup();
    c.cleanup();
  }
});

test(".gitignore rules for .env and keys", () => {
  const a = project({ ".gitignore": "node_modules/\n.env\n*.pem\n*.key\n" });
  const b = project({ ".gitignore": "node_modules/\n" });
  const c = project({});
  const d = project({});
  mkdirSync(join(d.dir, ".git"));
  try {
    assert.equal(checkGitignore(a.dir).status, "pass");
    const rb = checkGitignore(b.dir);
    assert.equal(rb.status, "fail");
    assert.match(rb.en, /\.env, \*\.pem \/ \*\.key/);
    assert.equal(checkGitignore(c.dir).status, "n/a");
    assert.equal(checkGitignore(d.dir).status, "fail");
  } finally {
    a.cleanup();
    b.cleanup();
    c.cleanup();
    d.cleanup();
  }
});

test("tracked files named like secrets are listed by name only", () => {
  // The dummy .env holds made-up text; the check must not need to open it.
  const p = project({ ".env": "FAKE_VALUE=not-a-real-secret\n" });
  mkdirSync(join(p.dir, ".git"));
  try {
    const listed = ["src/app.js", ".env", ".env.example", "deploy/server.key"];
    const r = checkTrackedSecretNames(p.dir, { git: () => listed });
    assert.equal(r.status, "fail");
    assert.deepEqual(r.details, [".env", "deploy/server.key"]);
    assert.ok(!JSON.stringify(r).includes("not-a-real-secret"), "the contents never reach the result");
    assert.equal(checkTrackedSecretNames(p.dir, { git: () => ["src/app.js", "README.md"] }).status, "pass");
    assert.equal(checkTrackedSecretNames(p.dir, { git: () => { throw new Error("no git"); } }).status, "not-checked");
  } finally {
    p.cleanup();
  }
  const q = project({});
  try {
    assert.equal(checkTrackedSecretNames(q.dir).status, "n/a");
  } finally {
    q.cleanup();
  }
});

test("Dependabot or Renovate configuration", () => {
  const a = project({ ".github/dependabot.yml": "version: 2\n" });
  const b = project({ "renovate.json": "{}" });
  const c = project({});
  try {
    assert.equal(checkDependencyUpdates(a.dir).status, "pass");
    assert.equal(checkDependencyUpdates(b.dir).status, "pass");
    assert.equal(checkDependencyUpdates(c.dir).status, "absent");
  } finally {
    a.cleanup();
    b.cleanup();
    c.cleanup();
  }
});

test("all checks run on a folder; a missing folder is refused", () => {
  const p = project({ "SECURITY.md": "security@example.com", ".well-known/security.txt": TXT });
  try {
    const r = runChecks(p.dir, { now: NOW, git: () => [] });
    assert.deepEqual(r.map((x) => x.id), ["security-md", "security-txt", "sbom", "lockfile", "gitignore-secrets", "tracked-secret-names", "dependency-updates"]);
    for (const x of r) assert.ok(x.en && x.ar, `${x.id} has both languages`);
  } finally {
    p.cleanup();
  }
  assert.throws(() => runChecks(join(p.dir, "gone")), /Not a folder/);
});

/** A git index (version 2) with the given paths, built by hand so the test needs no git. */
function indexBytes(paths) {
  const parts = [Buffer.from("DIRC"), Buffer.from([0, 0, 0, 2]), Buffer.alloc(4)];
  parts[2].writeUInt32BE(paths.length);
  for (const p of paths) {
    const name = Buffer.from(p);
    const fixed = Buffer.alloc(62);
    fixed.writeUInt16BE(Math.min(name.length, 0xfff), 60);
    const len = Math.ceil((62 + name.length + 1) / 8) * 8;
    parts.push(fixed, name, Buffer.alloc(len - 62 - name.length));
  }
  parts.push(Buffer.alloc(20));
  return Buffer.concat(parts);
}

test("the git index is read directly, without running git", () => {
  const p = project({});
  try {
    mkdirSync(join(p.dir, ".git"));
    writeFileSync(join(p.dir, ".git", "index"), indexBytes(["README.md", "config/.env", "keys/deploy.pem"]));
    assert.deepEqual(parseIndex(readFileSync(join(p.dir, ".git", "index"))), ["README.md", "config/.env", "keys/deploy.pem"]);
    const r = checkTrackedSecretNames(p.dir);
    assert.equal(r.status, "fail");
    assert.deepEqual(r.details, ["config/.env", "keys/deploy.pem"]);
    writeFileSync(join(p.dir, ".git", "index"), "not an index");
    assert.equal(checkTrackedSecretNames(p.dir).status, "not-checked");
  } finally {
    p.cleanup();
  }
});

test("a repository's own git settings cannot run a program during the check", { skip: spawnSync("git", ["--version"]).status !== 0 && "git is not installed" }, () => {
  const p = project({ "app.js": "x", ".env": "FAKE=not-real\n" });
  try {
    const git = (...args) => spawnSync("git", ["-c", "core.fsmonitor=false", ...args], { cwd: p.dir, encoding: "utf8" });
    assert.equal(git("init", "-q").status, 0);
    assert.equal(git("add", "app.js", ".env").status, 0);
    // The checked folder asks git to run a program; reading the index must never start it.
    const marker = join(p.dir, "fsmonitor-ran.txt");
    git("config", "core.fsmonitor", `node -e "require('fs').writeFileSync('fsmonitor-ran.txt','x')"`);
    const r = checkTrackedSecretNames(p.dir);
    assert.equal(r.status, "fail");
    assert.deepEqual(r.details, [".env"]);
    runChecks(p.dir, { now: NOW });
    assert.equal(existsSync(marker), false, "the fsmonitor program was not run");
  } finally {
    p.cleanup();
  }
});

test("links and junctions that lead out of the folder are not followed", () => {
  const p = project({ "inside.md": "x" });
  const outside = project({ "security.txt": "Contact: mailto:a@example.com\nExpires: 2027-06-01T00:00:00Z\n", "policy.md": "x" });
  try {
    try {
      symlinkSync(outside.dir, join(p.dir, ".well-known"), "junction");
    } catch {
      return; // links cannot be made here
    }
    assert.equal(insideReal(p.dir, join(p.dir, ".well-known", "security.txt")), null);
    assert.ok(insideReal(p.dir, join(p.dir, "inside.md")));
    assert.notEqual(checkSecurityTxt(p.dir, { now: NOW }).status, "pass");
  } finally {
    p.cleanup();
    outside.cleanup();
  }
});
test("SECURITY.md: an unrelated https link is not a contact", () => {
  const cases = {
    "See https://semver.org for versions.\n": "fail",
    "Report at https://github.com/demo/app/security/advisories/new\n": "pass",
    "Vulnerability reports: https://demo.example/disclose\n": "pass",
    "Write to [us](mailto:team@example.com).\n": "pass",
    "Our report form: https://demo.example/form\n": "pass",
  };
  for (const [text, status] of Object.entries(cases)) {
    const p = project({ "SECURITY.md": `# Security\n\n${text}` });
    try {
      assert.equal(checkSecurityMd(p.dir).status, status, text);
    } finally {
      p.cleanup();
    }
  }
});

test("lockfiles: pyproject.toml without Poetry, PDM or uv, and a Cargo library without Cargo.lock", () => {
  const plain = project({ "pyproject.toml": "[project]\nname = \"demo\"\n" });
  const poetry = project({ "pyproject.toml": "[tool.poetry]\nname = \"demo\"\n" });
  const req = project({ "pyproject.toml": "[tool.uv]\ndev-dependencies = []\n", "requirements.txt": "demo==1.0\n" });
  const cargo = project({ "Cargo.toml": "[package]\nname = \"demo\"\n" });
  try {
    assert.equal(checkLockfiles(plain.dir).status, "n/a");
    assert.equal(checkLockfiles(poetry.dir).status, "fail");
    assert.equal(checkLockfiles(req.dir).status, "pass");
    assert.equal(checkLockfiles(cargo.dir).status, "absent");
  } finally {
    plain.cleanup();
    poetry.cleanup();
    req.cleanup();
    cargo.cleanup();
  }
});

test("evidence source holds no literal invisible or direction characters", () => {
  for (const f of ["src/evidence.js", "src/cli.js", "src/sbom.js", "src/securitytxt.js", "src/stamp.js", "src/report.js", "src/docs.js"]) {
    const text = readFileSync(new URL(`../${f}`, import.meta.url), "utf8");
    assert.doesNotMatch(text, /[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]/, f);
  }
});
