// Read-only checks that look for evidence in a local project folder.
// Files whose names look like secrets are never opened: only their names are used.
// Links and junctions are followed only while they stay inside the folder. No program is run.

import { existsSync, readFileSync, readdirSync, realpathSync, statSync } from "node:fs";
import { basename, isAbsolute, join, relative, sep } from "node:path";
import { trackedPaths } from "./gitindex.js";
import { decodeSecurityTxt, validateSecurityTxt } from "./securitytxt.js";
import { looksLikeSbom } from "./sbom.js";

/** Check results: pass = evidence found, fail = a problem was found, absent = nothing found, n/a, not-checked. */
export const CHECK_STATUSES = ["pass", "fail", "absent", "n/a", "not-checked"];

const MAX_TEXT = 256 * 1024;
const MAX_JSON = 50 * 1024 * 1024;

const ENV_EXAMPLE = /^\.env\.(example|sample|template|dist|defaults)$/i;

/** True for file names that usually hold secrets. Used to avoid opening them and to flag tracked ones. */
export function isSecretName(name) {
  const base = basename(String(name).replace(/\\/g, "/"));
  if (ENV_EXAMPLE.test(base)) return false;
  return /^\.env(\..+)?$/i.test(base)
    || /\.(pem|key|p12|pfx|jks|keystore|ppk|kdbx|asc\.key)$/i.test(base)
    || /^id_(rsa|dsa|ecdsa|ed25519)$/i.test(base)
    || /^(credentials|service-account|secrets?)\.json$/i.test(base)
    || /^\.(netrc|pgpass)$/i.test(base);
}

/**
 * The real path of full, after following every link and junction on the way, if it exists and is still
 * inside dir. Otherwise null. A link can therefore never lead a check outside the folder.
 */
export function insideReal(dir, full) {
  let root;
  let real;
  try {
    root = realpathSync(dir);
    real = realpathSync(full);
  } catch {
    return null;
  }
  const rel = relative(root, real);
  if (rel === "") return real;
  if (rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) return null;
  return real;
}

/** A regular file inside dir (links are followed only when they stay inside dir). */
function isFile(dir, full) {
  const real = insideReal(dir, full);
  if (!real) return false;
  try {
    return statSync(real).isFile();
  } catch {
    return false;
  }
}

/** File names in a folder inside dir, or null. */
function listDir(dir, sub) {
  const real = insideReal(dir, join(dir, sub));
  if (!real) return null;
  try {
    return statSync(real).isDirectory() ? readdirSync(real) : null;
  } catch {
    return null;
  }
}

/** Bytes of a small file inside dir, or null. Never opens a file named like a secret, by its own name or its target's. */
function readSmall(dir, full, max = MAX_TEXT) {
  if (isSecretName(full)) throw new Error("refusing to open a file named like a secret");
  const real = insideReal(dir, full);
  if (!real) return null;
  if (isSecretName(real)) throw new Error("refusing to open a file named like a secret");
  const st = statSync(real);
  if (!st.isFile() || st.size > max) return null;
  return readFileSync(real);
}

const result = (id, status, en, ar, details = []) => ({ id, status, en, ar, details });

// A contact in SECURITY.md: an email address, a mailto: link, or an https link whose line or address is about reporting.
const EMAIL_IN_TEXT = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;
const REPORT_WORDS = /security|report|advisor|vulnerab|disclos/i;
function hasContact(text) {
  if (EMAIL_IN_TEXT.test(text)) return true;
  return text.split(/\r?\n/).some((line) => /https:\/\/\S+/.test(line) && REPORT_WORDS.test(line));
}

/** SECURITY.md in the root, .github/ or docs/, with a contact (an email address, or an https link for reports). */
export function checkSecurityMd(dir) {
  for (const sub of ["", ".github", "docs"]) {
    const names = listDir(dir, sub);
    if (!names) continue;
    const name = names.find((n) => n.toLowerCase() === "security.md");
    if (!name || !isFile(dir, join(dir, sub, name))) continue;
    const where = sub ? `${sub}/${name}` : name;
    const bytes = readSmall(dir, join(dir, sub, name));
    const text = bytes ? bytes.toString("utf8") : "";
    if (hasContact(text)) {
      return result("security-md", "pass", `${where} found, with a contact.`, `وُجد ${where} وفيه جهة اتصال.`, [where]);
    }
    return result("security-md", "fail", `${where} found, but it has no email address or https link to report to.`, `وُجد ${where} لكن ليس فيه بريد إلكتروني أو رابط https للإبلاغ.`, [where]);
  }
  return result("security-md", "absent", "No SECURITY.md in the folder, .github/ or docs/.", "لا يوجد SECURITY.md في المجلد ولا في .github/ ولا في docs/.");
}

export const SECURITY_TXT_PLACES = [
  ".well-known/security.txt",
  "public/.well-known/security.txt",
  "static/.well-known/security.txt",
  "web/.well-known/security.txt",
  "www/.well-known/security.txt",
  "public_html/.well-known/security.txt",
  "htdocs/.well-known/security.txt",
  "security.txt",
];

/** A security.txt in the usual web root folders, checked against RFC 9116. */
export function checkSecurityTxt(dir, { now, path } = {}) {
  const candidates = path ? [path] : SECURITY_TXT_PLACES;
  for (const rel of candidates) {
    // An absolute path given on the command line is the user's own choice; every other path must stay inside the folder.
    const full = isAbsolute(rel) ? rel : join(dir, rel);
    const root = isAbsolute(rel) ? full : dir;
    if (isSecretName(full) || !isFile(root, full)) continue;
    const bytes = readSmall(root, full, 1024 * 1024);
    if (!bytes) return result("security-txt", "fail", `${rel} is larger than 1 MiB.`, `${rel} أكبر من 1 ميغابايت.`, [rel]);
    const text = decodeSecurityTxt(bytes);
    if (text === null) return result("security-txt", "fail", `${rel} is not valid UTF-8.`, `${rel} ليس بترميز UTF-8 صالح.`, [rel]);
    const v = validateSecurityTxt(text, { now, path: rel, bytes: bytes.length });
    const details = [rel, ...v.errors.map((e) => `error: ${e.message}`), ...v.warnings.map((w) => `warning: ${w.message}`)];
    if (!v.valid) {
      const expired = v.errors.some((e) => e.code === "expired");
      return expired
        ? result("security-txt", "fail", `${rel} has expired (${v.expires}).`, `انتهت صلاحية ${rel} (${v.expires}).`, details)
        : result("security-txt", "fail", `${rel} has ${v.errors.length} error(s) against RFC 9116.`, `في ${rel} عدد ${v.errors.length} من الأخطاء وفق RFC 9116.`, details);
    }
    return result("security-txt", "pass", `${rel} is valid and expires on ${v.expires}.`, `${rel} صالح وينتهي في ${v.expires}.`, details);
  }
  if (path) return result("security-txt", "absent", `${path} was not found.`, `لم يوجد ${path}.`);
  return result("security-txt", "absent", "No security.txt in .well-known/ or the usual web root folders. If your server publishes it another way, say so in the answers file.", "لا يوجد security.txt في \u200E.well-known/ ولا في مجلدات الموقع المعتادة. وإن كان الخادم ينشره بطريقة أخرى فاذكر ذلك في ملف الإجابات.");
}

const SBOM_NAME = /(^|[._-])(s?bom|cdx|cyclonedx|spdx)([._-][^/]*)?\.json$/i;

/** An SBOM file (CycloneDX or SPDX JSON) in the folder, sbom/, docs/, dist/ or release/. */
export function checkSbom(dir) {
  for (const sub of ["", "sbom", "docs", "dist", "release"]) {
    const names = listDir(dir, sub);
    if (!names) continue;
    for (const name of names.filter((n) => SBOM_NAME.test(n) && !isSecretName(n)).sort()) {
      const full = join(dir, sub, name);
      if (!isFile(dir, full)) continue;
      const bytes = readSmall(dir, full, MAX_JSON);
      let json = null;
      try {
        json = bytes ? JSON.parse(bytes.toString("utf8").replace(/^\uFEFF/, "")) : null;
      } catch {
        // not JSON: not an SBOM
      }
      if (!looksLikeSbom(json)) continue;
      const rel = sub ? `${sub}/${name}` : name;
      const kind = json.bomFormat === "CycloneDX" ? `CycloneDX ${json.specVersion ?? ""}`.trim() : json.spdxVersion;
      const count = Array.isArray(json.components) ? json.components.length : Array.isArray(json.packages) ? json.packages.length : 0;
      return result("sbom", "pass", `${rel} found (${kind}, ${count} components).`, `وُجد ${rel} (${kind}، ${count} مكوّناً).`, [rel]);
    }
  }
  return result("sbom", "absent", "No SBOM file (CycloneDX or SPDX JSON) found. Run: security-compliance-kit sbom", "لم يوجد ملف SBOM (CycloneDX أو SPDX بصيغة JSON). شغّل: security-compliance-kit sbom");
}

const LOCKS = [
  { manifest: "package.json", locks: ["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"], needs: (dir) => hasNpmDeps(dir) },
  { manifest: "composer.json", locks: ["composer.lock"], needs: (dir) => hasComposerDeps(dir) },
  { manifest: "Pipfile", locks: ["Pipfile.lock"] },
  // setuptools and hatch projects have no lockfile by design; only Poetry, PDM and uv write one.
  { manifest: "pyproject.toml", locks: ["poetry.lock", "uv.lock", "pdm.lock", "requirements.txt"], needs: (dir) => usesPythonLocker(dir) },
  { manifest: "Gemfile", locks: ["Gemfile.lock"] },
  { manifest: "go.mod", locks: ["go.sum"] },
  // A Rust library does not commit Cargo.lock, so a missing one is "no evidence", not a gap.
  { manifest: "Cargo.toml", locks: ["Cargo.lock"], optional: true },
];

function usesPythonLocker(dir) {
  try {
    const bytes = readSmall(dir, join(dir, "pyproject.toml"));
    return bytes ? /^\s*\[tool\.(poetry|pdm|uv)[\].]/m.test(bytes.toString("utf8")) : true;
  } catch {
    return true; // cannot tell, so expect a lockfile
  }
}

function jsonDeps(dir, file, keys) {
  try {
    const bytes = readSmall(dir, join(dir, file));
    const json = bytes ? JSON.parse(bytes.toString("utf8").replace(/^\uFEFF/, "")) : {};
    return keys.some((k) => json[k] && typeof json[k] === "object" && Object.keys(json[k]).filter((n) => file !== "composer.json" || !/^(php|ext-.+|lib-.+)$/i.test(n)).length > 0);
  } catch {
    return true; // cannot tell, so expect a lockfile
  }
}
const hasNpmDeps = (dir) => jsonDeps(dir, "package.json", ["dependencies", "devDependencies", "optionalDependencies"]);
const hasComposerDeps = (dir) => jsonDeps(dir, "composer.json", ["require", "require-dev"]);

/** A lockfile next to each package manifest in the folder. */
export function checkLockfiles(dir) {
  const found = [];
  const missing = [];
  const optional = [];
  for (const l of LOCKS) {
    if (!isFile(dir, join(dir, l.manifest))) continue;
    if (l.needs && !l.needs(dir)) continue;
    const lock = l.locks.find((f) => isFile(dir, join(dir, f)));
    if (lock) found.push(`${l.manifest} -> ${lock}`);
    else if (l.optional) optional.push(l.manifest);
    else missing.push(l.manifest);
  }
  if (missing.length) return result("lockfile", "fail", `No lockfile for: ${missing.join(", ")}.`, `لا يوجد ملف قفل لـ: ${missing.join("، ")}.`, [...found, ...missing.map((m) => `${m} -> (none)`)]);
  if (optional.length) {
    return result("lockfile", "absent", `No lockfile for: ${optional.join(", ")}. A library does not need one; an application should commit it.`, `لا يوجد ملف قفل لـ: ${optional.join("، ")}. لا تحتاج المكتبة إليه، أما التطبيق فينبغي أن يحفظه في المستودع.`, [...found, ...optional.map((m) => `${m} -> (none)`)]);
  }
  if (found.length) return result("lockfile", "pass", `Lockfile found for every manifest (${found.length}).`, `يوجد ملف قفل لكل ملف تعريف حزم (${found.length}).`, found);
  return result("lockfile", "n/a", "No package manifest with dependencies in the folder.", "لا يوجد في المجلد ملف تعريف حزم فيه اعتماديات.");
}

/** .gitignore rules for .env files and private keys. Only .gitignore is read. */
export function checkGitignore(dir) {
  const path = join(dir, ".gitignore");
  if (!isFile(dir, path)) {
    if (!existsSync(join(dir, ".git"))) return result("gitignore-secrets", "n/a", "Not a git repository and no .gitignore.", "ليس مستودع git ولا يوجد \u200E.gitignore.");
    return result("gitignore-secrets", "fail", "No .gitignore in the repository.", "لا يوجد \u200E.gitignore في المستودع.");
  }
  const bytes = readSmall(dir, path);
  const rules = (bytes ? bytes.toString("utf8") : "").split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith("#") && !l.startsWith("!"));
  const clean = rules.map((r) => r.replace(/^\/|^\*\*\//, ""));
  const env = clean.some((r) => /^\.env(\*|\.\*)?$/.test(r) || r === "*.env");
  const keys = clean.some((r) => /^\*\.(pem|key)$/.test(r));
  if (env && keys) return result("gitignore-secrets", "pass", ".gitignore ignores .env files and private keys.", "يتجاهل \u200E.gitignore ملفات \u200E.env والمفاتيح الخاصة.");
  const lack = [!env && ".env", !keys && "*.pem / *.key"].filter(Boolean);
  return result("gitignore-secrets", "fail", `.gitignore has no rule for: ${lack.join(", ")}.`, `لا توجد في \u200E.gitignore قاعدة لـ: ${lack.join("، ")}.`);
}

/**
 * Files tracked by git whose names look like secrets. The git index file is read directly (names only):
 * git is never run, so nothing in the checked repository's configuration can start a program.
 * options.git: function(dir) returning the list of tracked paths, for tests.
 */
export function checkTrackedSecretNames(dir, { git } = {}) {
  if (!existsSync(join(dir, ".git"))) return result("tracked-secret-names", "n/a", "Not a git repository.", "ليس مستودع git.");
  let paths;
  try {
    paths = git ? git(dir) : trackedPaths(dir);
  } catch {
    paths = undefined;
  }
  if (!Array.isArray(paths)) return result("tracked-secret-names", "not-checked", "Could not read the git index to list tracked files.", "تعذّرت قراءة فهرس git لسرد الملفات المتتبَّعة.");
  const hits = paths.filter(Boolean).filter(isSecretName);
  if (hits.length) {
    return result("tracked-secret-names", "fail", `${hits.length} tracked file(s) are named like secrets. They were not opened. Remove them from git and rotate any secret they held.`, `يوجد ${hits.length} من الملفات المتتبَّعة بأسماء تشبه الأسرار، ولم تُفتح. أزلها من git وغيّر أي سر كان فيها.`, hits.slice(0, 50));
  }
  return result("tracked-secret-names", "pass", "No tracked file is named like a secret (names only were checked).", "لا يوجد ملف متتبَّع باسم يشبه الأسرار (فُحصت الأسماء فقط).");
}

const UPDATE_CONFIGS = [".github/dependabot.yml", ".github/dependabot.yaml", "renovate.json", "renovate.json5", ".renovaterc", ".renovaterc.json", ".github/renovate.json", ".github/renovate.json5", ".gitlab/renovate.json"];

/** Configuration for an automatic dependency update tool. */
export function checkDependencyUpdates(dir) {
  const found = UPDATE_CONFIGS.filter((f) => isFile(dir, join(dir, f)));
  if (found.length) return result("dependency-updates", "pass", `Dependency update configuration found: ${found.join(", ")}.`, `وُجدت إعدادات تحديث الاعتماديات: ${found.join("، ")}.`, found);
  return result("dependency-updates", "absent", "No Dependabot or Renovate configuration found.", "لم توجد إعدادات Dependabot أو Renovate.");
}

/** Run every check on a folder. */
export function runChecks(dir, options = {}) {
  if (!existsSync(dir) || !statSync(dir).isDirectory()) throw new Error(`Not a folder: ${dir}`);
  return [
    checkSecurityMd(dir),
    checkSecurityTxt(dir, { now: options.now, path: options.securityTxt }),
    checkSbom(dir),
    checkLockfiles(dir),
    checkGitignore(dir),
    checkTrackedSecretNames(dir, { git: options.git }),
    checkDependencyUpdates(dir),
  ];
}
