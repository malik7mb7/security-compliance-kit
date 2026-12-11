// CycloneDX 1.6 JSON SBOM from package-lock.json (lockfileVersion 2 or 3) and composer.lock.
// Reads lockfiles only. No network calls, no package scripts are run.
// Spec: https://cyclonedx.org/docs/1.6/json/ and purl: https://github.com/package-url/purl-spec

import { existsSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { KIT_VERSION } from "./version.js";

const MAX_LOCK = 100 * 1024 * 1024;

/** Package URL for npm. */
export function npmPurl(name, version) {
  const at = name.startsWith("@") ? name.indexOf("/") : -1;
  const ns = at > 0 ? `${encodeURIComponent(name.slice(0, at))}/` : "";
  const base = at > 0 ? name.slice(at + 1) : name;
  return `pkg:npm/${ns}${encodeURIComponent(base)}@${encodeURIComponent(version)}`;
}

const COMPOSER_NAME = /^[^/\s]+\/[^/\s]+$/;

/** Package URL for Composer. The purl spec lowercases the vendor and the name. */
export function composerPurl(name, version) {
  if (typeof name !== "string" || !COMPOSER_NAME.test(name)) throw new Error(`"${String(name)}" is not a Composer package name (vendor/name).`);
  const [vendor, pkg] = name.toLowerCase().split("/");
  return `pkg:composer/${encodeURIComponent(vendor)}/${encodeURIComponent(pkg)}@${encodeURIComponent(version)}`;
}

const SRI = { sha512: ["SHA-512", 64], sha384: ["SHA-384", 48], sha256: ["SHA-256", 32], sha1: ["SHA-1", 20] };

/** npm "integrity" (Subresource Integrity, base64) to CycloneDX hashes (hex). A value of the wrong length is dropped. */
export function sriToHashes(integrity) {
  const out = [];
  for (const part of String(integrity ?? "").split(/\s+/).filter(Boolean)) {
    const m = /^(sha\d+)-([A-Za-z0-9+/]+={0,2})$/.exec(part);
    if (!m || !SRI[m[1]] || m[2].length % 4 !== 0) continue;
    const bytes = Buffer.from(m[2], "base64");
    const [alg, size] = SRI[m[1]];
    if (bytes.length !== size) continue;
    out.push({ alg, content: bytes.toString("hex") });
  }
  return out;
}

const licenses = (value) => {
  const list = Array.isArray(value) ? value : value ? [value] : [];
  return list.filter((l) => typeof l === "string" && l.trim()).map((l) => ({ license: { name: l.trim() } }));
};

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const depNames = (v) => (isObject(v) ? Object.keys(v) : []);

/** The package name from a package-lock "packages" key such as "node_modules/a/node_modules/@s/b". */
function nameFromPath(path) {
  const i = path.lastIndexOf("node_modules/");
  return path.slice(i + "node_modules/".length);
}

/** Resolve a dependency the way Node does: look in nested node_modules first, then walk up. */
function resolveNpm(packages, fromPath, dep) {
  let base = fromPath;
  for (;;) {
    const candidate = `${base ? `${base}/` : ""}node_modules/${dep}`;
    if (Object.hasOwn(packages, candidate)) return candidate;
    if (!base) return null;
    const i = base.lastIndexOf("/node_modules/");
    base = i === -1 ? "" : base.slice(0, i);
  }
}

/** Components and graph from a parsed package-lock.json. Workspace packages (links) are included. */
export function fromPackageLock(lock, { dev = true } = {}) {
  if (!isObject(lock) || !Object.hasOwn(lock, "packages")) {
    throw new Error("package-lock.json has no \"packages\" section. Run npm 7 or later to write lockfileVersion 2 or 3.");
  }
  if (!isObject(lock.packages)) throw new Error("package-lock.json: \"packages\" must be an object.");
  const packages = lock.packages;
  for (const [path, pkg] of Object.entries(packages)) {
    if (!isObject(pkg)) throw new Error(`package-lock.json: the entry "${path}" is not an object.`);
    for (const k of ["name", "version", "resolved", "integrity"]) {
      if (pkg[k] !== undefined && typeof pkg[k] !== "string") throw new Error(`package-lock.json: "${k}" of "${path}" must be text.`);
    }
  }
  const root = packages[""] ?? {};
  const refOf = new Map();
  const added = new Set();
  const components = [];
  const add = (path, pkg, name) => {
    const purl = npmPurl(name, pkg.version);
    if (!added.has(purl)) {
      added.add(purl);
      const c = { type: "library", "bom-ref": purl, name, version: pkg.version, purl, scope: pkg.dev || pkg.optional || pkg.devOptional ? "optional" : "required" };
      const hashes = sriToHashes(pkg.integrity);
      if (hashes.length) c.hashes = hashes;
      const lic = licenses(pkg.license);
      if (lic.length) c.licenses = lic;
      if (pkg.resolved && /^https:\/\//.test(pkg.resolved)) c.externalReferences = [{ type: "distribution", url: pkg.resolved }];
      components.push(c);
    }
    refOf.set(path, purl);
  };
  for (const [path, pkg] of Object.entries(packages)) {
    if (!path || !path.includes("node_modules/")) continue; // root and workspace folders: reached through their links
    if (!dev && pkg.dev) continue;
    if (pkg.link) {
      // A workspace: the link points at a folder entry that holds the version.
      const target = typeof pkg.resolved === "string" ? pkg.resolved : null;
      const tpkg = target && isObject(packages[target]) ? packages[target] : null;
      if (!tpkg || typeof tpkg.version !== "string") continue;
      add(path, tpkg, typeof tpkg.name === "string" ? tpkg.name : nameFromPath(path));
      refOf.set(target, refOf.get(path));
      continue;
    }
    if (!pkg.version) continue;
    add(path, pkg, pkg.name ?? nameFromPath(path));
  }
  const depsOf = (path, pkg, includeDev) => {
    const names = [...depNames(pkg.dependencies), ...depNames(pkg.optionalDependencies), ...depNames(pkg.peerDependencies), ...(includeDev ? depNames(pkg.devDependencies) : [])];
    const refs = new Set();
    for (const dep of names) {
      const target = resolveNpm(packages, path, dep);
      if (target && refOf.has(target)) refs.add(refOf.get(target));
    }
    return [...refs].sort();
  };
  const direct = depsOf("", root, dev);
  const graph = new Map();
  for (const [path, purl] of refOf) {
    const pkg = packages[path];
    if (pkg.link) continue; // its folder entry holds the dependencies
    graph.set(purl, [...new Set([...(graph.get(purl) ?? []), ...depsOf(path, pkg, false)])].sort());
  }
  for (const purl of new Set(refOf.values())) if (!graph.has(purl)) graph.set(purl, []);
  const text = (v) => (typeof v === "string" ? v : undefined);
  return { rootName: text(root.name) ?? text(lock.name), rootVersion: text(root.version) ?? text(lock.version), components, direct, graph };
}

const PLATFORM = /^(php|php-64bit|hhvm|composer|composer-plugin-api|composer-runtime-api|ext-.+|lib-.+)$/i;

/** Components and graph from a parsed composer.lock (and composer.json for the direct list, when given). */
export function fromComposerLock(lock, { dev = true, manifest } = {}) {
  if (!isObject(lock) || !Array.isArray(lock.packages)) throw new Error("composer.lock has no \"packages\" list.");
  const devList = lock["packages-dev"] ?? [];
  if (!Array.isArray(devList)) throw new Error("composer.lock: \"packages-dev\" must be a list.");
  const all = [...lock.packages.map((p) => ({ p, isDev: false })), ...(dev ? devList.map((p) => ({ p, isDev: true })) : [])];
  for (const { p } of all) {
    if (!isObject(p)) throw new Error("composer.lock: every package must be an object.");
    if (typeof p.name !== "string" || !COMPOSER_NAME.test(p.name)) throw new Error(`composer.lock: "${String(p.name)}" is not a package name (vendor/name).`);
    if (typeof p.version !== "string" || !p.version) throw new Error(`composer.lock: ${p.name} has no version.`);
  }
  const refOf = new Map();
  const components = [];
  for (const { p, isDev } of all) {
    const purl = composerPurl(p.name, p.version);
    if (refOf.has(p.name.toLowerCase())) continue;
    refOf.set(p.name.toLowerCase(), purl);
    const c = { type: "library", "bom-ref": purl, name: p.name, version: p.version, purl, scope: isDev ? "optional" : "required" };
    const lic = licenses(p.license);
    if (lic.length) c.licenses = lic;
    if (typeof p.dist?.shasum === "string" && /^[a-f0-9]{40}$/i.test(p.dist.shasum)) c.hashes = [{ alg: "SHA-1", content: p.dist.shasum.toLowerCase() }];
    if (typeof p.source?.url === "string" && /^https:\/\//.test(p.source.url)) c.externalReferences = [{ type: "vcs", url: p.source.url }];
    components.push(c);
  }
  const refsFor = (req) => [...new Set(depNames(req).filter((n) => !PLATFORM.test(n)).map((n) => refOf.get(n.toLowerCase())).filter(Boolean))].sort();
  const graph = new Map();
  for (const { p } of all) graph.set(refOf.get(p.name.toLowerCase()), refsFor(p.require));
  // Without composer.json, a package nothing else requires is taken as direct.
  let direct;
  if (isObject(manifest)) direct = refsFor({ ...(isObject(manifest.require) ? manifest.require : {}), ...(dev && isObject(manifest["require-dev"]) ? manifest["require-dev"] : {}) });
  else {
    const required = new Set([...graph.values()].flat());
    direct = components.map((c) => c.purl).filter((r) => !required.has(r)).sort();
  }
  const text = (v) => (typeof v === "string" ? v : undefined);
  return { rootName: text(manifest?.name), rootVersion: text(manifest?.version), components, direct, graph };
}

const readJson = (path) => {
  let size;
  try {
    size = statSync(path).size;
  } catch (e) {
    throw new Error(`Cannot read ${path}: ${e.code ?? e.message}`);
  }
  if (size > MAX_LOCK) throw new Error(`${path} is larger than ${MAX_LOCK / 1024 / 1024} MiB.`);
  try {
    return JSON.parse(readFileSync(path, "utf8").replace(/^\uFEFF/, ""));
  } catch (e) {
    throw new Error(`Cannot read ${path}: ${e instanceof SyntaxError ? "not valid JSON" : e.code ?? e.message}`);
  }
};

/**
 * Build a CycloneDX 1.6 BOM for a project folder.
 * options: { dev = true, now = new Date(), serial = random, name, version }
 * Returns { bom, sources } where sources lists the lockfiles read.
 */
export function buildSbom(dir, options = {}) {
  const dev = options.dev !== false;
  const parts = [];
  const sources = [];
  const npmLock = join(dir, "package-lock.json");
  if (existsSync(npmLock)) {
    parts.push(fromPackageLock(readJson(npmLock), { dev }));
    sources.push("package-lock.json");
  }
  const composerLock = join(dir, "composer.lock");
  if (existsSync(composerLock)) {
    const manifestPath = join(dir, "composer.json");
    const manifest = existsSync(manifestPath) ? readJson(manifestPath) : undefined;
    parts.push(fromComposerLock(readJson(composerLock), { dev, manifest }));
    sources.push("composer.lock");
  }
  if (!parts.length) throw new Error(`No package-lock.json or composer.lock in ${dir}. Commit a lockfile first (npm install or composer install).`);

  const rootName = options.name ?? parts.find((p) => p.rootName)?.rootName ?? "project";
  const rootVersion = options.version ?? parts.find((p) => p.rootVersion)?.rootVersion;
  const rootRef = "root-component";
  const components = [];
  const seen = new Set();
  const graph = new Map();
  const direct = new Set();
  for (const part of parts) {
    for (const c of part.components) if (!seen.has(c["bom-ref"])) {
      seen.add(c["bom-ref"]);
      components.push(c);
    }
    for (const [ref, deps] of part.graph) graph.set(ref, [...new Set([...(graph.get(ref) ?? []), ...deps])].sort());
    for (const d of part.direct) direct.add(d);
  }
  components.sort((a, b) => a["bom-ref"].localeCompare(b["bom-ref"]));
  const root = { type: "application", "bom-ref": rootRef, name: rootName };
  if (rootVersion) root.version = rootVersion;
  const bom = {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:${options.serial ?? randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: (options.now ?? new Date()).toISOString().replace(/\.\d{3}Z$/, "Z"),
      tools: { components: [{ type: "application", name: "security-compliance-kit", version: KIT_VERSION }] },
      component: root,
    },
    components,
    dependencies: [
      { ref: rootRef, dependsOn: [...direct].sort() },
      ...components.map((c) => ({ ref: c["bom-ref"], dependsOn: graph.get(c["bom-ref"]) ?? [] })),
    ],
  };
  return { bom, sources };
}

/** True when a parsed JSON value looks like an SBOM (CycloneDX or SPDX JSON). */
export function looksLikeSbom(json) {
  return Boolean(json && typeof json === "object" && (json.bomFormat === "CycloneDX" || typeof json.spdxVersion === "string"));
}
