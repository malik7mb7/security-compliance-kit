import { test } from "node:test";
import assert from "node:assert/strict";
import { buildSbom, composerPurl, fromComposerLock, fromPackageLock, looksLikeSbom, npmPurl, sriToHashes } from "../src/sbom.js";
import { COMPOSER_LOCK, NOW, NPM_LOCK, project } from "./helpers.js";

test("package URLs follow the purl rules", () => {
  assert.equal(npmPurl("left-pad", "1.3.0"), "pkg:npm/left-pad@1.3.0");
  assert.equal(npmPurl("@demo/util", "2.1.0"), "pkg:npm/%40demo/util@2.1.0");
  assert.equal(composerPurl("demo/http", "v5.4.0"), "pkg:composer/demo/http@v5.4.0");
  // The purl spec lowercases Composer vendor and name.
  assert.equal(composerPurl("Vendor/Pkg", "v1.0.0"), "pkg:composer/vendor/pkg@v1.0.0");
  assert.throws(() => composerPurl("monolog", "3.0.0"), /vendor\/name/);
});

test("npm integrity becomes a hex hash", () => {
  const bytes = Buffer.alloc(64, 7);
  const [h] = sriToHashes(`sha512-${bytes.toString("base64")}`);
  assert.deepEqual(h, { alg: "SHA-512", content: bytes.toString("hex") });
  // A value of the wrong length for its algorithm is dropped.
  assert.deepEqual(sriToHashes("sha512-AAECAw=="), []);
  assert.deepEqual(sriToHashes("sha512-AAAA"), []);
  assert.deepEqual(sriToHashes(`sha1-${Buffer.alloc(20, 1).toString("base64")}`)[0].alg, "SHA-1");
  assert.deepEqual(sriToHashes("md5-xyz"), []);
  assert.deepEqual(sriToHashes(undefined), []);
});

test("components and graph from package-lock.json, resolving nested node_modules", () => {
  const r = fromPackageLock(NPM_LOCK);
  const purls = r.components.map((c) => c.purl).sort();
  assert.deepEqual(purls, [
    "pkg:npm/%40demo/util@2.1.0",
    "pkg:npm/left-pad-demo@1.3.0",
    "pkg:npm/local-lib@0.0.1",
    "pkg:npm/test-runner-demo@3.0.0",
    "pkg:npm/tiny-demo@0.9.0",
    "pkg:npm/tiny-demo@1.0.1",
  ]);
  assert.deepEqual(r.direct, ["pkg:npm/%40demo/util@2.1.0", "pkg:npm/left-pad-demo@1.3.0", "pkg:npm/test-runner-demo@3.0.0"]);
  // @demo/util uses its own nested tiny-demo 1.0.1, not the top-level 0.9.0.
  assert.deepEqual(r.graph.get("pkg:npm/%40demo/util@2.1.0"), ["pkg:npm/left-pad-demo@1.3.0", "pkg:npm/tiny-demo@1.0.1"]);
  const pad = r.components.find((c) => c.name === "left-pad-demo");
  assert.equal(pad.hashes[0].alg, "SHA-512");
  assert.equal(pad.licenses[0].license.name, "MIT");
  assert.equal(pad.externalReferences[0].type, "distribution");
  assert.equal(r.components.find((c) => c.name === "test-runner-demo").scope, "optional");
});

test("--prod leaves out development dependencies", () => {
  const r = fromPackageLock(NPM_LOCK, { dev: false });
  assert.ok(!r.components.some((c) => c.name === "test-runner-demo"));
  assert.ok(!r.direct.includes("pkg:npm/test-runner-demo@3.0.0"));
});

test("an old lockfile without packages is refused with advice", () => {
  assert.throws(() => fromPackageLock({ lockfileVersion: 1, dependencies: {} }), /npm 7/);
});

test("components from composer.lock skip platform requirements", () => {
  const r = fromComposerLock(COMPOSER_LOCK);
  assert.equal(r.components.length, 3);
  assert.deepEqual(r.graph.get("pkg:composer/demo/http@v5.4.0"), ["pkg:composer/demo/psr@1.0.2"]);
  assert.deepEqual(r.direct, ["pkg:composer/demo/http@v5.4.0", "pkg:composer/demo/phpunit@10.0.0"]);
  const http = r.components.find((c) => c.name === "demo/http");
  assert.equal(http.hashes[0].alg, "SHA-1");
  assert.equal(http.externalReferences[0].type, "vcs");
  const prod = fromComposerLock(COMPOSER_LOCK, { dev: false, manifest: { name: "demo/site", require: { "demo/http": "^5.4" } } });
  assert.equal(prod.components.length, 2);
  assert.deepEqual(prod.direct, ["pkg:composer/demo/http@v5.4.0"]);
});

test("a full CycloneDX 1.6 document from a folder", () => {
  const p = project({ "package-lock.json": NPM_LOCK, "composer.lock": COMPOSER_LOCK });
  try {
    const { bom, sources } = buildSbom(p.dir, { now: NOW, serial: "00000000-0000-4000-8000-000000000000" });
    assert.deepEqual(sources, ["package-lock.json", "composer.lock"]);
    assert.equal(bom.bomFormat, "CycloneDX");
    assert.equal(bom.specVersion, "1.6");
    assert.equal(bom.serialNumber, "urn:uuid:00000000-0000-4000-8000-000000000000");
    assert.equal(bom.metadata.timestamp, "2026-12-11T00:00:00Z");
    assert.equal(bom.metadata.component.name, "demo-app");
    assert.equal(bom.metadata.component.version, "1.2.0");
    assert.equal(bom.metadata.tools.components[0].name, "security-compliance-kit");
    assert.equal(bom.components.length, 9);
    const refs = new Set(bom.components.map((c) => c["bom-ref"]));
    for (const d of bom.dependencies) {
      assert.ok(d.ref === "root-component" || refs.has(d.ref));
      for (const x of d.dependsOn) assert.ok(refs.has(x), `${x} is a component`);
    }
    assert.ok(looksLikeSbom(bom));
    // The same input gives the same output.
    assert.deepEqual(buildSbom(p.dir, { now: NOW, serial: "00000000-0000-4000-8000-000000000000" }).bom, bom);
  } finally {
    p.cleanup();
  }
});

test("a folder without a lockfile is refused", () => {
  const p = project({ "package.json": { name: "x" } });
  try {
    assert.throws(() => buildSbom(p.dir), /No package-lock\.json or composer\.lock/);
  } finally {
    p.cleanup();
  }
});

test("a broken lockfile gives a clear error", () => {
  const p = project({ "package-lock.json": "{ not json" });
  try {
    assert.throws(() => buildSbom(p.dir), /not valid JSON/);
  } finally {
    p.cleanup();
  }
});

test("peer dependencies and workspace packages are part of the graph", () => {
  const lock = {
    lockfileVersion: 3,
    packages: {
      "": { name: "shop", version: "1.0.0", dependencies: { ui: "^1", "local-lib": "*" } },
      "node_modules/ui": { version: "1.0.0", peerDependencies: { react: "^18" } },
      "node_modules/react": { version: "18.2.0", peer: true },
      "packages/local-lib": { name: "local-lib", version: "0.0.1", dependencies: { react: "^18" } },
      "node_modules/local-lib": { resolved: "packages/local-lib", link: true },
    },
  };
  const r = fromPackageLock(lock);
  assert.deepEqual(r.graph.get("pkg:npm/ui@1.0.0"), ["pkg:npm/react@18.2.0"]);
  assert.ok(r.direct.includes("pkg:npm/local-lib@0.0.1"));
  assert.deepEqual(r.graph.get("pkg:npm/local-lib@0.0.1"), ["pkg:npm/react@18.2.0"]);
});

test("hostile lockfiles give clean errors", () => {
  assert.throws(() => fromPackageLock({ lockfileVersion: 3, packages: { "": {}, "node_modules/x": null } }), /is not an object/);
  assert.throws(() => fromPackageLock({ lockfileVersion: 3, packages: { "": {}, "node_modules/x": { name: 5, version: "1" } } }), /must be text/);
  assert.throws(() => fromPackageLock({ lockfileVersion: 3, packages: [] }), /must be an object/);
  assert.throws(() => fromComposerLock({ packages: [{ name: "monolog", version: "3.0.0" }] }), /vendor\/name/);
  assert.throws(() => fromComposerLock({ packages: [], "packages-dev": { a: 1 } }), /must be a list/);
  assert.throws(() => fromComposerLock({ packages: [null] }), /must be an object/);
  assert.throws(() => fromComposerLock({ packages: [{ name: "a/b" }] }), /no version/);
  // packages-dev: null is treated as empty.
  assert.equal(fromComposerLock({ packages: [{ name: "Vendor/Pkg", version: "v1.0.0", dist: { shasum: "" } }], "packages-dev": null }).components[0].purl, "pkg:composer/vendor/pkg@v1.0.0");
});