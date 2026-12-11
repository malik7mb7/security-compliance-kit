// Shared test helpers. Everything is written into fresh temporary folders with made-up data.
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

export const NOW = new Date("2026-12-11T00:00:00Z");

/** Create a temporary folder with the given files ({ "a/b.txt": "text" }). Returns { dir, cleanup }. */
export function project(files = {}) {
  const dir = mkdtempSync(join(tmpdir(), "sck-test-"));
  for (const [name, content] of Object.entries(files)) {
    const full = join(dir, name);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, typeof content === "string" ? content : JSON.stringify(content, null, 2));
  }
  return { dir, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

/** Collects what the CLI prints. */
export function captureIo(now = NOW) {
  const io = { stdout: "", stderr: "" };
  io.out = (s) => { io.stdout += `${s}\n`; };
  io.err = (s) => { io.stderr += `${s}\n`; };
  io.write = (s) => { io.stdout += s; };
  io.now = () => now;
  return io;
}

// A made-up npm lockfile (lockfileVersion 3). Integrity values are made-up base64, not real package hashes.
export const NPM_LOCK = {
  name: "demo-app",
  version: "1.2.0",
  lockfileVersion: 3,
  requires: true,
  packages: {
    "": { name: "demo-app", version: "1.2.0", dependencies: { "left-pad-demo": "^1.0.0", "@demo/util": "^2.0.0" }, devDependencies: { "test-runner-demo": "^3.0.0" } },
    "node_modules/left-pad-demo": { version: "1.3.0", resolved: "https://registry.npmjs.org/left-pad-demo/-/left-pad-demo-1.3.0.tgz", integrity: "sha512-AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw==", license: "MIT" },
    "node_modules/@demo/util": { version: "2.1.0", license: "Apache-2.0", dependencies: { "left-pad-demo": "^1.0.0", "tiny-demo": "^1.0.0" } },
    "node_modules/@demo/util/node_modules/tiny-demo": { version: "1.0.1", license: "ISC" },
    "node_modules/tiny-demo": { version: "0.9.0", dev: true },
    "node_modules/test-runner-demo": { version: "3.0.0", dev: true, dependencies: { "tiny-demo": "^0.9.0" } },
    "packages/local-lib": { name: "local-lib", version: "0.0.1" },
    "node_modules/local-lib": { resolved: "packages/local-lib", link: true },
  },
};

export const COMPOSER_LOCK = {
  packages: [
    { name: "demo/http", version: "v5.4.0", license: ["MIT"], source: { type: "git", url: "https://github.com/demo/http.git" }, dist: { shasum: "0123456789abcdef0123456789abcdef01234567" }, require: { php: ">=8.1", "demo/psr": "^1.0", "ext-json": "*" } },
    { name: "demo/psr", version: "1.0.2", license: ["MIT"] },
  ],
  "packages-dev": [{ name: "demo/phpunit", version: "10.0.0", require: { "demo/psr": "^1.0" } }],
};
