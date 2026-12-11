// Safe writing of output files.
// A text file the kit writes starts with one stamp line holding a SHA-256 hash of the rest of the file.
// An existing file is replaced only when its stamp is exact and its hash still matches, so a file the user
// changed (or any file the kit did not write) is never overwritten without --force.

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { isSecretName } from "./evidence.js";

export const STAMP_NAME = "security-compliance-kit";
const MAX_COMPARE = 64 * 1024 * 1024;
const STAMP = /^(?:<!-- security-compliance-kit sha256:([0-9a-f]{64}) -->|# security-compliance-kit sha256:([0-9a-f]{64}))$/;

const sha256 = (text) => createHash("sha256").update(text, "utf8").digest("hex");

/** The stamp style for a file name: "comment" (Markdown, HTML), "hash" (text), "json", or null (CSV has no place for one). */
export function stampKind(path) {
  const p = String(path).toLowerCase();
  if (/\.(md|html?)$/.test(p)) return "comment";
  if (/\.txt$/.test(p)) return "hash";
  if (/\.json$/.test(p)) return "json";
  return null;
}

const PROP = `${STAMP_NAME}:sha256`;
const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

/**
 * JSON has no comments, so the hash is kept inside the document: as a CycloneDX metadata property
 * in an SBOM, or as a top-level "kitStamp" field in other JSON the kit writes.
 */
function jsonSlot(obj, value) {
  if (obj.bomFormat === "CycloneDX") {
    if (!isObject(obj.metadata)) return undefined;
    const props = Array.isArray(obj.metadata.properties) ? obj.metadata.properties : [];
    const p = props.find((x) => isObject(x) && x.name === PROP);
    if (value === undefined) return p?.value;
    if (p) p.value = value;
    else obj.metadata.properties = [...props, { name: PROP, value }];
    return value;
  }
  if (value === undefined) return obj.kitStamp?.sha256;
  obj.kitStamp = { tool: STAMP_NAME, sha256: value };
  return value;
}

const jsonText = (obj) => `${JSON.stringify(obj, null, 2)}\n`;

function stampJson(content) {
  let obj;
  try {
    obj = JSON.parse(content);
  } catch {
    return content;
  }
  if (!isObject(obj)) return content;
  jsonSlot(obj, "");
  jsonSlot(obj, sha256(jsonText(obj)));
  return jsonText(obj);
}

function unchangedJson(text) {
  let obj;
  try {
    obj = JSON.parse(text);
  } catch {
    return false;
  }
  if (!isObject(obj)) return false;
  const h = jsonSlot(obj);
  if (typeof h !== "string" || !/^[0-9a-f]{64}$/.test(h)) return false;
  jsonSlot(obj, "");
  return sha256(jsonText(obj)) === h;
}

/** Content with its stamp added (unchanged when the format has no place for one). */
export function stamp(content, path) {
  const kind = stampKind(path);
  if (!kind) return content;
  if (kind === "json") return stampJson(content);
  const hash = sha256(content);
  return `${kind === "hash" ? `# ${STAMP_NAME} sha256:${hash}` : `<!-- ${STAMP_NAME} sha256:${hash} -->`}\n${content}`;
}

/** The text as the kit wrote it: Windows line endings and a leading byte order mark (added by Git or an editor) removed. */
const asWritten = (text) => String(text).replace(/^\uFEFF/, "").replace(/\r\n/g, "\n");

/** True when text carries an exact stamp and the rest of the text still has that hash. Line endings do not matter. */
export function isUnchangedStamped(raw, path = "") {
  const text = asWritten(raw);
  if (stampKind(path) === "json") return unchangedJson(text);
  const nl = text.indexOf("\n");
  if (nl === -1) return false;
  const m = STAMP.exec(text.slice(0, nl));
  return Boolean(m) && sha256(text.slice(nl + 1)) === (m[1] ?? m[2]);
}

/**
 * What to do with a target file: "write" (missing, forced, or an unchanged file the kit wrote), "unchanged"
 * (it already holds exactly this content) or "conflict" (it was changed, or the kit did not write it).
 * A target named like a secret is always refused, and is never read.
 */
export function planWrite(full, content, { force = false } = {}) {
  if (isSecretName(full)) throw new Error(`Refusing to write to ${full}: the name looks like a secrets file.`);
  if (!existsSync(full)) return "write";
  const st = statSync(full);
  if (!st.isFile()) throw new Error(`${full} exists and is not a file.`);
  if (force) return "write";
  if (st.size > MAX_COMPARE) return "conflict";
  const existing = readFileSync(full, "utf8");
  if (existing === content || asWritten(existing) === asWritten(content)) return "unchanged";
  return isUnchangedStamped(existing, full) ? "write" : "conflict";
}

/** Write a file, creating its folder. */
export function writeOut(full, content) {
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, content, "utf8");
}
