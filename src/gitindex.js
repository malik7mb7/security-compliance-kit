// Lists the paths tracked by git by reading the index file directly.
// git itself is never run: running git in a folder someone else controls can run programs named in its
// .git/config (for example core.fsmonitor). Only file names are read; file contents are never opened.
// Index format: https://git-scm.com/docs/index-format (versions 2, 3 and 4).

import { readFileSync, statSync } from "node:fs";
import { isAbsolute, join, resolve } from "node:path";

const MAX_INDEX = 256 * 1024 * 1024;

/** The git folder for a work tree: ".git" itself, or the folder a ".git" file points to. Returns null if none. */
export function gitDir(dir) {
  const dotGit = join(dir, ".git");
  let st;
  try {
    st = statSync(dotGit);
  } catch {
    return null;
  }
  if (st.isDirectory()) return dotGit;
  if (!st.isFile() || st.size > 4096) return null;
  const m = /^gitdir:\s*(.+?)\s*$/m.exec(readFileSync(dotGit, "utf8"));
  if (!m) return null;
  return isAbsolute(m[1]) ? m[1] : resolve(dir, m[1]);
}

/** Hash length in bytes, from the repository's object format (SHA-1 unless the config says sha256). */
function hashLength(gd) {
  try {
    const config = readFileSync(join(gd, "config"), "utf8");
    if (/^\s*objectformat\s*=\s*sha256\s*$/im.test(config)) return 32;
  } catch {
    // no config: SHA-1
  }
  return 20;
}

/** Parse index bytes into a list of paths. Throws a plain Error for anything unexpected. */
export function parseIndex(buf, hashLen = 20) {
  if (buf.length < 12 || buf.toString("latin1", 0, 4) !== "DIRC") throw new Error("not a git index file");
  const version = buf.readUInt32BE(4);
  if (version < 2 || version > 4) throw new Error(`git index version ${version} is not supported`);
  const count = buf.readUInt32BE(8);
  const paths = [];
  let pos = 12;
  let previous = Buffer.alloc(0);
  const fixed = 40 + hashLen + 2; // ten 32-bit fields, the object hash, the flags
  for (let i = 0; i < count; i++) {
    const start = pos;
    if (pos + fixed > buf.length) throw new Error("git index is truncated");
    const flags = buf.readUInt16BE(pos + 40 + hashLen);
    pos += fixed;
    if (version >= 3 && flags & 0x4000) pos += 2;
    let name;
    if (version === 4) {
      // Variable-length integer: how many bytes to drop from the end of the previous path.
      let byte = buf[pos++];
      let drop = byte & 0x7f;
      while (byte & 0x80) {
        if (pos >= buf.length) throw new Error("git index is truncated");
        byte = buf[pos++];
        drop = ((drop + 1) << 7) | (byte & 0x7f);
      }
      if (drop > previous.length) throw new Error("git index path is malformed");
      const end = buf.indexOf(0, pos);
      if (end === -1) throw new Error("git index is truncated");
      name = Buffer.concat([previous.subarray(0, previous.length - drop), buf.subarray(pos, end)]);
      pos = end + 1;
    } else {
      const end = buf.indexOf(0, pos);
      if (end === -1) throw new Error("git index is truncated");
      name = buf.subarray(pos, end);
      // Entries are padded with 1 to 8 NUL bytes to a multiple of 8.
      pos = start + Math.ceil((end - start + 1) / 8) * 8;
    }
    previous = name;
    paths.push(name.toString("utf8"));
  }
  // A split index keeps most entries in another file; this reader would miss them.
  // Extensions follow the entries: a 4-byte name and a 4-byte size each, then the checksum.
  while (buf.length - pos >= 8 + hashLen) {
    const sig = buf.toString("latin1", pos, pos + 4);
    if (sig === "link") throw new Error("split git index is not supported");
    pos += 8 + buf.readUInt32BE(pos + 4);
  }
  return paths;
}

/** Tracked paths of the git work tree in dir, or null if dir is not a git work tree. */
export function trackedPaths(dir) {
  const gd = gitDir(dir);
  if (!gd) return null;
  const indexPath = join(gd, "index");
  let st;
  try {
    st = statSync(indexPath);
  } catch {
    return []; // a new repository with nothing added yet
  }
  if (!st.isFile()) throw new Error("git index is not a file");
  if (st.size > MAX_INDEX) throw new Error("git index is too large");
  return parseIndex(readFileSync(indexPath), hashLength(gd));
}
