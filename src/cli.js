import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { parseArgs } from "node:util";
import { checkFrameworks, checkScopes, checklistCsv, checklistMarkdown, frameworksMarkdown, selectItems } from "./catalog.js";
import { buildDocuments, checkProfile, writeDocuments } from "./docs.js";
import { buildReport, hasGap, reportHtml, reportMarkdown, validateAnswers } from "./report.js";
import { buildSbom } from "./sbom.js";
import { planWrite, stamp, writeOut } from "./stamp.js";
import { decodeSecurityTxt, validateSecurityTxt } from "./securitytxt.js";
import { checkLang, printable } from "./text.js";
import { KIT_VERSION } from "./version.js";

const HELP = `Usage: security-compliance-kit <command> [options]

  checklist [--scope website,software,...] [--framework nca-ecc-2024,...] [--lang en|ar] [--csv] [--out <file>]
      Print the security checklist, with the controls each item supports.
  frameworks [--lang en|ar]
      List the frameworks, who they bind, and how deep the mapping goes.
  docs <profile.json> --out <folder> [--force]
      Write draft SECURITY.md, security.txt, policies, checklist and a report form.
  securitytxt <file> [--json]
      Check a security.txt file against RFC 9116.
  sbom [folder] [--prod] [--out <file>]
      Write a CycloneDX 1.6 SBOM from package-lock.json or composer.lock.
  check [folder] [--answers <file>] [--scope ...] [--framework ...]
        [--format md|html|json] [--lang en|ar|both] [--out <file>] [--fail-on-gap]
      Look for evidence in a project folder and write an evidence report.

Scopes: website, software, gov-contractor-jo, eu-product (items for every business are always included).
Exit codes: 0 done, 1 failed or problems found, 2 wrong command line, 3 gaps or contradictions found with --fail-on-gap.

This tool shows what was checked and what was found. It does not certify anything,
does not say that any law or standard is met, and is not legal advice.`;

const list = { type: "string" };
const COMMANDS = {
  checklist: { scope: list, framework: list, lang: list, csv: { type: "boolean" }, out: list, force: { type: "boolean" } },
  frameworks: { lang: list },
  docs: { out: list, force: { type: "boolean" } },
  securitytxt: { json: { type: "boolean" } },
  sbom: { prod: { type: "boolean" }, out: list, force: { type: "boolean" } },
  check: { answers: list, scope: list, framework: list, format: list, lang: list, out: list, force: { type: "boolean" }, "fail-on-gap": { type: "boolean" }, "security-txt": list },
};

/** Thrown for a wrong command line: exit code 2. */
class UsageError extends Error {}

const split = (v) => (v ? v.split(",").map((s) => s.trim()).filter(Boolean) : []);

function readJson(path, what) {
  let text;
  try {
    text = readFileSync(path, "utf8");
  } catch (e) {
    throw new Error(`Cannot read the ${what} ${printable(path)}: ${e.code ?? e.message}`);
  }
  try {
    return JSON.parse(text.replace(/^\uFEFF/, ""));
  } catch {
    throw new Error(`The ${what} ${printable(path)} is not valid JSON.`);
  }
}

function lang(value, both) {
  try {
    return checkLang(value ?? (both ? "both" : "en"), { both });
  } catch (e) {
    throw new UsageError(e.message);
  }
}

function usageCheck(fn) {
  try {
    return fn();
  } catch (e) {
    throw new UsageError(e.message);
  }
}

/** Write to --out, or print. An existing file not written by this tool is kept unless --force. */
function emit(values, content, io) {
  if (!values.out) {
    io.write(content);
    return;
  }
  const file = resolve(values.out);
  const stamped = stamp(content, file);
  const plan = planWrite(file, stamped, { force: values.force });
  if (plan === "conflict") {
    throw new Error(`${printable(values.out)} exists and is not an unchanged file written by this tool. Use --force to replace it, or choose another file name.`);
  }
  if (plan === "unchanged") {
    io.err(`${printable(values.out)} is already up to date`);
    return;
  }
  writeOut(file, stamped);
  io.err(`wrote ${printable(values.out)}`);
}

const run = {
  checklist(values, positionals, io) {
    if (positionals.length) throw new UsageError("checklist takes no file name");
    const scopes = usageCheck(() => checkScopes(split(values.scope)));
    const frameworks = usageCheck(() => checkFrameworks(split(values.framework)));
    const items = selectItems({ scopes, frameworks });
    const opts = { frameworks: frameworks.length ? frameworks : undefined };
    if (values.csv) {
      if (values.lang) throw new UsageError("--csv has both languages; leave out --lang");
      emit(values, checklistCsv(items, opts), io);
    } else {
      emit(values, `${checklistMarkdown(items, lang(values.lang, false), opts)}\n`, io);
    }
    return 0;
  },

  frameworks(values, positionals, io) {
    if (positionals.length) throw new UsageError("frameworks takes no file name");
    io.write(`${frameworksMarkdown(lang(values.lang, false))}\n`);
    return 0;
  },

  docs(values, [path], io) {
    if (!path || !values.out) throw new UsageError("docs needs a profile file and --out <folder>");
    let docs;
    try {
      const profile = readJson(path, "profile");
      for (const w of checkProfile(profile).warnings) io.err(`Warning: ${w}`);
      docs = buildDocuments(profile, { now: io.now?.() });
    } catch (e) {
      if (!e.problems) throw e;
      for (const p of e.problems) io.err(`Error: ${p}`);
      return 1;
    }
    const { written, unchanged, newFiles, kept, skipped } = writeDocuments(values.out, docs, { force: values.force });
    for (const f of written) io.out(`wrote ${f}`);
    for (const f of unchanged) io.out(`unchanged ${f}`);
    for (const f of newFiles) io.out(`wrote ${f} (the existing file was changed by you or not written by this tool, so it was kept; compare the two)`);
    for (const f of kept) io.out(`kept ${f} (your filled-in copy is not replaced without --force)`);
    for (const f of skipped) io.err(`Skipped ${f}: it and ${f}.new exist and were changed. Use --force to replace them.`);
    io.out(`\n${written.length} file(s) written to ${printable(values.out)}. They are drafts: read them, fill in the brackets, and have them reviewed before you publish them.`);
    return skipped.length ? 1 : 0;
  },

  securitytxt(values, [path], io) {
    if (!path) throw new UsageError("securitytxt needs a file");
    let bytes;
    try {
      bytes = readFileSync(path);
    } catch (e) {
      throw new Error(`Cannot read ${printable(path)}: ${e.code ?? e.message}`);
    }
    const text = decodeSecurityTxt(bytes);
    if (text === null) {
      io.err("Error: the file is not valid UTF-8.");
      return 1;
    }
    const result = validateSecurityTxt(text, { now: io.now?.(), path, bytes: bytes.length });
    if (values.json) {
      io.out(JSON.stringify({ file: path, valid: result.valid, expires: result.expires, errors: result.errors, warnings: result.warnings, notes: result.notes }, null, 2));
      return result.valid ? 0 : 1;
    }
    for (const e of result.errors) io.out(`error    ${e.line ? `line ${e.line}: ` : ""}${printable(e.message)}`);
    for (const w of result.warnings) io.out(`warning  ${w.line ? `line ${w.line}: ` : ""}${printable(w.message)}`);
    for (const n of result.notes) io.out(`note     ${n.line ? `line ${n.line}: ` : ""}${printable(n.message)}`);
    io.out(result.valid
      ? `${printable(path)}: no errors against RFC 9116${result.expires ? `; expires ${result.expires}` : ""}.`
      : `${printable(path)}: ${result.errors.length} error(s) against RFC 9116.`);
    return result.valid ? 0 : 1;
  },

  sbom(values, positionals, io) {
    if (positionals.length > 1) throw new UsageError("sbom takes one folder");
    const { bom, sources } = buildSbom(positionals[0] ?? ".", { dev: !values.prod, now: io.now?.() });
    emit(values, `${JSON.stringify(bom, null, 2)}\n`, io);
    io.err(`SBOM: ${bom.components.length} component(s) from ${sources.join(" and ")}${values.prod ? ", without development dependencies" : ""}.`);
    return 0;
  },

  check(values, positionals, io) {
    if (positionals.length > 1) throw new UsageError("check takes one folder");
    const format = values.format ?? (values.out?.toLowerCase().endsWith(".html") ? "html" : values.out?.toLowerCase().endsWith(".json") ? "json" : "md");
    if (!["md", "html", "json"].includes(format)) throw new UsageError("--format must be md, html or json");
    const language = lang(values.lang, true);
    const scopes = usageCheck(() => checkScopes(split(values.scope)));
    const frameworks = usageCheck(() => checkFrameworks(split(values.framework)));
    let answers;
    if (values.answers) {
      answers = readJson(values.answers, "answers file");
      const v = validateAnswers(answers);
      for (const w of v.warnings) io.err(`Warning: ${w}`);
      if (v.errors.length) {
        for (const e of v.errors) io.err(`Error: ${e}`);
        return 1;
      }
    }
    const report = buildReport(positionals[0] ?? ".", { answers, scopes, frameworks, now: io.now?.(), securityTxt: values["security-txt"] });
    const content = format === "json" ? `${JSON.stringify(report, null, 2)}\n` : format === "html" ? reportHtml(report, language) : reportMarkdown(report, language);
    emit(values, content, io);
    const c = report.counts;
    io.err(`Items: ${report.items.length}. Evidence found ${c["evidence-found"]}, self-declared with file ${c["declared-file"]}, self-declared ${c.declared}, partial ${c.partial}, contradictions ${c.contradiction}, gaps ${c.gap}, no evidence ${c["no-evidence"]}, not applicable ${c["not-applicable"]}, not answered ${c["not-answered"]}.`);
    return values["fail-on-gap"] && hasGap(report) ? 3 : 0;
  },
};

const defaultIo = {
  out: (s) => console.log(s),
  err: (s) => console.error(s),
  write: (s) => process.stdout.write(s),
};

/** Returns the exit code: 0 done, 1 failed, 2 wrong command line, 3 gaps with --fail-on-gap. */
export function main(argv = process.argv.slice(2), io = defaultIo) {
  const [command, ...rest] = argv;
  if (!command || command === "--help" || command === "-h" || command === "help") {
    io.out(HELP);
    return 0;
  }
  if (command === "--version" || command === "-v") {
    io.out(KIT_VERSION);
    return 0;
  }
  if (!Object.hasOwn(COMMANDS, command)) {
    io.err(`Unknown command: ${printable(command)}\n\n${HELP}`);
    return 2;
  }
  let parsed;
  try {
    parsed = parseArgs({ args: rest, options: COMMANDS[command], allowPositionals: true, strict: true });
    if (parsed.positionals.length > 1) throw new Error("Too many arguments");
  } catch (err) {
    io.err(`${printable(err.message)}\n\n${HELP}`);
    return 2;
  }
  try {
    return run[command](parsed.values, parsed.positionals, io);
  } catch (err) {
    io.err(`Error: ${printable(err.message)}`);
    return err instanceof UsageError ? 2 : 1;
  }
}
