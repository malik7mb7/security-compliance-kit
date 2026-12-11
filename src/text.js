// Small text helpers shared by the generators and reports.

const HTML_ESCAPES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };

/** Escape a value for HTML text and attribute values. */
export const escapeHtml = (s) => String(s).replace(/[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g, "").replace(/[&<>"']/g, (c) => HTML_ESCAPES[c]);

/** Replace control characters, so a strange file name cannot rewrite lines on a terminal. */
export const printable = (s) => String(s).replace(/[\u0000-\u001F\u007F-\u009F\u2028\u2029\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g, "?");

/** Bidirectional control characters: they can make text display in a different order from how it is stored. */
export const BIDI_CONTROLS = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g;

/** One line of plain text: newlines and control characters become spaces; bidirectional controls are removed. */
export const oneLine = (s) => String(s).replace(BIDI_CONTROLS, "").replace(/[\u0000-\u001F\u007F-\u009F\u2028\u2029]+/g, " ").trim();

/**
 * Text that is safe inside a Markdown table cell or paragraph: one line, and the
 * characters that start markup are escaped, so a value cannot add links or HTML.
 */
export const escapeMd = (s) => oneLine(s).replace(/([\\`*_[\]<>|~])/g, "\\$1");

/** A CSV cell (RFC 4180). A leading = + - @ is prefixed with ' so spreadsheets do not run it as a formula. */
export function csvCell(value) {
  let s = String(value ?? "");
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

export const csvRow = (cells) => cells.map(csvCell).join(",");

/** The two languages the kit writes. */
export const LANGS = ["en", "ar"];

export function checkLang(lang, { both = true } = {}) {
  const allowed = both ? ["en", "ar", "both"] : ["en", "ar"];
  if (!allowed.includes(lang)) throw new Error(`--lang must be one of: ${allowed.join(", ")}`);
  return lang;
}

/** YYYY-MM-DD of a Date, in UTC. */
export const isoDay = (date) => date.toISOString().slice(0, 10);
