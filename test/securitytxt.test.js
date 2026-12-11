import { test } from "node:test";
import assert from "node:assert/strict";
import { buildSecurityTxt, decodeSecurityTxt, parseRfc3339, parseSecurityTxt, validateSecurityTxt } from "../src/securitytxt.js";

const NOW = new Date("2026-12-11T00:00:00Z");
const codes = (list) => list.map((x) => x.code);

const good = [
  "Contact: mailto:security@example.com",
  "Contact: https://example.com/security/report",
  "Expires: 2027-06-01T00:00:00Z",
  "Preferred-Languages: ar, en",
  "Canonical: https://example.com/.well-known/security.txt",
  "",
].join("\n");

test("a correct file has no errors", () => {
  const r = validateSecurityTxt(good, { now: NOW, path: ".well-known/security.txt" });
  assert.equal(r.valid, true, JSON.stringify(r.errors));
  assert.deepEqual(r.errors, []);
  assert.equal(r.fields.filter((f) => f.key === "contact").length, 2);
});

test("Contact is required and must be mailto, tel or https", () => {
  const r = validateSecurityTxt("Expires: 2027-06-01T00:00:00Z\n", { now: NOW });
  assert.ok(codes(r.errors).includes("contact-missing"));
  const r2 = validateSecurityTxt("Contact: http://example.com\nExpires: 2027-06-01T00:00:00Z\n", { now: NOW });
  assert.equal(r2.valid, false);
  assert.ok(codes(r2.errors).some((c) => c === "contact-uri" || c === "contact-scheme"));
  const r4 = validateSecurityTxt("Contact: security@example.com\nExpires: 2027-06-01T00:00:00Z\n", { now: NOW });
  assert.equal(r4.valid, false, "an address without mailto: is not a URI");
  const r3 = validateSecurityTxt("Contact: tel:+962790000001\nExpires: 2027-06-01T00:00:00Z\n", { now: NOW });
  assert.equal(r3.valid, true);
});

test("Expires must appear once, be RFC 3339 and in the future", () => {
  assert.ok(codes(validateSecurityTxt("Contact: mailto:a@example.com\n", { now: NOW }).errors).includes("expires-missing"));
  const twice = "Contact: mailto:a@example.com\nExpires: 2027-06-01T00:00:00Z\nExpires: 2027-07-01T00:00:00Z\n";
  assert.ok(codes(validateSecurityTxt(twice, { now: NOW }).errors).includes("expires-repeated"));
  const bad = "Contact: mailto:a@example.com\nExpires: 1 June 2027\n";
  assert.ok(codes(validateSecurityTxt(bad, { now: NOW }).errors).includes("expires-format"));
  const old = "Contact: mailto:a@example.com\nExpires: 2026-01-01T00:00:00Z\n";
  assert.ok(codes(validateSecurityTxt(old, { now: NOW }).errors).includes("expired"));
  const far = "Contact: mailto:a@example.com\nExpires: 2029-01-01T00:00:00Z\n";
  const r = validateSecurityTxt(far, { now: NOW });
  assert.equal(r.valid, true);
  assert.ok(codes(r.warnings).includes("expires-far"));
});

test("RFC 3339 dates: impossible dates are rejected, offsets are accepted", () => {
  assert.equal(parseRfc3339("2027-02-30T00:00:00Z"), null);
  assert.equal(parseRfc3339("2027-06-01"), null);
  assert.equal(parseRfc3339("2027-06-01T03:00:00+03:00").toISOString(), "2027-06-01T00:00:00.000Z");
});

test("Encryption must point to a key, not contain one", () => {
  const t = "Contact: mailto:a@example.com\nExpires: 2027-06-01T00:00:00Z\nEncryption: -----BEGIN PGP PUBLIC KEY BLOCK-----\n";
  const r = validateSecurityTxt(t, { now: NOW });
  assert.equal(r.valid, false);
  assert.ok(codes(r.errors).includes("encryption-key-inline"));
});

test("Preferred-Languages may appear only once", () => {
  const t = "Contact: mailto:a@example.com\nExpires: 2027-06-01T00:00:00Z\nPreferred-Languages: en\nPreferred-Languages: ar\n";
  assert.ok(codes(validateSecurityTxt(t, { now: NOW }).errors).includes("languages-repeated"));
});

test("lines that are not fields or comments are errors; unknown fields are notes", () => {
  const t = "Contact: mailto:a@example.com\nExpires: 2027-06-01T00:00:00Z\nthis is not a field\nX-Custom: yes\n";
  const r = validateSecurityTxt(t, { now: NOW });
  assert.ok(codes(r.errors).includes("bad-line"));
  assert.ok(codes(r.notes).includes("unknown-field"));
});

test("Canonical that does not match the address is a warning; a file outside .well-known is a warning", () => {
  const r = validateSecurityTxt(good, { now: NOW, url: "https://other.example/.well-known/security.txt" });
  assert.ok(codes(r.warnings).includes("canonical-mismatch"));
  const r2 = validateSecurityTxt(good, { now: NOW, path: "security.txt" });
  assert.ok(codes(r2.warnings).includes("location"));
});

test("a signed file is unwrapped, and the signature is reported as not verified", () => {
  const signed = [
    "-----BEGIN PGP SIGNED MESSAGE-----",
    "Hash: SHA256",
    "",
    "Contact: mailto:security@example.com",
    "Expires: 2027-06-01T00:00:00Z",
    "- -This line was dash-escaped",
    "-----BEGIN PGP SIGNATURE-----",
    "",
    "iQEzBAEBCAAdFiEEmadeupmadeupmadeup=",
    "-----END PGP SIGNATURE-----",
    "",
  ].join("\n");
  const parsed = parseSecurityTxt(signed);
  assert.equal(parsed.signed, true);
  const r = validateSecurityTxt(signed, { now: NOW });
  assert.ok(codes(r.notes).includes("signed"));
  assert.ok(codes(r.errors).includes("bad-line"), "the dash-unescaped line is not a field");
});

test("bytes that are not UTF-8 are refused", () => {
  assert.equal(decodeSecurityTxt(Buffer.from([0x43, 0x6f, 0xff, 0xfe])), null);
  assert.equal(decodeSecurityTxt(Buffer.from("Contact: mailto:a@example.com\n")), "Contact: mailto:a@example.com\n");
});

test("the builder writes a file that passes its own check", () => {
  const text = buildSecurityTxt({
    contacts: ["mailto:security@example.com"],
    expires: new Date("2027-06-09T00:00:00Z"),
    policy: "https://example.com/security/policy",
    languages: ["ar", "en"],
    canonical: "https://example.com/.well-known/security.txt",
  });
  assert.match(text, /^# Generated by security-compliance-kit\./);
  assert.match(text, /Expires: 2027-06-09T00:00:00Z\n/);
  assert.ok(!text.includes("\r"));
  assert.equal(validateSecurityTxt(text, { now: NOW }).valid, true);
});

test("text after the signature block is not signed, and signed files should name their Canonical address", () => {
  const signed = [
    "-----BEGIN PGP SIGNED MESSAGE-----",
    "Hash: SHA256",
    "",
    "Contact: mailto:security@example.com",
    "Expires: 2027-06-01T00:00:00Z",
    "-----BEGIN PGP SIGNATURE-----",
    "",
    "iQEzBAEBCAAdFiEEmadeupmadeupmadeup",
    "-----END PGP SIGNATURE-----",
    "Contact: mailto:attacker@example.net",
  ].join("\n");
  const r = validateSecurityTxt(signed, { now: NOW });
  assert.ok(codes(r.warnings).includes("after-signature"));
  assert.ok(codes(r.warnings).includes("signed-no-canonical"));
  assert.ok(!r.fields.some((f) => f.value.includes("attacker")), "unsigned lines are not read as fields");
  const noEnd = signed.replace("-----END PGP SIGNATURE-----", "");
  assert.ok(codes(validateSecurityTxt(noEnd, { now: NOW }).errors).includes("signature-broken"));
});

test("empty contact addresses and unusual URI schemes are reported", () => {
  const base = "Expires: 2027-06-01T00:00:00Z\n";
  assert.ok(codes(validateSecurityTxt(`Contact: mailto:\n${base}`, { now: NOW }).errors).includes("contact-empty"));
  assert.ok(codes(validateSecurityTxt(`Contact: tel:\n${base}`, { now: NOW }).errors).length > 0);
  const odd = validateSecurityTxt(`Contact: mailto:a@example.com\n${base}Hiring: javascript:alert(1)\nEncryption: openpgp4fpr:0123456789ABCDEF\n`, { now: NOW });
  assert.equal(odd.warnings.filter((w) => w.code === "uri-scheme").length, 1, "only the javascript: line is unusual");
});

test("a leap second in Expires is accepted", () => {
  assert.ok(parseRfc3339("2027-06-30T23:59:60Z"));
});