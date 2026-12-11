# security-compliance-kit

Bilingual Arabic and English security checklists, policy drafts, security.txt and SBOM tools for small businesses, mapped to Jordan, Saudi, CIS, OWASP and NIST controls.

`security-compliance-kit` is a command-line tool for small businesses, agencies and freelance teams, written with Jordan and the Gulf in mind. It turns a short list of security practices into work you can act on and evidence you can show:

- A checklist of 36 items in formal Arabic and English, each mapped to exact identifiers in the Jordanian, Saudi, NIST, CIS, OWASP and EU documents.
- Draft documents written from one profile file: `SECURITY.md`, an RFC 9116 `security.txt`, a vulnerability disclosure policy, a security advisory template, an incident response plan, an information security policy, an asset inventory sheet and a bilingual vulnerability report form.
- A `security.txt` validator.
- A CycloneDX 1.6 SBOM writer for `package-lock.json` and `composer.lock`.
- An evidence check of a local project folder that produces a report in Markdown, HTML or JSON, in English, Arabic or both.

The report states what was checked and what was found. It never states that an organisation is compliant or certified.

## Contents

- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Usage](#usage)
- [The profile file](#the-profile-file)
- [The answers file](#the-answers-file)
- [Report statuses](#report-statuses)
- [Exit codes](#exit-codes)
- [What the tool never does](#what-the-tool-never-does)
- [Frameworks and sources](#frameworks-and-sources)
- [Credits](#credits)
- [Arabic summary](#arabic-summary)
- [Running the tests](#running-the-tests)
- [License](#license)

## Requirements

- Node.js 22 or newer.
- No dependencies. The tool uses only the Node.js standard library, so there is nothing to install beyond Node.js itself.
- Git does not need to be installed, and the tool never runs it. When the folder you check is a git repository, the tool reads the tracked file names straight from the `.git/index` file (index versions 2 to 4, SHA-1 and SHA-256 repositories). Running git in a folder someone else controls can start programs named in its `.git/config` (for example `core.fsmonitor`), so the tool does not do it.

## Quick start

The package is not published to the npm registry. Clone the repository and run the CLI with Node.js:

```bash
git clone https://github.com/malik7mb7/security-compliance-kit.git
cd security-compliance-kit
node bin/security-compliance-kit.js --help
```

Output:

```text
Usage: security-compliance-kit <command> [options]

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
does not say that any law or standard is met, and is not legal advice.
```

To call it as `security-compliance-kit` from any folder, link it from your clone:

```bash
npm link
security-compliance-kit --version
```

A typical first session:

```bash
# 1. Read the checklist for your situation
node bin/security-compliance-kit.js checklist --scope website,software

# 2. Copy examples/profile.json, edit it, and write the draft documents
node bin/security-compliance-kit.js docs my-profile.json --out site-docs

# 3. Copy examples/answers.json, answer the items, and check your project folder
node bin/security-compliance-kit.js check ./my-project --answers my-answers.json --out report.html
```

## Usage

Every example below was run against version 0.1.0. Long output is trimmed where a line reads `...`.

### checklist

Prints the checklist as Markdown (English or Arabic) or as a bilingual CSV. Items for every business are always included; `--scope` adds the items for your situation. `--framework` keeps only the items mapped to the frameworks you name and shows only their identifiers.

| Option | Description |
|---|---|
| `--scope` | Comma-separated: `website`, `software`, `gov-contractor-jo`, `eu-product`. |
| `--framework` | Comma-separated framework IDs from the `frameworks` command, for example `nca-ecc-2024,cis-v8.1`. |
| `--lang` | `en` (default) or `ar`. |
| `--csv` | Write CSV with both languages and empty columns for status, evidence location and date. Do not combine with `--lang`. |
| `--out` | Write to a file instead of standard output. See "No overwriting your files" in [What the tool never does](#what-the-tool-never-does). |
| `--force` | Replace an `--out` file that the tool did not write, or that you changed. |

```bash
node bin/security-compliance-kit.js checklist
```

```text
# Security checklist

This checklist is a working aid. Ticking an item is not proof that a law or standard is met. The identifiers point to the official documents; read them for the exact requirement.

## Govern

### GOV-01 A named person is responsible for security

- [ ] Name one person who owns security decisions and one deputy. Write their roles in the information security policy.
- **Evidence to keep:** The signed information security policy with the two names or roles.
- **Applies when:** Every business
- **Supports:** JO-NCF Foundational Capabilities, ECC 1-2, ECC 1-4, CSF GV.RR-02, CSF GV.RR-01

### GOV-02 Legal, regulatory and contract requirements are listed

- [ ] List which laws, regulations and client contracts set security duties for you (for example the Jordanian contractor controls, the NCA guidelines, the EU CRA, data protection law). Review the list when you sign a new kind of contract.
- **Evidence to keep:** A dated list of requirements, with the contract or law each one comes from.
- **Applies when:** Every business
- **Supports:** JO-CTR 6b-1, JO-NCF Security in National Cyber Responsibility, ECC 1-7, CSF GV.OC-03
...
```

Limited to the Saudi Essential Cybersecurity Controls and CIS Controls:

```bash
node bin/security-compliance-kit.js checklist --scope website --framework nca-ecc-2024,cis-v8.1
```

```text
...
### GOV-01 A named person is responsible for security

- [ ] Name one person who owns security decisions and one deputy. Write their roles in the information security policy.
- **Evidence to keep:** The signed information security policy with the two names or roles.
- **Applies when:** Every business
- **Supports:** ECC 1-2, ECC 1-4
...
```

In Arabic, for a business that works for a Jordanian government body, limited to the Jordanian contractor controls:

```bash
node bin/security-compliance-kit.js checklist --lang ar --scope gov-contractor-jo --framework jo-ncsc-ctr-2023
```

```text
# قائمة التحقق الأمنية

هذه القائمة أداة عمل. ووضع علامة على البند ليس دليلاً على استيفاء قانون أو معيار. وتشير الرموز إلى الوثائق الرسمية، فارجع إليها لمعرفة المتطلب بدقة.

## الحوكمة

### GOV-02 المتطلبات القانونية والتنظيمية والتعاقدية مدوّنة
...
- **يدعم:** JO-CTR 6b-1
...
```

### frameworks

Lists every framework the kit knows, who it binds, its reuse terms and how deep the mapping goes. Add `--lang ar` for Arabic.

```bash
node bin/security-compliance-kit.js frameworks
```

```text
# Frameworks

Checked on 2026-12-11.

## JO-CTR: Jordan NCSC: Cybersecurity standards and controls for entities contracting with ministries and government departments (2023)

- Version: 2023 (Council decision No. 7, 9/8/2023)
- https://ncsc.jo/Ar/List/Laws_AR
- Who it binds: Any private company or sole proprietorship whose work for a Jordanian government body gives it access to government information.
- Reuse: No reuse terms stated. Only item numbers are used; the text is paraphrased.
- Mapping depth: Item level (part 6(b) items 1-9, part 6(c) items 1-9).
...
## UAE-IA: UAE Information Assurance Standard

- Version: v2.1 (November 2025, from secondary sources)
- https://csc.gov.ae/
- Who it binds: Government bodies and critical information infrastructure, according to secondary sources. Not confirmed from an official source.
- Reuse: Not checked.
- Mapping depth: Not mapped in v0.1.
...
```

### docs

Writes draft documents from a profile file (see [The profile file](#the-profile-file)). Each generated Markdown, HTML and text file starts with a stamp line (see [What the tool never does](#what-the-tool-never-does)), then a note that it is a draft, which checklist items and controls it supports, and that it is not legal advice.

```bash
node bin/security-compliance-kit.js docs examples/profile.json --out site-docs
```

```text
wrote SECURITY.md
wrote .well-known/security.txt
wrote policies/vulnerability-disclosure-policy.en.md
wrote policies/vulnerability-disclosure-policy.ar.md
wrote policies/security-advisory-template.en.md
wrote policies/security-advisory-template.ar.md
wrote policies/incident-response-plan.en.md
wrote policies/incident-response-plan.ar.md
wrote policies/information-security-policy.en.md
wrote policies/information-security-policy.ar.md
wrote asset-inventory.csv
wrote report-vulnerability.html
wrote checklist/checklist.en.md
wrote checklist/checklist.ar.md
wrote checklist/checklist.csv

15 file(s) written to site-docs. They are drafts: read them, fill in the brackets, and have them reviewed before you publish them.
```

The generated `site-docs/.well-known/security.txt`:

```text
# security-compliance-kit sha256:5462da440e570ced5e7a47bf2ab5d024ecff8f888d8f30270f65ba029f03ab47
# Generated by security-compliance-kit.
# Renew this file before the Expires date. See RFC 9116.
# Draft written by security-compliance-kit 0.1.0 on 2026-12-11. Review it and change it to fit how you really work before you use or publish it.
# It is not legal advice and does not show that any law or standard is met.
# Supports checklist items: VUL-01 (JO-NCF Security in National Cyber Responsibility, ECC 2-10, CSF ID.RA-08, CRA I-II(6), CRA Art.13(17)).

Contact: mailto:security@example.com
Contact: https://example.com/security/report
Expires: 2027-06-09T00:00:00Z
Policy: https://example.com/security/policy
Preferred-Languages: ar, en
Canonical: https://example.com/.well-known/security.txt
```

The first line is the stamp: a SHA-256 hash of the rest of the file. It is a comment, so `security.txt` readers ignore it.

Running `docs` again is safe. A file is replaced only if it is still exactly as the tool wrote it. A file that already holds the new content is reported as `unchanged`. If you changed a file, or the tool did not write it, your file is left alone and the new draft is written next to it as `<name>.new`, so you can compare the two. The asset inventory you fill in is kept as it is. In this run, `SECURITY.md` and `asset-inventory.csv` had been edited:

```text
unchanged .well-known/security.txt
unchanged policies/vulnerability-disclosure-policy.en.md
...
unchanged checklist/checklist.csv
wrote SECURITY.md.new (the existing file was changed by you or not written by this tool, so it was kept; compare the two)
kept asset-inventory.csv (your filled-in copy is not replaced without --force)

0 file(s) written to site-docs. They are drafts: read them, fill in the brackets, and have them reviewed before you publish them.
```

If both `SECURITY.md` and `SECURITY.md.new` exist and you changed both, the file is skipped and the command exits with code 1:

```text
Skipped SECURITY.md: it and SECURITY.md.new exist and were changed. Use --force to replace them.
```

`--force` replaces the files with the new drafts.

A profile with problems is rejected, and nothing is written. A value that is allowed but unusual gives a warning:

```text
Warning: "timelines.ack" is over 7 days. The draft standard prEN 40000-1-3 proposes 7 days as the longest time to acknowledge a report.
Error: "organisation" needs "en" and "ar" names.
Error: "website" must be an https:// address, for example "https://example.com".
```

### securitytxt

Checks a `security.txt` file against RFC 9116. `--json` prints the result as JSON.

The checks are in [src/securitytxt.js](src/securitytxt.js). Errors include a missing or malformed `Contact` or `Expires`, a `mailto:` or `tel:` contact with no address or number, an expired file, `http://` links and a broken PGP signature block. Warnings include lines after the signature block (they are not signed), a signed file without a `Canonical` line, link schemes other than `https`, `mailto`, `tel`, `openpgp4fpr` and `dns`, an `Expires` date more than a year ahead, and a file outside `/.well-known/`. A leap second (`:60`) in `Expires` is accepted. The signature itself is not verified.

```bash
node bin/security-compliance-kit.js securitytxt site-docs/.well-known/security.txt
```

```text
site-docs/.well-known/security.txt: no errors against RFC 9116; expires 2027-06-09T00:00:00.000Z.
```

A file with problems:

```bash
node bin/security-compliance-kit.js securitytxt bad-security.txt
```

```text
error    line 1: Contact is not a URI.
error    line 2: The file expired on 2025-01-01T00:00:00.000Z. Update the contact details and set a new Expires date.
error    line 3: Policy must use https://, not http://.
warning  Publish the file at /.well-known/security.txt. A copy at the site root should redirect there.
bad-security.txt: 3 error(s) against RFC 9116.
```

The same file with `--json`:

```json
{
  "file": "bad-security.txt",
  "valid": false,
  "expires": "2025-01-01T00:00:00.000Z",
  "errors": [
    {
      "code": "contact-uri",
      "message": "Contact is not a URI.",
      "line": 1
    },
    ...
  ],
  "warnings": [
    {
      "code": "location",
      "message": "Publish the file at /.well-known/security.txt. A copy at the site root should redirect there."
    }
  ],
  "notes": []
}
```

### sbom

Writes a CycloneDX 1.6 JSON SBOM from `package-lock.json` (lockfile version 2 or 3) and `composer.lock` in a folder. Development dependencies are included with `"scope": "optional"`; `--prod` leaves them out. Peer dependencies and npm workspace packages are included in the dependency graph. npm `integrity` values become hashes; a value of the wrong length for its algorithm is dropped. Composer package names must be `vendor/name`, and their package URLs are lowercased. A lockfile larger than 100 MiB, or an entry that is not well formed, stops the command with an error that names the problem. Without `--out`, the SBOM is printed to standard output. With `--out`, the stamp hash is kept inside the SBOM as a `metadata.properties` entry named `security-compliance-kit:sha256`.

```bash
node bin/security-compliance-kit.js sbom shop-app --out shop-app/sbom.cdx.json
```

```text
wrote shop-app/sbom.cdx.json
SBOM: 3 component(s) from package-lock.json.
```

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  ...
    "properties": [
      {
        "name": "security-compliance-kit:sha256",
        "value": "dc2bbd4f71a987fc58728682c17c4d3b25c86f72c8231794a3d62862b4a94c81"
      }
    ]
  },
  "components": [
    {
      "type": "library",
      "bom-ref": "pkg:npm/cookie@0.7.1",
      "name": "cookie",
      "version": "0.7.1",
      "purl": "pkg:npm/cookie@0.7.1",
      "scope": "required",
      "licenses": [
        {
          "license": {
            "name": "MIT"
          }
        }
      ]
    },
    ...
  ],
  "dependencies": [
    {
      "ref": "root-component",
      "dependsOn": [
        "pkg:npm/eslint@9.17.0",
        "pkg:npm/express@4.21.2"
      ]
    },
    ...
  ]
}
```

Without development dependencies:

```bash
node bin/security-compliance-kit.js sbom shop-app --prod > sbom.prod.json
```

```text
SBOM: 2 component(s) from package-lock.json, without development dependencies.
```

`--out` does not replace a file that the tool did not write, or that you changed, unless you pass `--force`:

```bash
node bin/security-compliance-kit.js sbom shop-app --prod --out examples/profile.json
```

```text
Error: examples/profile.json exists and is not an unchanged file written by this tool. Use --force to replace it, or choose another file name.
```

### check

Looks for evidence in a local project folder, combines it with your answers file (optional), and writes an evidence report.

| Option | Description |
|---|---|
| `--answers` | Your answers file (see [The answers file](#the-answers-file)). |
| `--scope` | Scopes to include. Defaults to the `scope` in the answers file; with neither, every item is included. |
| `--framework` | Frameworks to report on. Defaults to every mapped framework. |
| `--format` | `md`, `html` or `json`. Defaults to the `--out` file extension, then `md`. |
| `--lang` | `en`, `ar` or `both` (default). |
| `--out` | Write to a file instead of standard output. A JSON report keeps its stamp hash in a top-level `kitStamp` object. |
| `--force` | Replace an `--out` file that the tool did not write, or that you changed. |
| `--fail-on-gap` | Exit with code 3 when any item is a gap or a contradiction. |
| `--security-txt` | Path of a `security.txt` to check, when it is not in one of the usual web root folders. |

The automatic checks are:

| Check | What it looks for |
|---|---|
| `security-md` | `SECURITY.md` in the folder, `.github/` or `docs/`, with an email address, or an https link on a line or address about reporting (`security`, `report`, `advisories`, `vulnerability`, `disclosure`). Any other link does not count as a contact. |
| `security-txt` | `security.txt` in `.well-known/` or the usual web root folders, valid against RFC 9116 and not expired. |
| `sbom` | A CycloneDX or SPDX JSON SBOM in the folder, `sbom/`, `docs/`, `dist/` or `release/`. |
| `lockfile` | A lockfile next to each package manifest (npm, Composer, Python, Ruby, Go, Rust). A `pyproject.toml` needs one only when it uses Poetry, PDM or uv (`requirements.txt` also counts). A `Cargo.toml` without `Cargo.lock` is reported as not found rather than as a gap, because a library does not commit one. |
| `gitignore-secrets` | `.gitignore` rules for `.env` files and private keys. |
| `tracked-secret-names` | Files tracked by git whose names look like secrets (names only), read from the `.git/index` file. Git is not run. A split index is reported as "not checked". |
| `dependency-updates` | Dependabot or Renovate configuration. |

The checks do not follow links or junctions that lead outside the checked folder.

```bash
node bin/security-compliance-kit.js check shop-app --answers examples/answers.json --lang en --out report.md
```

```text
wrote report.md
Items: 32. Evidence found 4, self-declared with file 1, self-declared 1, partial 2, contradictions 0, gaps 2, no evidence 1, not applicable 1, not answered 20.
```

An excerpt of `report.md`:

```markdown
<!-- security-compliance-kit sha256:ba836c6f33249812a27073720d9323349cac4f4ac56b448e05b7bf49e8a4d766 -->
# Security evidence report

> This report lists the evidence that was checked and what was found. It is not an audit, not a certification, and not a statement that any law, regulation or standard is met. Self-declared answers were not verified. Ask a qualified auditor or lawyer before relying on it.

- Folder: shop-app
- Organisation: Example Studio
- Assessed by: Managing director
- Assessment date: 2026-12-01
...
- Scope: website, software

## Summary

| Status | Items |
|---|---|
| Evidence found by an automatic check | 4 |
| Self-declared, evidence file present (not opened) | 1 |
| Self-declared, not verified | 1 |
| Partly in place | 2 |
| Answer and automatic check disagree | 0 |
| Gap | 2 |
| No evidence found | 1 |
| Not applicable (declared) | 1 |
| Not answered | 20 |

## Automatic checks

| Check | Result | Details |
|---|---|---|
| security-md | found | SECURITY.md found, with a contact.<br>SECURITY.md |
| security-txt | found | .well-known/security.txt is valid and expires on 2027-06-09T00:00:00.000Z.<br>.well-known/security.txt |
| sbom | found | sbom.cdx.json found (CycloneDX 1.6, 3 components).<br>sbom.cdx.json |
| lockfile | found | Lockfile found for every manifest (1).<br>package.json -\> package-lock.json |
| gitignore-secrets | problem | .gitignore has no rule for: .env, \*.pem / \*.key. |
| tracked-secret-names | not applicable | Not a git repository. |
| dependency-updates | not found | No Dependabot or Renovate configuration found. |

## Checklist items

| Item | Status | Answer | Evidence |
|---|---|---|---|
| GOV-01 A named person is responsible for security | Self-declared, evidence file present (not opened) | yes: Signed policy kept in the office file. | SECURITY.md (file found in the folder (not opened)) |
| GOV-02 Legal, regulatory and contract requirements are listed | Partly in place | partly: Client contracts are listed; laws are not yet. | - |
...
| PRT-01 Multi-factor authentication is on for important accounts | Self-declared, not verified | yes: Multi-factor authentication is on for email and hosting. | - |
...
| PRT-08 Email is protected against spoofing and spam | Gap | no: DMARC is not set up yet. | - |
| PRT-09 Secrets are kept out of code repositories | Gap | - | gitignore-secrets: problem<br>tracked-secret-names: not applicable |
...
| VUL-01 A valid security.txt is published | Evidence found by an automatic check | - | security-txt: found |
...

## By framework
...
### ECC: Saudi NCA Essential Cybersecurity Controls (ECC-2:2024)

https://nca.gov.sa/en/regulatory-documents/controls-list/ecc/

Subdomain level (1-1 to 4-2), not individual controls.

Evidence found by an automatic check: 3 · Self-declared, evidence file present (not opened): 1 · Self-declared, not verified: 1 · Partly in place: 2 · Gap: 2 · No evidence found: 1 · Not applicable (declared): 1 · Not answered: 19

| Control | Checklist items related to this control |
|---|---|
| ECC 1-2 | GOV-01 (Self-declared, evidence file present (not opened)) |
| ECC 1-4 | GOV-01 (Self-declared, evidence file present (not opened)) |
| ECC 1-7 | GOV-02 (Partly in place) |
...
### CIS: CIS Critical Security Controls v8.1 (Implementation Group 1 as the baseline)
...
| CIS 16 (beyond IG1) | PRT-09 (Gap), WEB-02 (Not answered), VUL-02 (Evidence found by an automatic check), VUL-04 (Evidence found by an automatic check) |
...

## Listed but not mapped in this version

- UAE-IA: UAE Information Assurance Standard (https://csc.gov.ae/)
- QA-NIA: Qatar National Information Assurance Standard (NCSA) (https://www.ncsa.gov.qa/)

Made with security-compliance-kit 0.1.0.
```

GOV-01 names `SECURITY.md` as its evidence. The file exists, but the tool does not open it to judge what it says, so the item stays a declaration: "Self-declared, evidence file present (not opened)". Only an automatic check gives "Evidence found by an automatic check".

The same report as a self-contained HTML page in both languages (no scripts, no outside resources), and as JSON for other tools:

```bash
node bin/security-compliance-kit.js check shop-app --answers examples/answers.json --out report.html
node bin/security-compliance-kit.js check shop-app --answers examples/answers.json --format json --out report.json --fail-on-gap
```

The second command exits with code 3, because the report has two gaps. One item from `report.json`:

```json
{
  "id": "PRT-08",
  "area": "protect",
  "title": {
    "en": "Email is protected against spoofing and spam",
    "ar": "البريد الإلكتروني محمي من الانتحال والرسائل المزعجة"
  },
  "status": "gap",
  "checks": [],
  "answer": {
    "status": "no",
    "note": "DMARC is not set up yet."
  },
  "evidence": null,
  "refs": {
    "jo-ncf": [
      "Security in Operations"
    ],
    "nca-ecc-2024": [
      "2-4"
    ],
    "nca-cgesp-2019": [
      "7-2"
    ],
    "cis-v8.1": [
      "9"
    ]
  }
}
```

The end of `report.json` holds its stamp:

```json
{
  ...
  "kitStamp": {
    "tool": "security-compliance-kit",
    "sha256": "efc4b719c6444436ddfe23800fd995f2428ad32d37e0701fd0e2e3cbd0eaae0e"
  }
}
```

When an answer points to a file named like a secret, such as `.env`, the file is not opened and is not accepted as evidence:

```text
| PRT-01 Multi-factor authentication is on for important accounts | Self-declared, not verified | yes | .env (named like a secret, so not used) |
```

A folder, including `./` or `.`, is not accepted as evidence either. When the answer is `yes` but an automatic check found a problem, the item is a contradiction, and `--fail-on-gap` exits with code 3:

```text
| GOV-01 A named person is responsible for security | Self-declared, not verified | yes | ./ (a folder, not a file, so not used) |
| PRT-09 Secrets are kept out of code repositories | Answer and automatic check disagree | yes: No secrets are in the repository. | gitignore-secrets: problem<br>tracked-secret-names: not applicable |
```

## The profile file

The `docs` command reads a JSON profile. Start from [examples/profile.json](examples/profile.json).

| Field | Required | Description |
|---|---|---|
| `organisation` | Yes | `{ "en": "...", "ar": "..." }` |
| `website` | Yes | An `https://` address. |
| `contact.email` | Yes | The address for security reports. |
| `contact.url`, `contact.phone` | No | A report form (`https://`) and a phone number starting with `+` and the country code. |
| `owner` | Yes | `{ "en", "ar" }`, a name or a role, such as "Managing director". |
| `deputy` | No | `{ "en", "ar" }`. Left as a bracket to fill in when missing. |
| `scope` | No | `{ "en": [...], "ar": [...] }`: what the disclosure policy covers. Defaults to the website. |
| `situation` | No | Checklist scopes: `website`, `software`, `gov-contractor-jo`, `eu-product`. |
| `frameworks` | No | Framework IDs to show in the documents. Defaults to all mapped frameworks. |
| `timelines` | No | Whole days, 1 to 365, for `ack`, `triage`, `update`, `fix` and `embargo`. Defaults: 7, 14, 30, 90, 90. An `ack` over 7 days gives a warning, because the draft standard prEN 40000-1-3 proposes 7 days. |
| `expiresDays` | No | Days until the `security.txt` `Expires` date, 1 to 365. Default 180. |
| `reviewMonths` | No | How often the policies are reviewed, 1 to 12 months. Default 6. |
| `languages` | No | `Preferred-Languages` for `security.txt`. Default `["ar", "en"]`. |
| `policyUrl`, `advisoryUrl`, `encryptionUrl`, `acknowledgmentsUrl`, `hiringUrl` | No | `https://` addresses. Policy and advisory addresses default to paths under the website. |
| `formAction` | No | Where the report form posts: a path on your site, or an `https://` address on the same host. |

Bidirectional control characters are removed from profile values. In the Markdown drafts, a value is written as plain text: it cannot add links, images or other markup.

## The answers file

The `check` command reads an optional JSON answers file. Start from [examples/answers.json](examples/answers.json).

```json
{
  "organisation": "Example Studio",
  "assessedBy": "Managing director",
  "date": "2026-12-01",
  "scope": ["website", "software"],
  "answers": {
    "GOV-01": { "status": "yes", "evidence": "SECURITY.md", "note": "Signed policy kept in the office file." },
    "PRT-08": { "status": "no", "note": "DMARC is not set up yet." }
  }
}
```

- Keys under `answers` are checklist item IDs, such as `GOV-01` or `PRT-08`. An unknown ID is ignored with a warning.
- `status` is one of `yes`, `partial`, `no` or `na`.
- `evidence` is optional. A relative path to a file inside the checked folder is checked for existence only and is never opened, so the item stays a declaration (see [Report statuses](#report-statuses)). A link is recorded but not opened. A path outside the folder, a link or junction that leads outside it, a folder (including `./` or `.`), or a file named like a secret is not accepted as evidence.
- `note` is optional free text and is copied into the report as one line of plain text. Bidirectional control characters are removed from answer values.

## Report statuses

Each checklist item gets one status. The first rule that matches decides it:

| Order | Rule | Status |
|---|---|---|
| 1 | An automatic check found a problem and the answer is `yes`. | `contradiction` |
| 2 | An automatic check found a problem. | `gap` |
| 3 | The answer is `no` and an automatic check found evidence. | `contradiction` |
| 4 | The answer is `no`. | `gap` |
| 5 | The answer is `na`. | `not-applicable` |
| 6 | The answer is `partial`. | `partial` |
| 7 | Every automatic check for the item found evidence. | `evidence-found` |
| 8 | The answer is `yes` and its evidence file exists in the folder. | `declared-file` |
| 9 | The answer is `yes`. | `declared` |
| 10 | Some automatic checks found evidence. | `partial` |
| 11 | Automatic checks ran and found nothing. | `no-evidence` |
| 12 | None of the above. | `not-answered` |

How each status is shown in the report:

| Status | Label |
|---|---|
| `evidence-found` | Evidence found by an automatic check |
| `declared-file` | Self-declared, evidence file present (not opened) |
| `declared` | Self-declared, not verified |
| `partial` | Partly in place |
| `contradiction` | Answer and automatic check disagree |
| `gap` | Gap |
| `no-evidence` | No evidence found |
| `not-applicable` | Not applicable (declared) |
| `not-answered` | Not answered |

Only an automatic check gives `evidence-found`. An evidence file named in an answer is never opened, so the tool cannot tell what it says, and the item stays a declaration.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Done. |
| `1` | Failed, or problems were found (an invalid profile, answers file or `security.txt`). |
| `2` | Wrong command line, such as an unknown command, option or scope. |
| `3` | Gaps or contradictions found with `check --fail-on-gap`: at least one item has the status `gap` or `contradiction`. |

Use `--fail-on-gap` in a CI job to stop a build when a gap or a contradiction appears.

## What the tool never does

- **No network.** The tool makes no network connections. Links in profiles, answers and `security.txt` files are checked for their form only and are never fetched.
- **No secret files are opened.** Files whose names look like secrets, such as `.env`, `*.pem`, `*.key`, `id_rsa`, `credentials.json` or `.netrc`, are never read. Only their names are used. `.env.example` and similar sample files are not treated as secrets.
- **No compliance or certification claims.** Reports list what was checked and what was found. They never say that an organisation is compliant, certified, or that any law, regulation or standard is met. Self-declared answers are labelled as not verified.
- **Not legal advice.** Mapping a checklist item to a control identifier is the tool's interpretation, not an official one. Always read the official document for the exact requirement.
- **No publishing without review.** Every generated document is a draft. Fill in the brackets, change it to match how you really work, and have it reviewed by a lawyer before you publish it or rely on it.
- **No overwriting your files.** Every Markdown, HTML and text file the tool writes starts with a stamp line that holds a SHA-256 hash of the rest of the file: `<!-- security-compliance-kit sha256:<64 hex> -->` in Markdown and HTML, `# security-compliance-kit sha256:<64 hex>` in `security.txt`. JSON keeps the hash inside the document: a `metadata.properties` entry named `security-compliance-kit:sha256` in an SBOM, or a top-level `kitStamp` object in a JSON report. CSV files have no stamp. An existing file is replaced only if it is still exactly as the tool wrote it. A file you changed, or any file the tool did not write (even one that mentions the tool's name), is not replaced. `docs` writes the new draft next to it as `<name>.new` and keeps your filled-in asset inventory. `checklist --out`, `sbom --out` and `check --out` stop with exit code 1, and report "is already up to date" when the file already holds the same content. `--force` replaces the file. Windows line endings and a byte order mark, which Git or an editor may add, do not count as a change. To keep the drafts byte for byte as written, you can add `* -text` to a `.gitattributes` file in the output folder.
- **No writing to secret files.** An output file whose name looks like a secrets file, such as `.env`, `*.pem` or `*.key`, is always refused, even with `--force`, and is never read.
- **No programs are run.** The tool does not run git or any other program. Tracked file names are read from the `.git/index` file, and the checks do not follow links or junctions that lead outside the checked folder.

## Frameworks and sources

The full list, with the date each source was checked, is in [data/frameworks.json](data/frameworks.json). Only identifiers, such as control, item, chapter or point numbers, are used. All descriptions in the checklist are the tool's own paraphrase; no text from these documents is copied.

| Framework | Official source | Mapping depth | How it is used |
|---|---|---|---|
| Jordan NCSC contractor controls (2023) | [ncsc.jo](https://ncsc.jo/Ar/List/Laws_AR) | Item level: part 6(b) items 1-9, part 6(c) items 1-9 | Item numbers only; no reuse terms stated. |
| Jordan National Cybersecurity Framework | [ncsc.jo](https://ncsc.jo/Ar/List/national_cybersecurity_framwork) | Main capability level | Capability names only. The mapping is the tool's own interpretation. |
| Saudi NCA Essential Cybersecurity Controls (ECC-2:2024) | [nca.gov.sa](https://nca.gov.sa/en/regulatory-documents/controls-list/ecc/) | Subdomain level (1-1 to 4-2) | Subdomain numbers and names only. The Arabic text is the binding one. |
| Saudi NCA Cybersecurity Guidelines for E-commerce Service Providers (CGESP-1:2019) | [nca.gov.sa](https://nca.gov.sa/en/regulatory-documents/guidelines-list/cgec/) | Guideline level | Guideline numbers and short names only. |
| NIST CSF 2.0, Small Business Quick-Start Guide (SP 1300) | [csrc.nist.gov](https://csrc.nist.gov/pubs/sp/1300/final) | Outcome (subcategory) IDs only, such as `GV.RR-02`; no bare categories | Outcome IDs as printed in SP 1300. |
| CIS Critical Security Controls v8.1 (Implementation Group 1 as the baseline) | [cisecurity.org](https://www.cisecurity.org/controls/implementation-groups/ig1) | Control level (1-18) | Licensed CC BY-NC-ND 4.0, so only control numbers are used. Safeguards are not mapped. Control 16 has no IG1 safeguards and is shown as "CIS 16 (beyond IG1)". |
| OWASP ASVS 5.0.0, Level 1 | [github.com/OWASP/ASVS](https://github.com/OWASP/ASVS/tree/v5.0.0/5.0/en) | Chapter level (V1-V17) | Licensed CC BY-SA 4.0. Only chapter numbers are used; nothing is copied. |
| EU Cyber Resilience Act, Regulation (EU) 2024/2847 | [eur-lex.europa.eu](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng) | Annex I Part II points (1)-(8), Article 13(17), Article 14 | Point and article numbers only; text paraphrased. |
| UAE Information Assurance Standard | [csc.gov.ae](https://csc.gov.ae/) | Not mapped | Listed only. The official source could not be verified. |
| Qatar National Information Assurance Standard | [ncsa.gov.qa](https://www.ncsa.gov.qa/) | Not mapped | Listed only. The official source could not be verified. |

Other specifications the tool follows:

- [RFC 9116](https://www.rfc-editor.org/rfc/rfc9116), A File Format to Aid in Security Vulnerability Disclosure, for `security.txt`.
- [CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/) for the SBOM, with [Package URLs](https://github.com/package-url/purl-spec) for component identifiers.

## Credits

The vulnerability disclosure policy and the security advisory templates in [templates/](templates/) are adapted from the templates in the ENISA *Technical Advisory on security.txt, CVD Policies and Security Advisories* ("SME Vulnerability Kit"), October 2026 public consultation draft, published by the European Union Agency for Cybersecurity under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Source: [ENISA Technical Advisory (PDF)](https://www.enisa.europa.eu/sites/default/files/2026-10/Technical%20Advisory%20on%20security.txt%20CVD%20Policies%20and%20Security%20Advisories%20Public%20Consultation.pdf). The text was shortened and changed. Each generated copy carries the full CC BY 4.0 notice: © European Union Agency for Cybersecurity (ENISA), 2026, a link to the licence, a note of the changes made, and a statement that ENISA does not endorse the adaptation or the organisation using it.

The vulnerability disclosure policy also says that the promise not to take legal action cannot stop a public prosecutor or a court from acting under criminal law, such as Jordan's Cybercrime Law No. 17 of 2023, and that the reporter's name and contact details are not shared with third parties without their consent, unless the law requires it.

## Arabic summary

<div dir="rtl" lang="ar">

### ملخص باللغة العربية

أداة `security-compliance-kit` أداة سطر أوامر مجانية ومفتوحة المصدر، موجّهة إلى المنشآت الصغيرة والوكالات في الأردن ودول الخليج. وهي تعمل بـ Node.js الإصدار 22 أو أحدث، ولا تعتمد على أي حزمة خارجية.

وتقدّم الأداة ما يلي:

- قائمة تحقق أمنية باللغتين العربية والإنجليزية، يرتبط كل بند فيها بأرقام الضوابط في الوثائق الرسمية: ضوابط المركز الوطني للأمن السيبراني في الأردن للجهات المتعاقدة مع الحكومة (2023)، والإطار الوطني الأردني للأمن السيبراني، والضوابط الأساسية للأمن السيبراني (ECC-2:2024) والإرشادات السيبرانية لمقدمي خدمات التجارة الإلكترونية (CGESP-1:2019) الصادرة عن الهيئة الوطنية للأمن السيبراني في المملكة العربية السعودية، وإطار NIST، وضوابط CIS، ومعيار OWASP ASVS، وقانون المرونة السيبرانية الأوروبي.
- مسودات وثائق تُنشأ من ملف تعريف واحد: ملف SECURITY.md، وملف security.txt وفق RFC 9116، وسياسة الإفصاح عن الثغرات، ونموذج النشرة الأمنية، وخطة الاستجابة للحوادث، وسياسة أمن المعلومات، وجدول جرد الأصول، ونموذج إبلاغ ثنائي اللغة.
- التحقق من صحة ملف security.txt، وإنشاء قائمة مكونات البرمجيات (SBOM) بصيغة CycloneDX 1.6.
- فحص مجلد مشروع محلي وإصدار تقرير بالأدلة بصيغة Markdown أو HTML أو JSON، بالعربية أو الإنجليزية أو بكلتيهما.

ولا تتصل الأداة بالشبكة، ولا تفتح أي ملف يشبه اسمه ملفات الأسرار مثل ‎.env أو ‎*.key، بل تكتفي باسمه، ولا تكتب في ملف بهذا الاسم ولو مع ‎--force. ولا تشغّل الأداة git ولا أي برنامج آخر، ولا يلزم تثبيت git؛ إذ تقرأ أسماء الملفات المتتبَّعة من ملف ‎.git/index مباشرة، لأن تشغيل git في مجلد يتحكم فيه غيرك قد يشغّل برامج مذكورة في ‎.git/config. ولا تتبع الفحوص الروابط أو نقاط الوصل التي تقود إلى خارج المجلد المفحوص.

ويبدأ كل ملف Markdown أو HTML أو نصي تكتبه الأداة بسطر ختم فيه بصمة SHA-256 لبقية الملف، وتُحفظ البصمة في ملفات JSON داخل المستند نفسه، أما ملفات CSV فلا ختم فيها. ولا تستبدل الأداة ملفاً قائماً إلا إذا بقي كما كتبته تماماً؛ فإن كنت غيّرته أو لم تكتبه الأداة، كتب الأمر docs المسودة الجديدة بجانبه باسم ‎<الاسم>.new وترك ملفك كما هو، وأبقى جدول جرد الأصول الذي ملأته، ورفضت الأوامر checklist وsbom وcheck مع ‎--out استبداله ما لم تستعمل ‎--force. ولا تُعدّ نهايات الأسطر بصيغة ويندوز ولا علامة ترتيب البايتات في أول الملف تغييراً.

ولا يقول التقرير إن المنشأة ممتثلة أو حاصلة على شهادة، وإنما يذكر ما فُحص وما وُجد. ولا تُعدّ حالة «وُجد دليل بفحص تلقائي» إلا نتيجة فحص تلقائي؛ أما ملف الدليل المذكور في الإجابة فلا يُفتح، فيبقى البند إقراراً ذاتياً بحالة «إقرار ذاتي، وملف الدليل موجود (لم يُفتح)». ولا يُقبل مجلد دليلاً، ولا مسار يقود إلى خارج المجلد المفحوص. وإذا خالفت الإجابة نتيجة الفحص التلقائي ظهر البند بحالة «الإجابة تخالف نتيجة الفحص التلقائي»، ويُنهي الخيار ‎--fail-on-gap الأمر بالرمز 3 عند وجود فجوة أو تعارض. وتُحذف محارف التحكم في اتجاه النص من قيم ملف التعريف وملف الإجابات، ولا تستطيع هذه القيم إضافة روابط أو صور أو تنسيق في مسودات Markdown. والوثائق الناتجة مسودات يجب مراجعتها وتعديلها وعرضها على محامٍ قبل نشرها، وهي ليست استشارة قانونية.

ويظهر الضابط 16 من ضوابط CIS بعبارة «CIS 16 (خارج IG1)»، لأنه لا يتضمن إجراءات من مجموعة التطبيق الأولى، وتُستعمل في إطار NIST CSF 2.0 رموز الفئات الفرعية وحدها. وتحمل سياسة الإفصاح عن الثغرات ونموذج النشرة الأمنية المقتبسان من قوالب ENISA إشعار الترخيص CC BY 4.0 كاملاً. وتنص سياسة الإفصاح على أنها لا تمنع النيابة العامة أو المحاكم من ممارسة صلاحياتها بموجب القانون الجزائي، كقانون الجرائم الإلكترونية الأردني رقم 17 لسنة 2023، وعلى أن اسم المبلِّغ وبيانات التواصل معه لا تُشارك مع الغير دون موافقته إلا حيث يوجب القانون ذلك.

أما معيار ضمان أمن المعلومات في الإمارات والمعيار الوطني لضمان أمن المعلومات في قطر فمذكوران في القائمة دون ربط، لأنه تعذّر التحقق منهما من مصدر رسمي.

</div>

## Running the tests

The tests use the built-in Node.js test runner:

```bash
npm test
```

```text
...
ℹ tests 105
ℹ suites 0
ℹ pass 105
ℹ fail 0
...
```

To check this README against the repository's README checklist:

```bash
npm run readme:check
```

## Contributing

Bug reports and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) before you start, and see [CHANGELOG.md](CHANGELOG.md) for changes between versions. CI runs the tests on Ubuntu, Windows and macOS with Node.js 22 and 24. To report a security problem in this tool, follow [SECURITY.md](SECURITY.md) and do not open a public issue.

## License

MIT. See [LICENSE](LICENSE).

Made by [malik7mb7](https://malik7mb7.com/en/).
