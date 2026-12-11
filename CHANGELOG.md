# Changelog

All notable changes to security-compliance-kit are listed here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-11

### Added

- Bilingual (Arabic and English) checklist of 36 items mapped to Jordan NCSC contractor controls, the Jordan National Cybersecurity Framework, Saudi NCA ECC-2:2024 and CGESP-1:2019, NIST CSF 2.0, CIS Controls v8.1, OWASP ASVS 5.0 and the EU Cyber Resilience Act.
- `docs`: draft SECURITY.md, security.txt, vulnerability disclosure policy, advisory template, incident response plan, information security policy, asset inventory and report form.
- `securitytxt`: RFC 9116 checks.
- `sbom`: CycloneDX 1.6 from package-lock.json and composer.lock.
- `check`: local evidence report in Markdown, HTML or JSON.
- `check` reads tracked file names from the git index file and never runs git.
- Generated files carry a SHA-256 stamp; a file the user changed is never replaced, and `docs` writes the new draft as `<name>.new` next to it.
- Report status for an answer that disagrees with an automatic check, and a separate status for a self-declared item whose evidence file exists.
- Generated files checked out with Windows line endings or saved with a byte order mark still count as unchanged, so `docs` replaces them instead of writing `.new` files.
- `security-md` counts an https link as a contact only when its line or address is about reporting; an email address or `mailto:` link always counts.
- `lockfile` expects a lock for `pyproject.toml` only with Poetry, PDM or uv (`requirements.txt` also counts), and reports a `Cargo.toml` without `Cargo.lock` as "not found" instead of a gap.
- Profile errors name the problem when `situation` or `frameworks` is not a list. `all` is not accepted as a scope.
- The report form marks every English part with `lang="en"` and `dir="ltr"`.
- CI runs on Ubuntu, Windows and macOS. The shared README checker reads files that start with a byte order mark and checks `<a href>` links.
