# Changelog

All notable changes to security-compliance-kit are listed here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Bilingual (Arabic and English) checklist of 36 items mapped to Jordan NCSC contractor controls, the Jordan National Cybersecurity Framework, Saudi NCA ECC-2:2024 and CGESP-1:2019, NIST CSF 2.0, CIS Controls v8.1, OWASP ASVS 5.0 and the EU Cyber Resilience Act.
- `docs`: draft SECURITY.md, security.txt, vulnerability disclosure policy, advisory template, incident response plan, information security policy, asset inventory and report form.
- `securitytxt`: RFC 9116 checks.
- `sbom`: CycloneDX 1.6 from package-lock.json and composer.lock.
- `check`: local evidence report in Markdown, HTML or JSON.
- `check` reads tracked file names from the git index file and never runs git.
- Generated files carry a SHA-256 stamp; a file the user changed is never replaced, and `docs` writes the new draft as `<name>.new` next to it.
- Report status for an answer that disagrees with an automatic check, and a separate status for a self-declared item whose evidence file exists.
