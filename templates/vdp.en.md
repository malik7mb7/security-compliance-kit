# Vulnerability disclosure policy

- Organisation: {{org.name.en}}
- Effective date: {{today}}
- Version: 1.0

## 1. Our commitment

{{org.name.en}} takes the security of its products and services seriously. We welcome reports from security researchers, customers and anyone else who finds a possible security problem. We review every report, work with the reporter where needed, and fix confirmed vulnerabilities as quickly as we can.

## 2. Scope

In scope:

{{#scope.en}}- {{.}}
{{/scope.en}}
Reports about versions that are no longer supported are also welcome.

Not allowed under this policy: testing systems or services that {{org.name.en}} does not own or control, physical attacks, and social engineering of our staff.

If the problem is in a third-party component we use, please still report it to us. We will pass it to the maker or maintainer of that component and may involve them.

## 3. How to report

Please do not make the problem public before we have reviewed it and replied.

- Email: {{contact.email}}
{{#contact.url}}- Web form: {{contact.url}}
{{/contact.url}}{{#contact.phone}}- Telephone: {{contact.phone}}
{{/contact.phone}}{{#encryptionUrl}}- If your report holds sensitive details, you may encrypt it with our key: {{encryptionUrl}}. Encryption is not required.
{{/encryptionUrl}}
## 4. Rules for testing

- Do only what is needed to show that the vulnerability exists.
- Do not access, change, delete or copy data that is not yours.
- Do not disrupt our systems, and do not run denial-of-service tests.
- Do not use a vulnerability more than is needed to confirm it.
- If you reach data that belongs to others by accident, stop and tell us at once.
- Do not publish details until we have agreed on a date with you.

## 5. What to include

- Your contact details (a name is optional).
- The affected product, service, URL or version.
- A clear description of the problem and the steps to reproduce it.
- Proof, such as screenshots or requests and responses. Please do not send other people's personal data; describe it instead.
- The date and time you found it and, where relevant, the IP addresses you used.
- Your view of the impact, and a suggested fix if you have one.

## 6. What you can expect

Every report gets a tracking number. We will use the contact details you gave unless we agree on another channel.

| Step | Our target |
|---|---|
| Acknowledge the report | within {{ten.ack}} |
| First assessment of severity | within {{ten.triage}} |
| Status update, even if not yet fixed | at least every {{ten.update}} |
| Fix or mitigation released | within {{ten.fix}} |

If we need longer, we will tell you why and agree a new timeline with you.

## 7. Good-faith research

We will not take legal action against people who act in good faith and follow this policy: testing only what is in scope, not touching other people's data, not degrading our services, and reporting to us before telling anyone else. This applies only to what is within our own authority. It does not cover the rights of third parties or duties under the law. In particular, it cannot stop a public prosecutor or a court from acting under criminal law, such as Jordan's Cybercrime Law No. 17 of 2023, and it does not make lawful any access that the law forbids.

## 8. Coordinated disclosure

We publish details after a fix or mitigation is available, normally within {{ten.embargo}} of acknowledging the report, and may wait so users can apply the fix. We may extend this by agreement when a fix is complex. We may share information, on a need-to-know basis, with affected suppliers, coordinators, national CSIRTs or the authorities where needed to fix the problem or manage the risk. We do not share your name or contact details with them without your consent, unless the law requires it. Advisories are published at {{advisoryUrl}}.

If a vulnerability is being actively exploited, we may act faster and inform users before a fix is ready.

## 9. Credit

With your agreement, we credit you by name or handle in the advisory once the issue is fixed and published. Unless agreed in writing, there is no payment or reward.

## 10. Your data

We keep reporter information confidential and share it with others only where the law requires. Please send only the personal data needed to handle the report.

## Internal notes (remove before publishing)

- Owner of this policy: {{owner.en}}. Deputy: {{deputy.en}}. Review it at least once a year.
- Check every report for signs of active exploitation. Decide in advance who does this, and who sends any report the law requires (for products on the EU market: an early warning within 24 hours through ENISA's Single Reporting Platform).
- Publishing this policy is not enough: the process behind it must work.

---

This document is adapted from the templates in the ENISA Technical Advisory on security.txt, CVD Policies and Security Advisories (October 2026 public consultation draft, https://www.enisa.europa.eu/sites/default/files/2026-10/Technical%20Advisory%20on%20security.txt%20CVD%20Policies%20and%20Security%20Advisories%20Public%20Consultation.pdf). © European Union Agency for Cybersecurity (ENISA), 2026, licensed under CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/). Changes: the text was shortened, reworded and combined with other material. ENISA does not endorse this adaptation or the organisation using it.
