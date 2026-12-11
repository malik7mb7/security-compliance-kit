# Information security policy

- Organisation: {{org.name.en}}
- Version: 1.0, {{today}}
- Approved by: ____________________ Date: ____________

## 1. Purpose and scope

This policy sets the basic security rules for everyone who works for {{org.name.en}}: employees, freelancers and contractors, on company and personal devices used for work.

## 2. Roles

- Security owner: {{owner.en}}. Decides on security matters, keeps this policy current, and leads the response to incidents.
- Deputy: {{deputy.en}}.
- Every person: follows this policy and reports anything suspicious to the security owner at once.

## 3. Legal and contract requirements

The security owner keeps a dated list of the laws, regulations and client contracts that set security duties for us, and reviews it when we sign a new kind of contract.

## 4. Accounts and passwords

- Every account has its own long, unique password, kept in the company password manager.
- Multi-factor authentication is on for email, banking, hosting, the domain registrar, website admin, social media, accounting and the password manager.
- Default passwords are changed before a device or system is used.
- People get only the access their work needs. Admin accounts are few and are not used for daily work.
- Access is reviewed at least every {{reviewMonthsEn}}.
- When someone leaves, their accounts are disabled the same day and devices, drives and keys are returned.

## 5. Devices

- Operating systems, browsers, apps and website plugins update automatically. Software that no longer gets security updates is replaced.
- Anti-malware is on and up to date on every computer, server and phone used for work.
- Laptops use full-disk encryption; phones and tablets use a screen lock; lost devices are wiped remotely.
- Do not install unknown software. Do not use public Wi-Fi without a trusted VPN for work systems.

## 6. Data

- The asset inventory lists every device, service, account and where sensitive data is stored.
- Sensitive data (customer, payment, health, government) is kept only where needed and is encrypted when stored and sent.
- Secrets (passwords, API keys, private keys) are never put in source code or shared by chat or email.

## 7. Backups

- Important data is backed up automatically.
- At least one copy is kept offline or in a separate account.
- A restore is tested at least every three months and the result is recorded.

## 8. Email and the internet

- The domain publishes SPF, DKIM and DMARC records, and mailboxes filter spam and malware.
- Links and attachments in unexpected messages are checked with the sender by another channel before opening.
- Requests to change bank details or to pay urgently are always confirmed by phone.

## 9. Suppliers

Before we rely on a supplier (hosting, email, payment, freelancer), the security owner checks how they protect our data. Contracts include confidentiality and security terms.

## 10. Logs and monitoring

Login and admin logs are kept for email, hosting and the website, and are looked at regularly.

## 11. Training

Everyone is trained at least once a year on phishing, safe use of devices, and how to report problems. Attendance is recorded.

## 12. Incidents

Suspected incidents are reported to the security owner at once and handled under the incident response plan.
{{#govJo}}
## 13. Work for Jordanian government bodies

These rules apply on top of the above when we handle information of a Jordanian government body. They follow the NCSC controls for entities contracting with ministries and government departments (2023); read that document for the exact wording.

- Government information is kept confidential, is managed under this policy, and is encrypted when stored and when exchanged.
- It is not processed, stored or sent to any other party, inside or outside Jordan, without the government body's approval. Outside Jordan also needs the NCSC's approval.
- We use only the access the government body grants, at the lowest level needed.
- Network and security device logs for this work are kept on servers inside Jordan for at least six months and can be reached by the government body when needed.
- Logs and sensitive government data are not sent outside Jordan except under those controls.
- At the end of the work, devices and media holding government information are handed back, and the information is deleted and destroyed as the government body instructs, with a record of the destruction.
- Any incident is reported to the government body at once.
- A subcontractor is used only if the government contract allows it, gets only what it needs, signs a confidentiality agreement and service levels, carries the same duties, and must report any breach at once.
{{/govJo}}
## Review

This policy is reviewed at least once a year and after any serious incident.
