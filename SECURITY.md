# Security policy

trustbutaudit is a security tool, so bugs that hide findings matter as much as bugs that leak data.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private reporting:
**Security → Report a vulnerability** on this repository
(https://github.com/sudheerprince/trustbutaudit/security/advisories/new).

Examples of what to report:

- A way for a scanned repository to hide findings or switch a scanner off.
- A secret value, or text from a flagged line, reaching a report, a log or `baseline.json`.
- A way to make `tools install` run a download that does not match `toolchain.lock`.

You will get a reply within 7 days. Fixes are released as a new version and credited to you unless you ask otherwise.

## Supported versions

Only the latest release gets fixes before 1.0.
