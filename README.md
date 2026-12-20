# trustbutaudit

**Status: design stage. There is no working tool here yet.** This repository holds the design and use cases. Commands and output shown in these files are planned, not real.

## What it will be

A command line tool, with a GitHub Action, that checks a code repository while it is being built or changed. It looks for:

- secrets left in code
- packages with known vulnerabilities
- insecure code and configuration
- personal data reaching logs, outside services or AI models
- risky use of AI model output
- AI agents given dangerous tools without a human approval step
- untrusted content, such as web pages, emails or uploads, placed into prompts

It runs trusted open-source scanners, adds its own privacy and AI checks, and gives one report. Each privacy finding points to the parts of India's DPDP Act and the EU's GDPR that a person should review.

```
trustbutaudit scan .
```

## Who it helps

| You are | It helps you |
|---|---|
| A solo developer | Catch serious mistakes before launch |
| A small business without security staff | Get a short list of what to fix first |
| A larger company | Stop new issues in pull requests without fixing the whole backlog first |
| A team adding AI to a live system | See what personal data the new feature sends to a model |
| An agency or consultant | Give a client a repeatable first review |
| A student or new contributor | Learn from real findings, and add checks |

Each case is worked through in [docs/use-cases.md](docs/use-cases.md).

## Principles

- **Your code stays with you.** No upload, no account, no telemetry.
- **Only new issues fail the build**, so a live system can start using it today.
- **Nothing is hidden.** If a check did not run, the report says so.
- **Measured, not claimed.** The precision of each check is published.

## Limits

- It reads code. It does not test a running system.
- It gives no compliance score.
- In version 1, code, privacy and AI checks cover Python. Other languages get secret, dependency and configuration checks.
- The legal mapping has not been reviewed by a lawyer.

## Notice

This tool flags risks for a person to review. **It is not legal advice, and it does not certify compliance** with the DPDP Act, the GDPR or any other law.

## Documents

- [Use cases](docs/use-cases.md)
- [Design](docs/design.md), including lessons from earlier projects

## Licence

[Apache-2.0](LICENSE). This includes the rule and legal mapping files we write.

Contributions need a sign-off under the [Developer Certificate of Origin](https://developercertificate.org/): use `git commit -s`.

The scanners the tool will run (Gitleaks, Trivy, Opengrep, Bandit) are separate programs under their own licences. See [section 7 of the design](docs/design.md).
