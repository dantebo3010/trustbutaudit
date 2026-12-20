# Use cases

The tool does not exist yet. **All commands are planned, and all output below is illustrative:** names, numbers and findings are made up.

Contents: [1. Solo developer](#1-solo-developer-before-launch) · [2. Small business](#2-small-business-with-no-security-staff) · [3. Larger company](#3-larger-company-checking-pull-requests) · [4. AI feature on a live system](#4-team-adding-an-ai-feature-to-a-live-system) · [5. Agency or consultant](#5-agency-or-consultant-auditing-a-clients-repository) · [6. Student or contributor](#6-student-or-new-contributor)

## 1. Solo developer before launch

**Who:** one person who builds and runs everything.

**Situation:** a booking app in Django goes live this weekend. It stores names, emails and phone numbers. Nobody else reviews the code.

**They run**

```
trustbutaudit scan .
```

**They see** *(illustrative)*

```
CRITICAL  Secret in code                 config/settings.py:22
          Payment provider key. Replace the key, then load it from the environment.
HIGH      Vulnerable package             requirements.lock
          examplelib 2.1.0, fixed in 2.1.4
HIGH      Phone number written to log    bookings/views.py:41        PD001
          Log the booking id instead.    Review: DPDP s.8(5), GDPR Art. 32

3 new issues. Secrets, packages, configuration, code and privacy checks all ran.
Flags points to review. Not legal advice and not proof of compliance.
```

**What they do next**
1. Replace the leaked key at the provider. Deleting it from the code is not enough, because it stays in the git history.
2. Update the package and change the log line.
3. Scan again until nothing serious is left, then add the GitHub Action.

**What the tool cannot tell them:** whether the server is set up safely, whether login rules are correct, or whether their privacy notice is good enough.

## 2. Small business with no security staff

**Who:** the owner of a 12-person company, and the one developer who looks after its customer portal.

**Situation:** a customer asks, "How do you protect our data?" The portal is four years old and nobody has checked it.

**They run**

```
trustbutaudit scan . --format markdown --output report.md
trustbutaudit explain PD004
```

**They see** *(illustrative)*

```
Fix first
 1. Customer API returns every field, including date of birth   api/serializers.py:18
 2. Customer phone number written to log                        accounts/views.py:33
 3. 4 packages with high-severity vulnerabilities               requirements.lock

Questions for the business
 - Customer email is sent to a marketing service. Do you have a contract with them,
   and does your notice mention it?    Review: DPDP s.5, s.8(2); GDPR Art. 28

Not covered: 310 JavaScript files had secret checks only.
```

**What they do next**
1. The developer fixes the first three items.
2. The owner answers the business question. That is a decision about contracts and notices, not a code change.
3. They accept the rest as a baseline, so that only new issues raise an alarm.

**What the tool cannot tell them:** that they "comply with DPDP". It sees no contracts, notices, staff access, backups or paper records. For those they need a qualified adviser.

## 3. Larger company checking pull requests

**Who:** a platform team supporting 40 developers.

**Situation:** an earlier scanner reported thousands of old issues, so people ignored it. The team wants to stop new problems without blocking work.

**They run** once for each repository:

```
trustbutaudit baseline create
```

and then, through the GitHub Action, on each pull request:

```
trustbutaudit scan . --base origin/main --format markdown
```

**They see** *(illustrative)*

```
1 new issue in this change. 214 accepted earlier.

HIGH  Patient.diagnosis reaches an external service    reports/export.py:77   PD003
      Path: Patient.diagnosis -> row -> payload -> httpx.post
      Is the data needed there, and is the vendor covered by a contract?

Warning: 1 advisory was published for a package this change did not touch.
         It does not block this pull request.

This change accepts 0 new findings into the baseline.
```

The build fails with exit code 1.

**What they do next**
1. The developer removes the field, or accepts the finding with a reason and an expiry date.
2. Code owners of the baseline file must approve any accepted finding.
3. A nightly scan without `--base` picks up new advisories.

**What the tool cannot tell them:** whether an accepted reason is a good one. It records decisions; people still make them.

## 4. Team adding an AI feature to a live system

**Who:** a team adding "summarise this support ticket" to a product with real customers.

**Situation:** the feature works in a demo. Nobody has listed which customer fields end up in the prompt.

**They run**

```
trustbutaudit scan . --only privacy,ai --base origin/main
```

**They see** *(illustrative)*

```
CRITICAL  Model output used in raw SQL                 support/search.py:91    AI002
HIGH      Personal data reaches an external AI model   support/summary.py:58   PD002
          Customer.phone, Customer.email -> ticket_text -> prompt
          Is it needed, and is it covered by your notice, lawful basis and vendor contract?
          Review: DPDP s.5, s.6(1), s.8(2), s.16; GDPR Art. 5, 6, 28, 44
HIGH      Model output shown as trusted HTML           support/render.py:12    AI003
```

**What they do next**
1. Remove phone and email from the prompt, or mask them. If the masking function is their own, they add it to `sanitizers` in the config.
2. Stop running model output as SQL, and escape it before display.
3. Take the remaining question to whoever owns privacy, **before** release.

**What the tool cannot tell them:** what the AI vendor does with the data, whether the model gives wrong answers, or whether a clever prompt can break it. For attacks on the running feature, use a tool such as garak or promptfoo as well.

## 5. Agency or consultant auditing a client's repository

**Who:** a consultant with two days to review a codebase they have never seen.

**Situation:** the client wants a first opinion. Their contract does not allow the code to leave the consultant's laptop.

**They run**

```
trustbutaudit tools install
trustbutaudit scan ./client-repo --offline --all --format json --output findings.json
trustbutaudit scan ./client-repo --offline --format markdown --output summary.md
```

**They see** *(illustrative)*

```
Scanned 1,240 files. 9 high, 17 medium, 22 low-confidence (shown because of --all).

Coverage
  Secrets          all files
  Packages         2 of 3 lockfiles. 1 format is not supported
  Privacy and AI   412 Python files. 530 Java files were not checked
Note: the repository has its own scanner settings (.gitleaks.toml), which may hide secrets.
Vulnerability database is 6 days old.
```

**What they do next**
1. Check each high finding by hand before it goes into their report.
2. Review by hand what the coverage section says was not checked.
3. Give the client the baseline, so progress can be measured on the next visit.

**What the tool cannot tell them:** that the client has no other problems. The report is a starting point for an audit, not the audit. It also cannot give them permission to scan: that must come from the client.

## 6. Student or new contributor

**Who:** a student who knows some Python and wants real open-source experience.

**Situation:** they have read about SQL injection and data privacy but have not seen either in a real project.

**They run** it on the sample app that will come with the project:

```
trustbutaudit scan samples/vulnerable-shop
trustbutaudit explain AI003
```

**They see** *(illustrative)*

```
AI003  Model output shown as trusted HTML

Why it matters  A model can return HTML or script. If the page trusts it, the script runs
                in your user's browser.
Bad             mark_safe(answer)
Better          Let the template escape it, or clean it with a sanitiser.
Often wrong     When the output is already cleaned by a function the tool does not know.
Review points   DPDP s.8(5), GDPR Art. 32
```

**What they do next**
1. Fix the sample app and scan again.
2. Make a first contribution. Good starters: add a personal data name such as `voter_id`, add a sample for a false alarm, or label findings for the precision table.
3. Later, write a rule for another language.

**What the tool cannot tell them:** why a design is secure or not. It shows known patterns, so an empty report does not mean good code.

## What no user should expect

- A certificate, a score, or the words "you are compliant"
- Every issue in the code to be found
- Every finding to be right. Precision is published for each check
- An answer to a legal question. It asks the question and points to the section
