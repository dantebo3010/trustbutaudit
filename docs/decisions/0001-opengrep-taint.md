Task 8 path: fallback

# Decision 0001: Can Opengrep follow personal data into log calls?

Date: 2026-12-20. Status: decided. Throwaway test; no code from it ships.

## Short answer

Opengrep 2.2.0 works as a tool. It follows data across functions and files, and it is fast.
But the gate fails on usefulness. The rule found almost nothing real on two public Django projects.
So Task 8 uses the fallback in design §8: a Python `ast` detector that tracks data inside one function.
The README must say that flows across functions are not followed.

## What was tried

- Opengrep 2.2.0, `opengrep_linux_x86`, downloaded from the official GitHub release.
- SHA-256: `c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74`.
  It matches the digest GitHub publishes for the release file.
- The release signature (`.sig`) checked out against the public key in the release certificate (`.cert`) with `openssl`.
  `cosign` is not installed, so the certificate chain back to Sigstore was not checked.
  Certificate identity: the `opengrep/opengrep` `rolling-release.yml` workflow on `main`.
- `opengrep --version` printed `2.2.0`.
- A made-up Django-style app with a `Customer` model (`phone`, `email`) and the flows below.
- A taint rule: source is `$X.phone` / `$X.email` on a `Customer`; sink is `logger.$LEVEL(...)` and `print(...)`; sanitizer is `mask_phone(...)`.
- Two public Django projects, with the source widened to the field names `phone`, `email`, `mobile`, `address`.

## Planted cases

| Case | Flow | Plain scan | `--taint-intrafile` | `--enable-interfile` |
|---|---|---|---|---|
| a | `c.phone` straight into `logger.info` in one function | found | found | found |
| b | `c.email` passed to a helper in the same file that logs it | missed | found | found |
| c | `c.phone` passed to a function in another module | missed | missed | found |
| masked | `logger.info(mask_phone(c.phone))` | not found | not found | not found |

Two things to know:

- Cases (b) and (c) are found only with a flag. Task 8 would have to start Opengrep with `--enable-interfile`.
- The masked flow is not found, but the sanitizer is not proven. With the sanitizer removed from the rule, the masked flow is still not found. Opengrep does not carry taint through my `mask_phone` body (string slicing). A plain pass-through helper does carry taint. So "masked is not found" is true, but not because of the sanitizer.
- Extra planted flows: `str(c.phone)` and an f-string with `c.email` were both found.

## Real projects

| Project | Commit | Licence | Python lines (all / scanned) |
|---|---|---|---|
| django-helpdesk https://github.com/django-helpdesk/django-helpdesk | `75f4fc57128d579267c541344dab137ccfb72a24` | BSD-3-Clause | 35,643 / 17,169 (no tests) |
| django-oscar https://github.com/django-oscar/django-oscar | `4890ee2a01465c6a4cf0b69302081606b1ee9eac` | BSD-3-Clause | 78,053 / 45,599 (no tests) |

Neither project reaches the size targets exactly. helpdesk is under 20k only without tests. oscar is 78k with tests, not 100k. A larger clone (saleor) timed out, so I did not use it.

Runs used `--enable-interfile -j 4`, on a warm cache, one run at a time.

| Run | Files | Wall time | Peak memory | Findings |
|---|---|---|---|---|
| helpdesk, exact field names, no tests/migrations | 69 | 0.62 s | 237 MB | 0 |
| oscar, exact field names, no tests/migrations | 331 | 0.65 s | 233 MB | 0 |
| helpdesk, names containing the word, no tests/migrations | 69 | 0.64 s | 248 MB | 13 |
| oscar, names containing the word, no tests/migrations | 331 | 0.75 s | 238 MB | 0 |
| oscar, same rule, everything incl. tests (841 files, 78k lines) | 841 | 0.95 s | 247 MB | 0 |

Source reads of the exact field names do exist: 25 in helpdesk and 32 in oscar. None of them reached a log call.

## Labels

13 findings, all in helpdesk (the only project with any). Details in `0001-labels.csv`.

| Label | Count |
|---|---|
| useful | 0 |
| right but not useful | 1 |
| wrong | 12 |

- The one "right" finding prints the support mailbox address under a debug flag. That is a business address, not a person.
- Twelve are wrong. Nine are one mail directory setting that spread through a loop. Three are mail folder or type settings. All matched only because the field name contains "email".
- Share useful or right-but-not-useful: 1 of 13, about 8%. The gate needs 50%.

A miss on record: `src/oscar/apps/communication/utils.py:133` logs `recipient_email` ("Sending email to %s"). That is a real personal-data log. The rule did not report it, because the value arrives as a parameter, not as a field access. A field-name source cannot see it.

## Gate

| Criterion | Needed | Measured | Result |
|---|---|---|---|
| Planted (a) and (b) found | yes | yes, with `--taint-intrafile` or `--enable-interfile` | pass |
| Masked flow not found | yes | not found (sanitizer not proven, see above) | pass |
| Larger project time | under 120 s | 0.95 s | pass |
| Larger project memory | under 2 GB | 247 MB | pass |
| Labelled findings useful or right-but-not-useful | at least 50% | 1 of 13 (about 8%); the exact-name rule gave 0 findings | **fail** |

The gate needs all rows to hold. It fails on the last row.

## Decision

Task 8 path: fallback. Use a Python `ast` detector that tracks personal data inside one function.

Reasons:

- The field-name rule is too narrow: it found nothing and missed a real log.
- The wider rule is too noisy: 12 of 13 findings were wrong.
- Real projects mostly name the value by a variable, not a field, so the tool needs a smarter personal data index (design §8), not just field names.
- The `ast` fallback is simpler to ship, has no extra download, and its limits are easy to state.

What the README must say: flows across functions and files are not followed.

Worth a later look, not part of Task 8: Opengrep mechanics were good (fast, small, cross-file worked). If the personal data index later gives precise names, an Opengrep rule could be retried as an extra.

## Limits of this test

- Only two projects, one of which gave no findings. Eight percent comes from 13 findings in one project.
- Rule tuning was minimal. A tighter rule might do better. I did not tune to pass the gate.
- Linux x86 only.
