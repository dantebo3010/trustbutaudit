# Contributing

Thank you for helping. This page says what every contribution needs and how to
run the tests.

## Sign your commits (DCO)

Every commit needs a `Signed-off-by` line. Add it with:

```
git commit -s
```

By signing off you confirm the [Developer Certificate of Origin](https://developercertificate.org/):
you have the right to submit the work under the project's licence,
[Apache-2.0](LICENSE). There is no separate contributor agreement. CI checks
every commit in a pull request and fails if one has no sign-off.

## Say whether AI helped

Every pull request says whether AI helped write it, and how. For example:
"AI helped write the tests; I reviewed and ran them." AI-assisted work is
welcome. You are responsible for it like any other change: read it, test it,
and make sure you have the right to submit it.

## What you may not copy

- **No rules from Semgrep's registry** (or copies of it, such as
  `opengrep-rules` or `trailofbits/semgrep-rules`). Their licences do not suit
  this project. A rule you add must be your own work.
- **No code copied from the projects listed in section 6 of the
  [design](docs/design.md).** We take ideas from them, not code.
- **No real personal data, and no code, files or data from an employer.**
  Samples are made up: use made-up names, phone numbers like
  `+91-90000-00000` and email addresses at `example.com`. A fake secret must
  look clearly fake and carry a comment saying it is fake test data.

## Set up

You need Python 3.11 or later and git.

```
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
```

## Run the checks

Unit tests need no network and no scanners:

```
pytest -q
ruff check .
ruff format src tests samples
mypy src
```

Integration tests run the real pinned scanners on `samples/`. Install the
scanners first (this downloads Gitleaks and Trivy and checks their SHA-256);
Trivy downloads its vulnerability database on the first scan:

```
trustbutaudit tools install
pytest -m integration -q
```

Integration tests skip themselves when a scanner is not installed.

`test_big_repo_speed` (marked `slow`) times a scan of a larger project. Point
it at a checkout to run it:

```
TRUSTBUTAUDIT_SPEED_REPO=/path/to/django-oscar pytest -m slow -q
```

## Adding a check or a sample

- A check comes with bad and good samples under `samples/checks/<ID>/`. Mark
  each line that must be found with `# expect: <ID>`.
- If you change what the sample shops plant, update
  `samples/vulnerable-shop/PLANTED.md`; the end-to-end test reads it.
- User-facing text is plain English: short sentences, no jargon. It never
  claims compliance, never says code "violates" a law, and gives no
  percentage score.
