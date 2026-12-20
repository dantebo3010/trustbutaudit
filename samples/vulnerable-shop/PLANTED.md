# Planted issues

This made-up shop has these issues on purpose, so the tests can check that
`trustbutaudit scan` finds each one. `samples/clean-shop` is the same shop
with every issue fixed. Every name, key and value here is fake.

The end-to-end test reads the table below. Each row must be found with this
check id in this file.

| Check id | File | What is planted |
|---|---|---|
| SECRET | shop/payments.py | A fake API key written in the code (Gitleaks rule generic-api-key) |
| CVE-2022-29217 | requirements.txt | PyJWT 1.7.1, an old version with a known advisory |
| DS-0002 | Dockerfile | The container runs as root: there is no `USER` line |
| BANDIT-B602 | shop/invoices.py | `subprocess.run` with `shell=True` and the customer's text in the command |
| PD001 | shop/views.py | The customer's phone number written to the application log |
| PD002 | shop/assistant.py | The customer's email sent to an AI model in a prompt |

Other findings may appear too (for example newer PyJWT advisories, or
Bandit's low note about importing `subprocess`). The test only requires the
rows above.
