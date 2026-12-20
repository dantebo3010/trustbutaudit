# Third-party software

trustbutaudit runs other scanners and reads their output. Each one stays a
separate program under its own licence. We start it as its own process; we do
not copy its code into ours, link to it or change it.

Gitleaks and Trivy are not bundled in our package. `trustbutaudit tools install`
downloads them from their own GitHub releases to your machine, and checks each
download against the SHA-256 pinned in `src/trustbutaudit/toolchain.lock`
before it is unpacked or run. Bandit is installed from PyPI as a Python
dependency and also runs as a separate process.

| Tool | Version | Licence | Source | How it is used |
|---|---|---|---|---|
| Gitleaks | 8.30.1 | MIT | https://github.com/gitleaks/gitleaks | Separate program, downloaded by `tools install`. Finds secrets |
| Trivy | 0.77.0 | Apache-2.0 | https://github.com/aquasecurity/trivy | Separate program, downloaded by `tools install`. Finds vulnerable packages and risky configuration |
| Bandit | 1.9.4 | Apache-2.0 | https://github.com/PyCQA/bandit | Python dependency, run as a separate process. Finds insecure Python code |
| Opengrep | 2.2.0 | LGPL-2.1 | https://github.com/opengrep/opengrep | Pinned in `toolchain.lock`, but not downloaded or run yet ([decision 0001](docs/decisions/0001-opengrep-taint.md)) |
| PyYAML | 6 or later | MIT | https://github.com/yaml/pyyaml | Python dependency. Reads `.trustbutaudit/config.yml` |

Trivy downloads its own vulnerability database when it runs. That database
comes from the Trivy project and is used under its terms.

If these scanners are ever bundled, for example in a Docker image, each
licence's distribution terms must be met first, including LGPL-2.1 for
Opengrep (design section 7).

We do not use Semgrep's rule registry. Its licence allows use "only for your
own internal business purposes", which does not suit this tool. Every rule we
ship is our own work.
