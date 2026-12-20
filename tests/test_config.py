from pathlib import Path

import pytest

from trustbutaudit.config import ALL_SCANNERS, Config, ConfigError, load_config


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "config.yml"
    path.write_text(text, encoding="utf-8")
    return path


def test_missing_file_gives_defaults(tmp_path: Path) -> None:
    cfg = load_config(tmp_path / "nope.yml")
    assert cfg == Config()
    assert cfg.fail_on == "high"
    assert cfg.required_scanners == ["gitleaks", "trivy", "bandit", "privacy"]
    assert list(ALL_SCANNERS) == cfg.required_scanners


def test_empty_file_gives_defaults(tmp_path: Path) -> None:
    assert load_config(write(tmp_path, "")) == Config()


def test_full_example_loads(tmp_path: Path) -> None:
    cfg = load_config(
        write(
            tmp_path,
            """
fail_on: medium
exclude: ["vendor/**"]
required_scanners: [gitleaks, bandit]
sanitizers: [mask_phone]
personal_data:
  add: {Customer.loyalty_ref: contact}
  ignore: [Product.email_template]
laws: [dpdp, gdpr]
""",
        )
    )
    assert cfg.fail_on == "medium"
    assert cfg.exclude == ["vendor/**"]
    assert cfg.required_scanners == ["gitleaks", "bandit"]
    assert cfg.sanitizers == ["mask_phone"]
    assert cfg.personal_data_add == {"Customer.loyalty_ref": "contact"}
    assert cfg.personal_data_ignore == ["Product.email_template"]
    assert cfg.laws == ["dpdp", "gdpr"]


def test_unknown_key_is_named(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="fail_onn"):
        load_config(write(tmp_path, "fail_onn: high\n"))


def test_unknown_personal_data_key_is_named(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="remove"):
        load_config(write(tmp_path, "personal_data:\n  remove: [A.b]\n"))


def test_unknown_scanner_is_an_error(tmp_path: Path) -> None:
    # opengrep was replaced by the built-in privacy detector (decision 0001).
    with pytest.raises(ConfigError, match="opengrep"):
        load_config(write(tmp_path, "required_scanners: [gitleaks, opengrep]\n"))


def test_empty_required_scanners_is_allowed(tmp_path: Path) -> None:
    assert load_config(write(tmp_path, "required_scanners: []\n")).required_scanners == []


def test_personal_data_category_must_be_known(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="hobby"):
        load_config(write(tmp_path, "personal_data:\n  add: {User.fav: hobby}\n"))
    for category in (
        "contact",
        "identity",
        "government_id",
        "financial",
        "health",
        "location",
        "child",
    ):
        text = f"personal_data:\n  add: {{User.x: {category}}}\n"
        assert load_config(write(tmp_path, text)).personal_data_add == {"User.x": category}


def test_only_dpdp_and_gdpr_laws(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="ccpa"):
        load_config(write(tmp_path, "laws: [dpdp, ccpa]\n"))


@pytest.mark.parametrize(
    "text",
    [
        "fail_on: severe\n",
        "exclude: vendor\n",
        "sanitizers: [1, 2]\n",
        "personal_data: [a]\n",
        "personal_data:\n  ignore: Product.x\n",
        "- just a list\n",
        "fail_on: [high\n",
    ],
)
def test_bad_values_are_config_errors(tmp_path: Path, text: str) -> None:
    with pytest.raises(ConfigError):
        load_config(write(tmp_path, text))


def test_fail_on_none_is_allowed(tmp_path: Path) -> None:
    assert load_config(write(tmp_path, "fail_on: none\n")).fail_on == "none"
