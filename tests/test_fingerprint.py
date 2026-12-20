import inspect

from trustbutaudit.fingerprint import (
    code_fingerprint,
    config_fingerprint,
    dependency_fingerprint,
    secret_fingerprint,
)


def test_code_fingerprint_ignores_whitespace_and_line_numbers():
    a = code_fingerprint("PD001", "app/views.py", "show", "logger.info( c.phone )", 0)
    b = code_fingerprint("PD001", "app/views.py", "show", "logger.info(c.phone)", 0)
    assert a == b and a.startswith("v1:")


def test_code_fingerprint_changes_with_occurrence():
    assert code_fingerprint("PD001", "a.py", "f", "x", 0) != code_fingerprint(
        "PD001", "a.py", "f", "x", 1
    )


def test_secret_fingerprint_takes_no_secret():
    params = list(inspect.signature(secret_fingerprint).parameters)
    assert params == ["check_id", "path", "occurrence"]


def test_joins_with_nul():
    import hashlib

    h = hashlib.sha256(b"a\x00b\x00c").hexdigest()
    assert dependency_fingerprint("a", "b", "c") == "v1:" + h
    assert config_fingerprint("a", "b", "c") == "v1:" + h
    assert secret_fingerprint("a", "b", 2) == "v1:" + hashlib.sha256(b"a\x00b\x002").hexdigest()
