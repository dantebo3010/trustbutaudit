from conftest import make_finding

from trustbutaudit.findings import (
    CONFIDENCE_ORDER,
    SEVERITY_ORDER,
    Finding,
)


def test_finding_round_trips_through_dict():
    f = make_finding()
    d = f.to_dict()
    assert d["schema_version"] == 1
    assert Finding.from_dict(d) == f


def test_dict_field_order_and_nested_shapes():
    d = make_finding().to_dict()
    assert list(d)[:4] == ["schema_version", "id", "check_version", "fingerprint"]
    assert d["location"] == {"path": "support/views.py", "line": 58, "end_line": 58}
    assert d["trace"] == [{"path": "support/views.py", "line": 51, "note": "Customer.phone"}]
    assert d["status"] == "new"
    assert "package" not in d


def test_dependency_fields_round_trip():
    f = make_finding()
    f.package = "django"
    f.installed_version = "3.0"
    f.fixed_version = "3.2"
    f.advisory = "CVE-2021-1"
    d = f.to_dict()
    assert d["advisory"] == "CVE-2021-1"
    assert Finding.from_dict(d) == f


def test_orders():
    assert SEVERITY_ORDER["critical"] > SEVERITY_ORDER["high"] > SEVERITY_ORDER["low"]
    assert CONFIDENCE_ORDER["high"] > CONFIDENCE_ORDER["medium"] > CONFIDENCE_ORDER["low"]


def test_aliases_round_trip_and_are_omitted_when_empty():
    f = make_finding()
    assert "aliases" not in f.to_dict()
    f.aliases = ["v1:b"]
    d = f.to_dict()
    assert d["aliases"] == ["v1:b"]
    assert Finding.from_dict(d) == f
