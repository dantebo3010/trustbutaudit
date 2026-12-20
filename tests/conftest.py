from trustbutaudit.findings import Finding, Location, TraceStep


def make_finding() -> Finding:
    return Finding(
        id="PD001",
        check_version=1,
        fingerprint="v1:9f2c",
        title="Phone number written to application log",
        category="privacy",
        severity="high",
        confidence="medium",
        location=Location("support/views.py", 58, 58),
        trace=[TraceStep("support/views.py", 51, "Customer.phone")],
        data_categories=["contact"],
        message="Customer.phone reaches logger.info().",
        fix="Log the customer id, or mask the number.",
        sources=["opengrep:PD001"],
        review_points=["dpdp.s8_5", "gdpr.art32"],
    )
