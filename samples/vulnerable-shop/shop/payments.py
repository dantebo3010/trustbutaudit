"""Talks to a made-up payment gateway."""

import json
import urllib.request

# FAKE test data planted for trustbutaudit's secret check. Not a real key.
payment_api_key = "x7Qm2RkV9pTz4WcYb6NdJh3LsFa8GuE5"

GATEWAY_URL = "https://payments.example.com/v1/charges"


def charge(order):
    body = json.dumps({"order": order.id, "amount": str(order.total)}).encode()
    request = urllib.request.Request(
        GATEWAY_URL,
        data=body,
        headers={"Authorization": f"Bearer {payment_api_key}"},
    )
    return request
