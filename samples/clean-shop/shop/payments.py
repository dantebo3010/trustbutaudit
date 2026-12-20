"""Talks to a made-up payment gateway."""

import json
import os
import urllib.request

GATEWAY_URL = "https://payments.example.com/v1/charges"


def charge(order):
    payment_api_key = os.environ["PAYMENT_API_KEY"]
    body = json.dumps({"order": order.id, "amount": str(order.total)}).encode()
    request = urllib.request.Request(
        GATEWAY_URL,
        data=body,
        headers={"Authorization": f"Bearer {payment_api_key}"},
    )
    return request
