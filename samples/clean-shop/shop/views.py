"""Order views for the made-up shop."""

import logging

from django.http import HttpResponse, JsonResponse

from shop.invoices import render_invoice
from shop.models import Order

logger = logging.getLogger(__name__)


def place_order(request, order_id):
    order = Order.objects.get(pk=order_id)
    logger.info("Order %s placed", order.id)
    return JsonResponse({"order": order.id})


def invoice_pdf(request, order_id):
    # The invoice is built in Python, so no shell ever sees the customer's text.
    order = Order.objects.get(pk=order_id)
    return HttpResponse(render_invoice(order), content_type="text/plain")
