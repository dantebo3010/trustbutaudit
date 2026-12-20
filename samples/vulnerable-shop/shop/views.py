"""Order views for the made-up shop."""

import logging

from django.http import HttpResponse, JsonResponse

from shop.invoices import render_invoice
from shop.models import Order

logger = logging.getLogger(__name__)


def place_order(request, order_id):
    order = Order.objects.get(pk=order_id)
    customer = order.customer
    logger.info("Order %s placed by %s", order.id, customer.phone)
    return JsonResponse({"order": order.id})


def invoice_pdf(request, order_id):
    order = Order.objects.get(pk=order_id)
    return HttpResponse(render_invoice(order), content_type="text/plain")
