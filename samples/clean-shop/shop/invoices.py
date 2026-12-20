"""Builds a plain-text invoice."""


def render_invoice(order):
    return f"Invoice for order {order.id}\nName: {order.invoice_name}\nTotal: {order.total}\n"
