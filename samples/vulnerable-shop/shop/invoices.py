"""Builds a plain-text invoice with an outside program."""

import subprocess


def render_invoice(order):
    command = "make-invoice --order " + str(order.id) + " --name " + order.invoice_name
    return subprocess.run(command, shell=True, check=True, capture_output=True).stdout
