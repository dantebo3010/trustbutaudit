"""Known limit: the detector does not follow data into another function.

The phone number below does reach a log call, inside `write_log`. The
detector checks one function at a time, so it reports nothing here. This file
pins that documented limit; if the detector learns to follow calls, move this
case to bad/.
"""

import logging

logger = logging.getLogger(__name__)


def write_log(value):
    logger.info("Value %s", value)


def notify(customer):
    write_log(customer.phone)
