"""Results of calls that only took personal data as input are not personal data."""

import logging

from shop.models import Customer
from shop.sms import send_sms

logger = logging.getLogger(__name__)


def lookup_then_log_id(c):
    cust = Customer.objects.get(email=c.email)
    logger.info("found %s", cust.id)


def send_result(c):
    ok = send_sms(c.phone)
    logger.info("sent ok=%s", ok)


def count_matches(c):
    logger.info("count %d", Customer.objects.filter(email=c.email).count())


def hashed(c):
    logger.info("key %s", hash(c.email))
