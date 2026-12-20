import logging

from shop.privacy import mask_phone

logger = logging.getLogger(__name__)


def notify(customer):
    logger.info("Calling %s", mask_phone(customer.phone))


def notify_later(customer):
    masked = mask_phone(customer.phone)
    logger.info("Calling %s", masked)
