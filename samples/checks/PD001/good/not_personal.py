import logging

logger = logging.getLogger(__name__)


def send(customer):
    # email_template only looks personal; the index blocks it.
    logger.info("Template %s", customer.email_template)


def by_id(customer):
    logger.info("Customer %s updated", customer.id)


def reassigned(customer):
    value = customer.phone
    value = "hidden"
    logger.info(value)


def checked(customer):
    logger.info("Has phone: %s", customer.phone is not None)
