import logging

import structlog

logger = logging.getLogger(__name__)


def notify(customer):
    logger.info("Calling %s", customer.phone)  # expect: PD001


def welcome(customer):
    print(f"Welcome {customer.email}")  # expect: PD001


def module_logger(customer):
    logging.warning("Bounced: " + customer.email)  # expect: PD001


def bound(customer):
    structlog.get_logger().bind(user="x").error("failed", phone=customer.phone)  # expect: PD001


class Service:
    def handle(self, customer):
        self.logger.debug("Customer %s", str(customer.phone))  # expect: PD001
