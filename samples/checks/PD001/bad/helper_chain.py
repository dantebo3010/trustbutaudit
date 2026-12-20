import json
import logging

log = logging.getLogger(__name__)


def record(customer):
    raw = customer.phone
    digits = raw.strip()
    msg = "Phone: " + digits
    log.warning(msg)  # expect: PD001


def summary(customer):
    parts = ["Contact"]
    text = "Email is {}".format(customer.email)
    parts.append(text)
    line = "Mail: %s" % text
    line += "."
    log.info(line)  # expect: PD001
    log.info("Done", extra={"contact": text})  # expect: PD001


def in_branch(customer, verbose):
    note = "none"
    if verbose:
        note = customer.email
    log.error(note)  # expect: PD001


def builders(customer):
    record = {"email": customer.email}
    log.info(json.dumps(record))  # expect: PD001
    log.info(", ".join([customer.phone, "x"]))  # expect: PD001
    log.info("%s", *[customer.phone])  # expect: PD001
    shown = repr(customer.email).lower()
    log.info(shown)  # expect: PD001
