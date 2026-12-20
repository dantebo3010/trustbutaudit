"""Stable fingerprints. Line numbers are never used; a secret value is never an input."""

import hashlib


def _fp(*parts: str) -> str:
    return "v1:" + hashlib.sha256("\x00".join(parts).encode("utf-8")).hexdigest()


def code_fingerprint(
    check_id: str, path: str, function: str, line_text: str, occurrence: int
) -> str:
    return _fp(check_id, path, function, "".join(line_text.split()), str(occurrence))


def secret_fingerprint(check_id: str, path: str, occurrence: int) -> str:
    return _fp(check_id, path, str(occurrence))


def dependency_fingerprint(advisory: str, package: str, lockfile: str) -> str:
    return _fp(advisory, package, lockfile)


def config_fingerprint(check_id: str, path: str, resource: str) -> str:
    return _fp(check_id, path, resource)
