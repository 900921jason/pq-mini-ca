"""Certification path validation: a subset of RFC 5280 §6, written to be read.

What is checked, for every path candidate from the leaf to a trust anchor:
  * each signature, with the issuer's public key (RSA, ECDSA, ML-DSA)
  * validity period of every certificate, the anchor included
  * every issuer is a CA (basicConstraints cA=TRUE) and, if keyUsage is present,
    has keyCertSign
  * pathLenConstraint
  * no unrecognised critical extension
  * dNSName name constraints (permitted and excluded subtrees)
  * extended key usage of the leaf, and of CA certificates if they carry one
  * the hostname against subjectAltName (no commonName fallback)
  * revocation via CRLs, when CRLs are supplied or revocation checking is required

Not implemented (and refused rather than silently ignored when critical): certificate
policies, policy mappings/constraints, inhibitAnyPolicy. Non-DNS name constraints are not
implemented either and are always refused.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID

from .ca import dns_in_subtree

MAX_DEPTH = 8
MAX_STEPS = 100  # issuers tried per validation: n CAs with the same name can be chained in n! ways
_DER = Encoding.DER

HANDLED_EXTENSIONS = {
    ExtensionOID.BASIC_CONSTRAINTS,
    ExtensionOID.KEY_USAGE,
    ExtensionOID.EXTENDED_KEY_USAGE,
    ExtensionOID.SUBJECT_ALTERNATIVE_NAME,
    ExtensionOID.NAME_CONSTRAINTS,
    ExtensionOID.SUBJECT_KEY_IDENTIFIER,
    ExtensionOID.AUTHORITY_KEY_IDENTIFIER,
}

PURPOSES = {
    "server": ExtendedKeyUsageOID.SERVER_AUTH,
    "client": ExtendedKeyUsageOID.CLIENT_AUTH,
}


@dataclass
class Result:
    ok: bool
    error: str | None = None          # short machine-readable code, see ERRORS
    detail: str = ""
    chain: list[x509.Certificate] = field(default_factory=list)

    def __bool__(self) -> bool:
        return self.ok


ERRORS = (
    "no_path",                 # no issuer found / no route to a trust anchor
    "bad_signature",
    "expired",
    "not_yet_valid",
    "not_ca",
    "key_usage",
    "path_length",
    "critical_extension",
    "name_constraints",
    "purpose",
    "hostname",
    "revoked",
    "crl_missing",
)


def _ext(cert: x509.Certificate, cls):
    try:
        return cert.extensions.get_extension_for_class(cls).value
    except x509.ExtensionNotFound:
        return None


def _keyid_matches(child: x509.Certificate, parent: x509.Certificate) -> bool:
    """If the child names its issuer's key and the parent publishes its key id, they must agree."""
    aki = _ext(child, x509.AuthorityKeyIdentifier)
    ski = _ext(parent, x509.SubjectKeyIdentifier)
    if aki is None or aki.key_identifier is None or ski is None:
        return True
    return aki.key_identifier == ski.digest


def _is_self_issued(cert: x509.Certificate) -> bool:
    return cert.subject == cert.issuer


def _candidate_paths(leaf, pool, anchors):
    """Yield every chain [leaf, ..., anchor] reachable through the pool (depth-first)."""
    anchor_set = {a.public_bytes(_DER) for a in anchors}

    steps = iter(range(MAX_STEPS))

    def is_anchor(c):
        return c.public_bytes(_DER) in anchor_set

    def walk(path):
        cur = path[-1]
        if is_anchor(cur):
            yield list(path)
            return
        if len(path) >= MAX_DEPTH:
            return
        seen = {c.public_bytes(_DER) for c in path}
        # Prefer anchors, then intermediates.
        for cand in list(anchors) + list(pool):
            if cand.public_bytes(_DER) in seen:
                continue
            if cand.subject != cur.issuer or not _keyid_matches(cur, cand):
                continue
            if next(steps, None) is None:
                return
            path.append(cand)
            yield from walk(path)
            path.pop()

    yield from walk([leaf])


def validate(leaf: x509.Certificate,
             intermediates: list[x509.Certificate] | None = None,
             anchors: list[x509.Certificate] | None = None,
             *,
             at: dt.datetime | None = None,
             purpose: str | None = None,
             hostname: str | None = None,
             crls: list[x509.CertificateRevocationList] | None = None,
             require_revocation: bool = False) -> Result:
    """Validate leaf up to one of the trust anchors. Returns the first path that passes, or the
    failure of the first path tried when none does."""
    if not anchors:
        return Result(False, "no_path", "no trust anchors supplied")
    at = at or dt.datetime.now(dt.timezone.utc)
    first_failure = None
    for path in _candidate_paths(leaf, intermediates or [], anchors):
        res = _validate_path(path, at, purpose, hostname, crls or [], require_revocation)
        if res.ok:
            return res
        if first_failure is None:
            first_failure = res
    if first_failure is not None:
        return first_failure
    return Result(False, "no_path", f"no issuer found for {leaf.issuer.rfc4514_string()}")


def _validate_path(path, at, purpose, hostname, crls, require_revocation) -> Result:
    n = len(path)

    def fail(code, detail):
        return Result(False, code, detail, path)

    # 1. Signatures (the anchor is trusted as configured, its self-signature is not checked).
    for child, parent in zip(path, path[1:]):
        try:
            child.verify_directly_issued_by(parent)
        except (InvalidSignature, ValueError, TypeError) as e:
            return fail("bad_signature", f"{child.subject.rfc4514_string()}: {e or 'invalid'}")

    # 2. Validity of every certificate, the anchor included (as OpenSSL does).
    for c in path:
        if at < c.not_valid_before_utc:
            return fail("not_yet_valid", c.subject.rfc4514_string())
        if at > c.not_valid_after_utc:
            return fail("expired", c.subject.rfc4514_string())

    # 3. Critical extensions we do not understand.
    for c in path:
        for e in c.extensions:
            if e.critical and e.oid not in HANDLED_EXTENSIONS:
                return fail("critical_extension",
                            f"{c.subject.rfc4514_string()}: {e.oid.dotted_string}")

    # 4. Issuers must be CAs allowed to sign certificates; path length.
    for i in range(1, n):
        ca = path[i]
        bc = _ext(ca, x509.BasicConstraints)
        if bc is None or not bc.ca:
            return fail("not_ca", ca.subject.rfc4514_string())
        ku = _ext(ca, x509.KeyUsage)
        if ku is not None and not ku.key_cert_sign:
            return fail("key_usage", f"{ca.subject.rfc4514_string()} lacks keyCertSign")
        if bc.path_length is not None:
            # Non-self-issued intermediates strictly between this CA and the leaf.
            below = sum(1 for c in path[1:i] if not _is_self_issued(c))
            if below > bc.path_length:
                return fail("path_length",
                            f"{ca.subject.rfc4514_string()} pathLen={bc.path_length}, "
                            f"{below} CA(s) below it")

    # 5. Name constraints from each CA apply to every certificate below it.
    for i in range(1, n):
        nc = _ext(path[i], x509.NameConstraints)
        if nc is None:
            continue
        if not all(isinstance(s, x509.DNSName)
                   for s in (nc.permitted_subtrees or []) + (nc.excluded_subtrees or [])):
            return fail("name_constraints",
                        f"{path[i].subject.rfc4514_string()}: only dNSName constraints are supported")
        permitted = [s.value for s in nc.permitted_subtrees or []]
        excluded = [s.value for s in nc.excluded_subtrees or []]
        for c in path[:i]:
            if _is_self_issued(c) and c is not path[0]:
                continue
            san = _ext(c, x509.SubjectAlternativeName)
            names = san.get_values_for_type(x509.DNSName) if san else []
            for name in names:
                if permitted and not any(dns_in_subtree(name, p) for p in permitted):
                    return fail("name_constraints", f"{name} not within {permitted}")
                if any(dns_in_subtree(name, e) for e in excluded):
                    return fail("name_constraints", f"{name} is excluded by {excluded}")

    # 6. Purpose: leaf EKU must include it; CA EKUs, when present, must allow it too.
    if purpose is not None:
        want = PURPOSES[purpose]
        for c in path[:-1] if n > 1 else path:
            eku = _ext(c, x509.ExtendedKeyUsage)
            if eku is not None and want not in eku and \
                    ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE not in eku:
                return fail("purpose", f"{c.subject.rfc4514_string()} EKU does not allow {purpose}")
        ku = _ext(path[0], x509.KeyUsage)
        if ku is not None and not (ku.digital_signature or ku.key_encipherment):
            return fail("purpose", "leaf keyUsage allows neither digitalSignature nor "
                                   "keyEncipherment")

    # 7. Hostname.
    if hostname is not None and not hostname_matches(path[0], hostname):
        return fail("hostname", f"{hostname} not in subjectAltName")

    # 8. Revocation (every certificate except the anchor).
    if crls or require_revocation:
        for child, parent in zip(path, path[1:]):
            crl = _find_crl(crls, child, parent, at)
            if crl is None:
                if require_revocation:
                    return fail("crl_missing", f"no valid CRL from {parent.subject.rfc4514_string()}")
                continue
            if crl.get_revoked_certificate_by_serial_number(child.serial_number) is not None:
                return fail("revoked", f"{child.subject.rfc4514_string()} "
                                       f"serial {child.serial_number:x}")

    return Result(True, None, "", path)


def _find_crl(crls, child, issuer, at):
    """The newest valid CRL. An older one may still be valid but miss a later revocation."""
    newest = None
    for crl in crls:
        if crl.issuer != child.issuer:
            continue
        if not crl.is_signature_valid(issuer.public_key()):
            continue
        if at < crl.last_update_utc:
            continue
        if crl.next_update_utc is not None and at > crl.next_update_utc:
            continue
        if newest is None or crl.last_update_utc > newest.last_update_utc:
            newest = crl
    return newest


def hostname_matches(cert: x509.Certificate, hostname: str) -> bool:
    """RFC 6125 style: exact match, or a wildcard that is the whole left-most label and
    covers exactly one label. IP addresses only match iPAddress entries."""
    san = _ext(cert, x509.SubjectAlternativeName)
    if san is None:
        return False
    try:
        ip = ipaddress.ip_address(hostname)
        return ip in san.get_values_for_type(x509.IPAddress)
    except ValueError:
        pass
    host = hostname.lower().rstrip(".")
    for pattern in san.get_values_for_type(x509.DNSName):
        pattern = pattern.lower()
        if pattern == host:
            return True
        if pattern.startswith("*."):
            suffix = pattern[1:]  # ".example.com"
            head, dot, rest = host.partition(".")
            if dot and head and "." + rest == suffix:
                return True
    return False
