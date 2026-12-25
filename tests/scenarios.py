"""Generate good and deliberately broken certificate chains for differential testing.

The CA in pqca refuses to issue most of these, so they are built here directly with
cryptography's CertificateBuilder (a 'forge' that bypasses issuance policy).
Every scenario says what our validator must answer (an error code, or None for OK).
"""
from __future__ import annotations

import datetime as dt
import ipaddress
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

from pqca import algs

NOW = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
DAY = dt.timedelta(days=1)


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _general_name(n):
    return n if isinstance(n, x509.GeneralName) else x509.DNSName(n)


def forge(subject, pub, issuer_name, issuer_key, *, ca=None, path_len=None, ku="auto",
          eku=None, sans=None, nc=None, nb=NOW - DAY, na=NOW + 30 * DAY,
          crit_unknown=False, skid=True, akid_key=None, include_bc=True):
    b = (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(issuer_name)
         .public_key(pub).serial_number(x509.random_serial_number())
         .not_valid_before(nb).not_valid_after(na))
    if include_bc and ca is not None:
        b = b.add_extension(x509.BasicConstraints(ca=ca, path_length=path_len if ca else None),
                            critical=True)
    if ku == "auto":
        ku = "ca" if ca else "leaf"
    if ku is not None:
        b = b.add_extension(x509.KeyUsage(
            digital_signature=(ku == "leaf"), content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=(ku == "ca"),
            crl_sign=(ku == "ca"), encipher_only=False, decipher_only=False), critical=True)
    if eku:
        b = b.add_extension(x509.ExtendedKeyUsage(eku), critical=False)
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName([_general_name(s) for s in sans]),
                            critical=False)
    if nc:
        permitted, excluded = nc
        b = b.add_extension(x509.NameConstraints(
            permitted_subtrees=[_general_name(d) for d in permitted] or None,
            excluded_subtrees=[_general_name(d) for d in excluded] or None), critical=True)
    if crit_unknown:
        b = b.add_extension(x509.UnrecognizedExtension(
            ObjectIdentifier("1.3.6.1.4.1.99999.1"), b"\x05\x00"), critical=True)
    if skid:
        b = b.add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
    b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
        (akid_key or issuer_key).public_key()), critical=False)
    return b.sign(issuer_key, algs.sign_hash_for(issuer_key))


def tamper(cert: x509.Certificate) -> x509.Certificate:
    """Flip one bit in the last byte of the signature."""
    from cryptography.hazmat.primitives.serialization import Encoding
    der = bytearray(cert.public_bytes(Encoding.DER))
    der[-1] ^= 0x01
    return x509.load_der_x509_certificate(bytes(der))


def crl(issuer_name, key, revoked=(), last=NOW - DAY, nxt=NOW + DAY):
    b = (x509.CertificateRevocationListBuilder().issuer_name(issuer_name)
         .last_update(last).next_update(nxt)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),
                        critical=False)
         .add_extension(x509.CRLNumber(1), critical=False))
    for serial in revoked:
        b = b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(serial)
                                      .revocation_date(NOW - DAY).build())
    return b.sign(key, algs.sign_hash_for(key))


@dataclass
class Scenario:
    name: str
    leaf: x509.Certificate
    intermediates: list
    anchors: list
    expect: str | None            # our validator's expected error code
    purpose: str | None = "server"
    hostname: str | None = "www.example.test"
    crls: list = field(default_factory=list)
    require_revocation: bool = False


SERVER = [ExtendedKeyUsageOID.SERVER_AUTH]
CLIENT = [ExtendedKeyUsageOID.CLIENT_AUTH]
HOST = ["www.example.test"]


def build(alg: str, leaf_alg: str | None = None, int_alg: str | None = None) -> list[Scenario]:
    """All scenarios with the CA hierarchy using `alg` (leaf/intermediate may differ)."""
    leaf_alg = leaf_alg or alg
    int_alg = int_alg or alg
    rk, ik, lk = algs.generate_key(alg), algs.generate_key(int_alg), algs.generate_key(leaf_alg)
    R, I = name("Root"), name("Issuing CA")
    root = forge("Root", rk.public_key(), R, rk, ca=True, path_len=1)
    inter = forge("Issuing CA", ik.public_key(), R, rk, ca=True, path_len=0)

    def leaf(**kw):
        kw.setdefault("eku", SERVER)
        kw.setdefault("sans", HOST)
        return forge("leaf", lk.public_key(), I, ik, ca=False, **kw)

    def inter_with(**kw):
        kw.setdefault("ca", True)
        kw.setdefault("path_len", 0)
        return forge("Issuing CA", ik.public_key(), R, rk, **kw)

    S = []
    good = leaf()
    S.append(Scenario("good chain", good, [inter], [root], None))
    S.append(Scenario("leaf expired", leaf(nb=NOW - 60 * DAY, na=NOW - DAY), [inter], [root], "expired"))
    S.append(Scenario("leaf not yet valid", leaf(nb=NOW + DAY, na=NOW + 9 * DAY), [inter], [root],
                      "not_yet_valid"))
    S.append(Scenario("intermediate expired", good, [inter_with(nb=NOW - 60 * DAY, na=NOW - DAY)],
                      [root], "expired"))
    old_root = forge("Root", rk.public_key(), R, rk, ca=True, path_len=1, nb=NOW - 60 * DAY,
                     na=NOW - DAY)
    S.append(Scenario("root expired", good, [inter], [old_root], "expired"))
    S.append(Scenario("intermediate cA=FALSE", good, [inter_with(ca=False, ku="ca")], [root],
                      "not_ca"))
    S.append(Scenario("intermediate without basicConstraints",
                      good, [inter_with(include_bc=False)], [root], "not_ca"))
    S.append(Scenario("intermediate keyUsage lacks keyCertSign", good, [inter_with(ku="leaf")],
                      [root], "key_usage"))
    # pathLen: root pathLen=0 but a second intermediate sits below the first.
    i2k = algs.generate_key(int_alg)
    root0 = forge("Root", rk.public_key(), R, rk, ca=True, path_len=0)
    i1 = forge("Issuing CA", ik.public_key(), R, rk, ca=True, path_len=None)
    i2 = forge("Sub CA", i2k.public_key(), I, ik, ca=True, path_len=None)
    deep = forge("leaf", lk.public_key(), name("Sub CA"), i2k, ca=False, eku=SERVER, sans=HOST)
    S.append(Scenario("pathLen exceeded", deep, [i1, i2], [root0], "path_length"))
    root2 = forge("Root", rk.public_key(), R, rk, ca=True, path_len=2)
    S.append(Scenario("pathLen respected (2 levels allowed)", deep, [i1, i2], [root2], None))
    S.append(Scenario("unknown critical extension", leaf(crit_unknown=True), [inter], [root],
                      "critical_extension"))
    S.append(Scenario("leaf EKU clientAuth used as server", leaf(eku=CLIENT), [inter], [root],
                      "purpose"))
    S.append(Scenario("intermediate EKU forbids serverAuth", good, [inter_with(eku=CLIENT)], [root],
                      "purpose"))
    nc_int = inter_with(nc=(["example.test"], []))
    S.append(Scenario("name constraints permit", good, [nc_int], [root], None))
    S.append(Scenario("name constraints violated", leaf(sans=["www.evil.test"]), [nc_int], [root],
                      "name_constraints", hostname="www.evil.test"))
    S.append(Scenario("name constraints excluded",
                      leaf(), [inter_with(nc=([], ["www.example.test"]))], [root],
                      "name_constraints"))
    ip_net = x509.IPAddress(ipaddress.ip_network("10.0.0.0/8"))
    S.append(Scenario("name constraints violated by an IP address",
                      leaf(sans=HOST + [x509.IPAddress(ipaddress.ip_address("8.8.8.8"))]),
                      [inter_with(nc=([ip_net], []))], [root], "name_constraints"))
    S.append(Scenario("hostname mismatch", good, [inter], [root], "hostname",
                      hostname="mail.example.test"))
    wild = leaf(sans=["*.example.test"])
    S.append(Scenario("wildcard matches one label", wild, [inter], [root], None,
                      hostname="a.example.test"))
    S.append(Scenario("wildcard does not match two labels", wild, [inter], [root], "hostname",
                      hostname="a.b.example.test"))
    S.append(Scenario("wildcard does not match bare domain", wild, [inter], [root], "hostname",
                      hostname="example.test"))
    S.append(Scenario("tampered leaf signature", tamper(good), [inter], [root], "bad_signature"))
    other = algs.generate_key(int_alg)
    imposter = forge("leaf", lk.public_key(), I, other, ca=False, eku=SERVER, sans=HOST,
                     akid_key=ik)
    S.append(Scenario("signed by impostor with same issuer name", imposter, [inter], [root],
                      "bad_signature"))
    S.append(Scenario("revoked leaf (CRL)", good, [inter], [root], "revoked",
                      crls=[crl(I, ik, [good.serial_number]), crl(R, rk)], require_revocation=True))
    S.append(Scenario("revoked intermediate (CRL)", good, [inter], [root], "revoked",
                      crls=[crl(I, ik), crl(R, rk, [inter.serial_number])], require_revocation=True))
    S.append(Scenario("not revoked (CRLs present)", good, [inter], [root], None,
                      crls=[crl(I, ik), crl(R, rk)], require_revocation=True))
    S.append(Scenario("CRL required but missing", good, [inter], [root], "crl_missing",
                      crls=[crl(R, rk)], require_revocation=True))
    S.append(Scenario("CRL signed by wrong key", good, [inter], [root], "crl_missing",
                      crls=[crl(I, other, [good.serial_number]), crl(R, rk)],
                      require_revocation=True))
    S.append(Scenario("CRL expired", good, [inter], [root], "crl_missing",
                      crls=[crl(I, ik, last=NOW - 9 * DAY, nxt=NOW - DAY), crl(R, rk)],
                      require_revocation=True))
    S.append(Scenario("revoked in the newer of two valid CRLs", good, [inter], [root], "revoked",
                      crls=[crl(I, ik, last=NOW - 2 * DAY), crl(I, ik, [good.serial_number]),
                            crl(R, rk)], require_revocation=True))
    ok_ = algs.generate_key(alg)
    S.append(Scenario("untrusted root", good, [inter],
                      [forge("Root", ok_.public_key(), R, ok_, ca=True)], "no_path"))
    S.append(Scenario("missing intermediate", good, [], [root], "no_path"))
    return S
