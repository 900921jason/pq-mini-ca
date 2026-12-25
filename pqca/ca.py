"""A file-backed certificate authority (root or intermediate).

Layout of a CA directory:
    ca.json        metadata (name, algorithm, path length)
    ca.key.pem     CA private key (unencrypted: demo only, see README)
    ca.cert.pem    CA certificate
    chain.pem      CA certificate followed by its issuers, up to the root
    db.json        every certificate this CA issued, with revocation status
    db.lock        held while db.json is being changed
    certs/         issued certificates, one PEM per serial
    crl.pem        latest CRL (after `gen_crl`)
"""
from __future__ import annotations

import contextlib
import datetime as dt
import fcntl
import ipaddress
import json
import re
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

from . import algs

# WebAuthn §8.2.1: id-fido-gen-ce-aaguid
FIDO_AAGUID_OID = ObjectIdentifier("1.3.6.1.4.1.45724.1.1.4")

PROFILES = ("tls-server", "tls-client", "fido-attestation")

_DNS_LABEL = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")

REVOCATION_REASONS = {r.name: r for r in x509.ReasonFlags}


class PolicyError(ValueError):
    """A request was refused because it breaks the CA's issuance policy."""


def _utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def _name(cn: str, org: str | None = None, country: str | None = None,
          ou: str | None = None) -> x509.Name:
    attrs = []
    if country:
        attrs.append(x509.NameAttribute(NameOID.COUNTRY_NAME, country))
    if org:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, org))
    if ou:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou))
    attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, cn))
    return x509.Name(attrs)


def check_dns_name(name: str) -> None:
    """Reject DNS names that are not valid hostnames. A single left-most '*' label is allowed."""
    if not name or len(name) > 253 or name.endswith("."):
        raise PolicyError(f"invalid DNS name: {name!r}")
    labels = name.split(".")
    if len(labels) < 2:
        raise PolicyError(f"DNS name must have at least two labels: {name!r}")
    for i, label in enumerate(labels):
        if label == "*" and i == 0 and len(labels) >= 3:
            continue
        if not _DNS_LABEL.match(label):
            raise PolicyError(f"invalid DNS label {label!r} in {name!r}")


@dataclass
class CAInfo:
    name: str
    alg: str
    path_len: int | None
    is_root: bool


class CertificateAuthority:
    def __init__(self, directory: Path, key, cert: x509.Certificate, chain: list[x509.Certificate],
                 info: CAInfo):
        self.dir = Path(directory)
        self.key = key
        self.cert = cert
        self.chain = chain  # [this CA cert, its issuer, ..., root]
        self.info = info

    # ------------------------------------------------------------------ creation
    @classmethod
    def create_root(cls, directory, cn: str, alg: str, days: int = 3650,
                    path_len: int | None = 1, org: str | None = None) -> "CertificateAuthority":
        key = algs.generate_key(alg)
        name = _name(cn, org=org)
        now = _utcnow()
        builder = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=days))
        )
        builder = cls._ca_extensions(builder, key.public_key(), key.public_key(), path_len, None)
        cert = builder.sign(key, algs.sign_hash_for(key))
        info = CAInfo(cn, alg, path_len, True)
        return cls._save_new(directory, key, cert, [cert], info)

    def create_intermediate(self, directory, cn: str, alg: str, days: int = 1825,
                            path_len: int | None = 0,
                            permitted_dns: list[str] | None = None) -> "CertificateAuthority":
        """Issue a subordinate CA certificate from this CA."""
        self._require_unused(directory)  # before the certificate is signed and recorded
        if self.info.path_len is not None:
            if self.info.path_len < 1:
                raise PolicyError(f"{self.info.name} has pathLen {self.info.path_len}: "
                                  "it may not issue CA certificates")
            if path_len is None or path_len > self.info.path_len - 1:
                raise PolicyError(f"sub-CA pathLen must be <= {self.info.path_len - 1}")
        key = algs.generate_key(alg)
        not_before, not_after = self._validity(days)
        builder = (
            x509.CertificateBuilder()
            .subject_name(_name(cn))
            .issuer_name(self.cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
        )
        name_constraints = None
        if permitted_dns:
            for d in permitted_dns:
                check_dns_name("x." + d.lstrip("."))
            name_constraints = x509.NameConstraints(
                permitted_subtrees=[x509.DNSName(d) for d in permitted_dns],
                excluded_subtrees=None,
            )
        builder = self._ca_extensions(builder, key.public_key(), self.key.public_key(),
                                      path_len, name_constraints)
        cert = builder.sign(self.key, algs.sign_hash_for(self.key))
        self._record(cert, "sub-ca")
        info = CAInfo(cn, alg, path_len, False)
        return type(self)._save_new(directory, key, cert, [cert] + self.chain, info)

    @staticmethod
    def _ca_extensions(builder, subject_pub, issuer_pub, path_len, name_constraints):
        builder = (
            builder.add_extension(x509.BasicConstraints(ca=True, path_length=path_len), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False, content_commitment=False, key_encipherment=False,
                    data_encipherment=False, key_agreement=False, key_cert_sign=True,
                    crl_sign=True, encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(subject_pub), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_pub),
                           critical=False)
        )
        if name_constraints is not None:
            builder = builder.add_extension(name_constraints, critical=True)
        return builder

    @staticmethod
    def _require_unused(directory) -> None:
        if (Path(directory) / "ca.json").exists():
            raise FileExistsError(f"{directory} already contains a CA")

    @classmethod
    def _save_new(cls, directory, key, cert, chain, info: CAInfo) -> "CertificateAuthority":
        cls._require_unused(directory)
        d = Path(directory)
        (d / "certs").mkdir(parents=True, exist_ok=True)
        (d / "ca.key.pem").write_bytes(algs.key_to_pem(key))
        (d / "ca.key.pem").chmod(0o600)
        (d / "ca.cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        (d / "chain.pem").write_bytes(b"".join(c.public_bytes(serialization.Encoding.PEM) for c in chain))
        (d / "ca.json").write_text(json.dumps(info.__dict__, indent=2))
        (d / "db.json").write_text("{}")
        return cls(d, key, cert, chain, info)

    @classmethod
    def load(cls, directory) -> "CertificateAuthority":
        d = Path(directory)
        info = CAInfo(**json.loads((d / "ca.json").read_text()))
        key = algs.load_key_pem((d / "ca.key.pem").read_bytes())
        chain = x509.load_pem_x509_certificates((d / "chain.pem").read_bytes())
        return cls(d, key, chain[0], chain, info)

    # ------------------------------------------------------------------ issuance
    def _validity(self, days: int) -> tuple[dt.datetime, dt.datetime]:
        """Validity window for a new certificate, never outliving the issuing CA."""
        if days <= 0:
            raise PolicyError("validity must be at least one day")
        now = _utcnow()
        not_before = now - dt.timedelta(minutes=5)
        not_after = min(now + dt.timedelta(days=days), self.cert.not_valid_after_utc)
        if not_after <= now:
            raise PolicyError("issuing CA certificate has expired")
        return not_before, not_after

    def issue(self, public_key, profile: str, cn: str, sans: list[str] | None = None,
              days: int = 90, aaguid: bytes | None = None, org: str | None = None,
              country: str | None = None) -> x509.Certificate:
        """Issue an end-entity certificate after checking it against the profile."""
        if profile not in PROFILES:
            raise PolicyError(f"unknown profile {profile!r}")
        sans = list(sans or [])
        alg = algs.alg_name(public_key)
        is_rsa = isinstance(public_key, rsa.RSAPublicKey)
        if is_rsa and public_key.key_size < 2048:
            raise PolicyError("RSA keys must be at least 2048 bits")

        subject = _name(cn, org=org, country=country)
        eku = None
        if profile == "tls-server":
            if not sans:
                raise PolicyError("tls-server certificates need at least one subjectAltName")
            eku = [ExtendedKeyUsageOID.SERVER_AUTH]
        elif profile == "tls-client":
            eku = [ExtendedKeyUsageOID.CLIENT_AUTH]
        elif profile == "fido-attestation":
            # WebAuthn §8.2.1 packed attestation statement certificate requirements.
            if not (org and country):
                raise PolicyError("fido-attestation needs subject O and C")
            subject = _name(cn, org=org, country=country, ou="Authenticator Attestation")
            if aaguid is not None and len(aaguid) != 16:
                raise PolicyError("AAGUID must be 16 bytes")

        san_values = []
        for s in sans:
            try:
                san_values.append(x509.IPAddress(ipaddress.ip_address(s)))
            except ValueError:
                check_dns_name(s)
                san_values.append(x509.DNSName(s.lower()))
        self._check_name_constraints(san_values)

        not_before, not_after = self._validity(days)
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self.cert.subject)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True, content_commitment=False,
                    key_encipherment=is_rsa and profile != "fido-attestation",
                    data_encipherment=False, key_agreement=False, key_cert_sign=False,
                    crl_sign=False, encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()),
                           critical=False)
        )
        if eku:
            builder = builder.add_extension(x509.ExtendedKeyUsage(eku), critical=False)
        if san_values:
            builder = builder.add_extension(x509.SubjectAlternativeName(san_values),
                                            critical=False)
        if aaguid is not None:
            # extnValue is an OCTET STRING wrapping the 16-byte AAGUID OCTET STRING.
            builder = builder.add_extension(
                x509.UnrecognizedExtension(FIDO_AAGUID_OID, b"\x04\x10" + aaguid), critical=False)
        cert = builder.sign(self.key, algs.sign_hash_for(self.key))
        self._record(cert, profile, alg)
        return cert

    def issue_from_csr(self, csr: x509.CertificateSigningRequest, profile: str,
                       days: int = 90, **fields) -> x509.Certificate:
        """Issue from a CSR. Only the key and the requested names are taken from the CSR;
        every other extension is set by the profile, never copied from the request.
        `fields` (org, country, aaguid) come from the operator, as in issue()."""
        if not csr.is_signature_valid:
            raise PolicyError("CSR signature does not verify (proof of possession failed)")
        cns = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if not cns:
            raise PolicyError("CSR has no commonName")
        sans: list[str] = []
        try:
            ext = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            sans = [str(v) for v in ext.get_values_for_type(x509.DNSName)]
            sans += [str(v) for v in ext.get_values_for_type(x509.IPAddress)]
        except x509.ExtensionNotFound:
            pass
        return self.issue(csr.public_key(), profile, cns[0].value, sans=sans, days=days, **fields)

    def _check_name_constraints(self, san_values) -> None:
        """Refuse to issue names that our own CA certificate (or an issuer above it) excludes."""
        for ca_cert in self.chain:
            try:
                nc = ca_cert.extensions.get_extension_for_class(x509.NameConstraints).value
            except x509.ExtensionNotFound:
                continue
            permitted = [p.value.lower() for p in (nc.permitted_subtrees or [])
                         if isinstance(p, x509.DNSName)]
            if not permitted:
                continue
            for v in san_values:
                if isinstance(v, x509.DNSName) and not any(
                        dns_in_subtree(v.value, p) for p in permitted):
                    raise PolicyError(f"{v.value} is outside the name constraints of "
                                      f"{ca_cert.subject.rfc4514_string()}")

    # ------------------------------------------------------------------ database
    def _db(self) -> dict:
        return json.loads((self.dir / "db.json").read_text())

    @contextlib.contextmanager
    def _edit_db(self):
        """Read, change and save db.json while no other process or thread does the same."""
        with open(self.dir / "db.lock", "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)  # released when the file is closed
            db = self._db()
            yield db
            tmp = self.dir / "db.json.tmp"
            tmp.write_text(json.dumps(db, indent=2))
            tmp.replace(self.dir / "db.json")

    def _record(self, cert: x509.Certificate, profile: str, alg: str | None = None) -> None:
        serial = format(cert.serial_number, "x")
        (self.dir / "certs" / f"{serial}.pem").write_bytes(
            cert.public_bytes(serialization.Encoding.PEM))
        with self._edit_db() as db:
            db[serial] = {
                "subject": cert.subject.rfc4514_string(),
                "profile": profile,
                "alg": alg or algs.alg_name(cert.public_key()),
                "not_after": cert.not_valid_after_utc.isoformat(),
                "status": "valid",
            }

    def get_issued(self, serial: int) -> x509.Certificate | None:
        p = self.dir / "certs" / f"{format(serial, 'x')}.pem"
        return x509.load_pem_x509_certificate(p.read_bytes()) if p.exists() else None

    def status(self, serial: int) -> dict | None:
        return self._db().get(format(serial, "x"))

    def revoke(self, serial: int, reason: str = "unspecified") -> None:
        if reason not in REVOCATION_REASONS:
            raise ValueError(f"unknown reason {reason!r}")
        key = format(serial, "x")
        with self._edit_db() as db:
            if key not in db:
                raise KeyError(f"serial {key} was not issued by this CA")
            if db[key]["status"] != "revoked":
                db[key].update(status="revoked", revoked_at=_utcnow().isoformat(), reason=reason)

    def gen_crl(self, hours: int = 24) -> x509.CertificateRevocationList:
        now = _utcnow()
        builder = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(self.cert.subject)
            .last_update(now)
            .next_update(now + dt.timedelta(hours=hours))
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()),
                           critical=False)
            .add_extension(x509.CRLNumber(int(now.timestamp())), critical=False)
        )
        for serial, entry in self._db().items():
            if entry["status"] != "revoked":
                continue
            rc = (
                x509.RevokedCertificateBuilder()
                .serial_number(int(serial, 16))
                .revocation_date(dt.datetime.fromisoformat(entry["revoked_at"]))
            )
            if entry["reason"] != "unspecified":
                rc = rc.add_extension(x509.CRLReason(REVOCATION_REASONS[entry["reason"]]),
                                      critical=False)
            builder = builder.add_revoked_certificate(rc.build())
        crl = builder.sign(self.key, algs.sign_hash_for(self.key))
        (self.dir / "crl.pem").write_bytes(crl.public_bytes(serialization.Encoding.PEM))
        return crl


def dns_in_subtree(name: str, subtree: str) -> bool:
    """RFC 5280 §4.2.1.10 dNSName constraint: name equals subtree or ends with '.' + subtree.
    A subtree that starts with '.' only matches subdomains."""
    name, subtree = name.lower(), subtree.lower()
    if subtree.startswith("."):
        return name.endswith(subtree)
    return name == subtree or name.endswith("." + subtree)
