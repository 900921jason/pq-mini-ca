"""Command line: python -m pqca <command> ...

  init-root      DIR --cn NAME --alg ALG
  init-sub       DIR --parent PARENT_DIR --cn NAME --alg ALG [--permit-dns example.com]
  issue          CA_DIR --profile P --cn NAME [--san host]... --alg ALG --out PREFIX
                 (fido-attestation also needs --org O --country C, and takes --aaguid)
  sign-csr       CA_DIR --csr FILE --profile P --out CERT
  revoke         CA_DIR SERIAL_HEX [--reason R]
  gen-crl        CA_DIR
  verify         CERT --anchor ROOT [--untrusted CHAIN] [--purpose server] [--host H] [--crl F]...
  ocsp-serve     CA_DIR [--port 8888]
  ocsp-check     CERT --issuer CERT --url URL
"""
from __future__ import annotations

import argparse
import sys
import uuid
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from . import algs, ocsp, validate
from .ca import PROFILES, REVOCATION_REASONS, CertificateAuthority, PolicyError

PEM = serialization.Encoding.PEM


def _load_certs(path) -> list[x509.Certificate]:
    return x509.load_pem_x509_certificates(Path(path).read_bytes())


def aaguid(text: str) -> bytes:
    return uuid.UUID(text).bytes


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="pqca", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init-root")
    s.add_argument("dir"); s.add_argument("--cn", required=True)
    s.add_argument("--alg", choices=algs.ALGORITHMS, default="mldsa65")
    s.add_argument("--days", type=int, default=3650); s.add_argument("--path-len", type=int, default=1)

    s = sub.add_parser("init-sub")
    s.add_argument("dir"); s.add_argument("--parent", required=True); s.add_argument("--cn", required=True)
    s.add_argument("--alg", choices=algs.ALGORITHMS, default="mldsa65")
    s.add_argument("--days", type=int, default=1825); s.add_argument("--path-len", type=int, default=0)
    s.add_argument("--permit-dns", action="append")

    s = sub.add_parser("issue")
    s.add_argument("ca"); s.add_argument("--profile", choices=PROFILES, required=True)
    s.add_argument("--cn", required=True); s.add_argument("--san", action="append")
    s.add_argument("--alg", choices=algs.ALGORITHMS, default="mldsa65")
    s.add_argument("--days", type=int, default=90); s.add_argument("--out", required=True)

    s = sub.add_parser("sign-csr")
    s.add_argument("ca"); s.add_argument("--csr", required=True)
    s.add_argument("--profile", choices=PROFILES, required=True)
    s.add_argument("--days", type=int, default=90); s.add_argument("--out", required=True)

    for s in (sub.choices["issue"], sub.choices["sign-csr"]):
        s.add_argument("--org"); s.add_argument("--country"); s.add_argument("--aaguid", type=aaguid)

    s = sub.add_parser("revoke")
    s.add_argument("ca"); s.add_argument("serial")
    s.add_argument("--reason", choices=sorted(REVOCATION_REASONS), default="unspecified")

    s = sub.add_parser("gen-crl"); s.add_argument("ca"); s.add_argument("--hours", type=int, default=24)

    s = sub.add_parser("verify")
    s.add_argument("cert"); s.add_argument("--anchor", action="append", required=True)
    s.add_argument("--untrusted"); s.add_argument("--purpose", choices=sorted(validate.PURPOSES))
    s.add_argument("--host"); s.add_argument("--crl", action="append")
    s.add_argument("--require-revocation", action="store_true")

    s = sub.add_parser("ocsp-serve"); s.add_argument("ca")
    s.add_argument("--host", default="127.0.0.1"); s.add_argument("--port", type=int, default=8888)

    s = sub.add_parser("ocsp-check")
    s.add_argument("cert"); s.add_argument("--issuer", required=True); s.add_argument("--url", required=True)

    a = p.parse_args(argv)
    try:
        return _run(a)
    except (PolicyError, ocsp.OCSPError, FileExistsError, KeyError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


def _run(a) -> int:
    if a.cmd == "init-root":
        ca = CertificateAuthority.create_root(a.dir, a.cn, a.alg, a.days, a.path_len)
        print(f"root CA {a.cn} ({a.alg}) created in {ca.dir}")
    elif a.cmd == "init-sub":
        parent = CertificateAuthority.load(a.parent)
        ca = parent.create_intermediate(a.dir, a.cn, a.alg, a.days, a.path_len, a.permit_dns)
        print(f"intermediate CA {a.cn} ({a.alg}) created in {ca.dir}")
    elif a.cmd == "issue":
        ca = CertificateAuthority.load(a.ca)
        key = algs.generate_key(a.alg)
        cert = ca.issue(key.public_key(), a.profile, a.cn, sans=a.san, days=a.days,
                        org=a.org, country=a.country, aaguid=a.aaguid)
        Path(a.out + ".key.pem").write_bytes(algs.key_to_pem(key))
        Path(a.out + ".key.pem").chmod(0o600)
        Path(a.out + ".cert.pem").write_bytes(cert.public_bytes(PEM))
        Path(a.out + ".chain.pem").write_bytes(
            cert.public_bytes(PEM) + b"".join(c.public_bytes(PEM) for c in ca.chain[:-1]))
        print(f"issued serial {cert.serial_number:x} -> {a.out}.cert.pem")
    elif a.cmd == "sign-csr":
        ca = CertificateAuthority.load(a.ca)
        csr = x509.load_pem_x509_csr(Path(a.csr).read_bytes())
        cert = ca.issue_from_csr(csr, a.profile, a.days,
                                 org=a.org, country=a.country, aaguid=a.aaguid)
        Path(a.out).write_bytes(cert.public_bytes(PEM))
        print(f"issued serial {cert.serial_number:x} -> {a.out}")
    elif a.cmd == "revoke":
        CertificateAuthority.load(a.ca).revoke(int(a.serial, 16), a.reason)
        print(f"revoked {a.serial}")
    elif a.cmd == "gen-crl":
        crl = CertificateAuthority.load(a.ca).gen_crl(a.hours)
        print(f"CRL with {len(list(crl))} entries -> {a.ca}/crl.pem")
    elif a.cmd == "verify":
        leaf = _load_certs(a.cert)[0]
        anchors = [c for f in a.anchor for c in _load_certs(f)]
        pool = _load_certs(a.untrusted) if a.untrusted else []
        crls = [x509.load_pem_x509_crl(Path(f).read_bytes()) for f in (a.crl or [])]
        r = validate.validate(leaf, pool, anchors, purpose=a.purpose, hostname=a.host, crls=crls,
                              require_revocation=a.require_revocation)
        if r.ok:
            print("OK: " + " -> ".join(c.subject.rfc4514_string() for c in r.chain))
            return 0
        print(f"FAIL [{r.error}] {r.detail}")
        return 1
    elif a.cmd == "ocsp-serve":
        ca = CertificateAuthority.load(a.ca)
        srv = ocsp.serve(ca, a.host, a.port)
        print(f"OCSP responder for {ca.info.name} on http://{a.host}:{a.port}/", flush=True)
        srv.serve_forever()
    elif a.cmd == "ocsp-check":
        status = ocsp.check(_load_certs(a.cert)[0], _load_certs(a.issuer)[0], a.url)
        print(status)
        return 0 if status == "good" else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
