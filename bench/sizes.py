"""Certificate size and signing/verification cost per algorithm.

For each algorithm A, builds a 3-level hierarchy where every level uses A and measures:
public key, signature and certificate sizes (DER), the bytes a TLS server sends for its
chain (leaf + issuing CA), an empty CRL and an OCSP response, plus median timings.
Usage: python -m bench.sizes [--n 50] [--out results/sizes.md]
"""
from __future__ import annotations

import argparse
import platform
import statistics
import tempfile
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import ocsp as xocsp

from pqca import algs, ocsp
from pqca.ca import CertificateAuthority

DER = serialization.Encoding.DER
LABEL = {"rsa3072": "RSA-3072", "p256": "ECDSA P-256", "mldsa44": "ML-DSA-44",
         "mldsa65": "ML-DSA-65", "mldsa87": "ML-DSA-87"}


def median_ms(fn, n):
    ts = []
    for _ in range(n):
        t = time.perf_counter()
        fn()
        ts.append((time.perf_counter() - t) * 1000)
    return statistics.median(ts)


def measure(alg, n, tmp):
    root = CertificateAuthority.create_root(Path(tmp) / f"{alg}-root", "Root", alg)
    sub = root.create_intermediate(Path(tmp) / f"{alg}-sub", "Issuing CA", alg)
    key = algs.generate_key(alg)
    leaf = sub.issue(key.public_key(), "tls-server", "www", sans=["www.example.test"])
    pub = leaf.public_key().public_bytes(DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    req = xocsp.OCSPRequestBuilder().add_certificate(leaf, sub.cert, hashes.SHA256()).build()
    resp = ocsp.build_response(sub, req.public_bytes(DER))
    return {
        "spki": len(pub),
        "sig": len(leaf.signature),
        "leaf": len(leaf.public_bytes(DER)),
        "chain": len(leaf.public_bytes(DER)) + len(sub.cert.public_bytes(DER)),
        "crl": len(sub.gen_crl().public_bytes(DER)),
        "ocsp": len(resp),
        "keygen": median_ms(lambda: algs.generate_key(alg), max(5, n // 5) if alg == "rsa3072" else n),
        "issue": median_ms(lambda: sub.issue(key.public_key(), "tls-server", "www",
                                             sans=["www.example.test"]), n),
        "verify": median_ms(lambda: leaf.verify_directly_issued_by(sub.cert), n),
    }


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=50)
    ap.add_argument("--out", default="results/sizes.md")
    a = ap.parse_args(argv)
    rows = {}
    with tempfile.TemporaryDirectory() as tmp:
        for alg in algs.ALGORITHMS:
            rows[alg] = measure(alg, a.n, tmp)
    p256 = rows["p256"]
    lines = [
        "# Certificate sizes and costs per algorithm", "",
        f"Machine: {platform.machine()} / {platform.system()} {platform.release()}, "
        f"Python {platform.python_version()}. Timings are medians of {a.n} runs "
        "(RSA key generation: fewer) and include Python overhead; 'issue' is the whole "
        "pqca issuance (build, sign, write PEM and database).", "",
        "| algorithm | public key (SPKI) | signature | leaf cert | TLS chain (leaf+CA) | "
        "chain vs P-256 | empty CRL | OCSP response | keygen ms | issue ms | verify ms |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for alg, r in rows.items():
        lines.append(f"| {LABEL[alg]} | {r['spki']:,} B | {r['sig']:,} B | {r['leaf']:,} B | "
                     f"{r['chain']:,} B | {r['chain'] / p256['chain']:.1f}x | {r['crl']:,} B | "
                     f"{r['ocsp']:,} B | {r['keygen']:.2f} | {r['issue']:.2f} | {r['verify']:.3f} |")
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
