"""Differential test: our validator vs `openssl verify` (OpenSSL 3.x) on every scenario.

Usage: python -m bench.differential [--openssl PATH] [--out results/differential.md]
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

from cryptography.hazmat.primitives.serialization import Encoding

from pqca import validate
from tests.scenarios import build

PEM = Encoding.PEM

# OpenSSL X509_V_ERR_* codes (numbers from OpenSSL 3.x x509_vfy.h) mapped onto our categories.
# OpenSSL reports both "issuer is not a CA" and "issuer keyUsage lacks keyCertSign" as
# X509_V_ERR_INVALID_CA (79) while building the chain, so those two count as one category.
OPENSSL_CATEGORY = {
    2: "no_path", 20: "no_path", 21: "no_path",
    7: "bad_signature",
    9: "not_yet_valid", 10: "expired",
    79: "not_ca", 32: "key_usage", 25: "path_length", 34: "critical_extension",
    47: "name_constraints", 48: "name_constraints",
    26: "purpose", 62: "hostname", 23: "revoked",
    3: "crl_missing", 8: "crl_missing", 11: "crl_missing", 12: "crl_missing",
}

CONFIGS = {
    "P-256": dict(alg="p256"),
    "RSA-3072": dict(alg="rsa3072"),
    "ML-DSA-44": dict(alg="mldsa44"),
    "ML-DSA-65": dict(alg="mldsa65"),
    "ML-DSA-87": dict(alg="mldsa87"),
    "mixed (ML-DSA-87 root, P-256 CA, RSA leaf)": dict(alg="mldsa87", int_alg="p256",
                                                      leaf_alg="rsa3072"),
}


def openssl_verify(openssl: str, sc, d: Path) -> tuple[bool, int | None, str]:
    def write(fname, items):
        p = d / fname
        p.write_bytes(b"".join(x.public_bytes(PEM) for x in items))
        return str(p)
    cmd = [openssl, "verify", "-CAfile", write("anchors.pem", sc.anchors)]
    if sc.intermediates:
        cmd += ["-untrusted", write("untrusted.pem", sc.intermediates)]
    if sc.purpose:
        cmd += ["-purpose", "sslserver" if sc.purpose == "server" else "sslclient"]
    if sc.hostname:
        cmd += ["-verify_hostname", sc.hostname]
    if sc.require_revocation:
        cmd += ["-crl_check_all"]
        for i, c in enumerate(sc.crls):
            cmd += ["-CRLfile", write(f"crl{i}.pem", [c])]
    cmd.append(write("leaf.pem", [sc.leaf]))
    p = subprocess.run(cmd, capture_output=True, text=True)
    out = p.stdout + p.stderr
    m = re.search(r"error (\d+) at", out)
    return p.returncode == 0, int(m.group(1)) if m else None, out.strip().splitlines()[-1]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--openssl", default="/opt/homebrew/opt/openssl@3/bin/openssl")
    ap.add_argument("--out", default="results/differential.md")
    a = ap.parse_args(argv)
    version = subprocess.run([a.openssl, "version"], capture_output=True, text=True).stdout.strip()

    rows, stats, disagreements = [], Counter(), []
    for label, cfg in CONFIGS.items():
        for sc in build(**cfg):
            ours = validate.validate(sc.leaf, sc.intermediates, sc.anchors, purpose=sc.purpose,
                                     hostname=sc.hostname, crls=sc.crls,
                                     require_revocation=sc.require_revocation)
            with tempfile.TemporaryDirectory() as t:
                ok, code, line = openssl_verify(a.openssl, sc, Path(t))
            ossl_cat = None if ok else OPENSSL_CATEGORY.get(code, f"openssl:{code}")
            expected_ok = ours.error == sc.expect
            verdict_agree = ours.ok == ok
            ours_cat = "not_ca" if ours.error == "key_usage" else ours.error
            reason_agree = verdict_agree and (ours.ok or ours_cat == ossl_cat)
            stats["total"] += 1
            stats["expected"] += expected_ok
            stats["verdict"] += verdict_agree
            stats["reason"] += reason_agree
            rows.append((label, sc.name, sc.expect or "OK", ours.error or "OK",
                         "OK" if ok else f"{code} ({ossl_cat})", verdict_agree, reason_agree))
            if not (expected_ok and reason_agree):
                disagreements.append((label, sc.name, ours.error, ours.detail, line))

    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    lines = [f"# Differential test: pqca validator vs {version}", "",
             f"- scenarios: {stats['total']}",
             f"- our validator returned the expected result: {stats['expected']}/{stats['total']}",
             f"- same accept/reject verdict as OpenSSL: {stats['verdict']}/{stats['total']}",
             f"- same verdict and same reason category: {stats['reason']}/{stats['total']}", "",
             "| hierarchy | scenario | expected | pqca | openssl | verdict | reason |",
             "|---|---|---|---|---|---|---|"]
    for r in rows:
        lines.append("| " + " | ".join(str(x) if not isinstance(x, bool) else ("✔" if x else "✘")
                                        for x in r) + " |")
    if disagreements:
        lines += ["", "## Disagreements / unexpected results", ""]
        for d in disagreements:
            lines.append(f"- **{d[0]} / {d[1]}**: pqca={d[2]} ({d[3]}); openssl: `{d[4]}`")
    out.write_text("\n".join(lines) + "\n")
    print("\n".join(lines[:7]))
    for d in disagreements:
        print("DIFF:", d)
    return 0 if stats["expected"] == stats["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
