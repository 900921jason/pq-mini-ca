# pq-mini-ca

A small X.509 certificate authority with post-quantum signatures (ML-DSA, FIPS 204), an
RFC 5280 path validator written to be read, CRLs and an OCSP responder — checked
differentially against OpenSSL 3.6 and used in a real TLS 1.3 handshake.

## Results

| | |
|---|---|
| Differential test vs `openssl verify` (OpenSSL 3.6.3) | **192 / 192** scenarios same verdict *and* same failure category (32 good/broken chains × 6 algorithm hierarchies) — [results/differential.md](results/differential.md) |
| Unit tests | 90 passing (`pytest`) |
| Interop | OpenSSL's `openssl ocsp` client verifies responses signed by pqca with ML-DSA-65; `openssl s_server`/`s_client` complete TLS 1.3 with an ML-DSA-44 leaf, X25519MLKEM768 key exchange and a stapled OCSP response — [results/tls_demo.txt](results/tls_demo.txt) |
| Size cost | An ML-DSA-65 TLS chain (leaf + issuing CA) is **11,095 B, 13.1×** ECDSA P-256 (844 B) — [results/sizes.md](results/sizes.md) |

### Certificate sizes (DER) and costs

| algorithm | signature | leaf cert | TLS chain (leaf+CA) | vs P-256 | OCSP response | verify |
|---|---:|---:|---:|---:|---:|---:|
| ECDSA P-256 | 70 B | 444 B | 844 B | 1.0× | 315 B | 0.071 ms |
| RSA-3072 | 384 B | 1,097 B | 2,149 B | 2.5× | 633 B | 0.051 ms |
| ML-DSA-44 | 2,420 B | 4,041 B | 8,037 B | 9.5× | 2,667 B | 0.058 ms |
| ML-DSA-65 | 3,309 B | 5,570 B | 11,095 B | 13.1× | 3,556 B | 0.087 ms |
| ML-DSA-87 | 4,627 B | 7,528 B | 15,011 B | 17.8× | 4,874 B | 0.145 ms |

Apple M-series, Python 3.13, medians of 50 runs. ML-DSA verification is as fast as ECDSA;
the cost of post-quantum PKI is bytes, not CPU. A 15 KB chain no longer fits in TCP's
initial congestion window (10 × 1,460 B ≈ 14.6 KB), which costs an extra round trip.

## What it does

**CA (`pqca/ca.py`)** — root and intermediate CAs; algorithms RSA-3072, ECDSA P-256,
ML-DSA-44/65/87, freely mixed across levels. Issuance policy is enforced, not assumed:

- three profiles: `tls-server`, `tls-client`, `fido-attestation` (WebAuthn §8.2.1 subject
  and AAGUID extension, used by the companion `fido2-rp-verify` project)
- CSR proof of possession is checked; only the key and requested names are taken from a CSR
  — a CSR asking for `cA=TRUE` still gets an end-entity certificate
- pathLen is enforced when creating sub-CAs; dNSName name constraints are enforced at
  issuance as well as at validation
- validity never outlives the issuing CA; RSA < 2048 and malformed DNS names are refused
- revocation database (file-locked, so parallel `issue` runs lose nothing), CRLs with reason codes, OCSP responder (`pqca/ocsp.py`) with nonce echo

**Validator (`pqca/validate.py`)** — path building with backtracking (AKI/SKI aware, at most 100 issuers tried), then:
signatures, validity (anchor included), basicConstraints/keyUsage, pathLen, unknown critical
extensions, name constraints (permitted/excluded), EKU of leaf and CAs, hostname (RFC 6125
wildcards, no CN fallback), revocation by the newest valid CRL. Failures return a category
(`expired`, `path_length`, `revoked`, …) so they can be compared with OpenSSL's error codes.

Not implemented: certificate policies and policy constraints/mappings (refused when critical),
non-DNS name constraints (always refused). CA keys are stored unencrypted — this is a demo, not an HSM.

## How it was tested

1. **Differential testing** — `tests/scenarios.py` forges 32 chains per hierarchy that the CA
   itself would refuse to issue (expired at each level, `cA=FALSE`, missing keyCertSign,
   pathLen violated, unknown critical extension, wrong EKU on leaf or CA, name constraints,
   wildcard edge cases, flipped signature bit, same-name impostor issuer, revoked leaf or CA,
   missing/expired/wrongly signed CRL, …). `bench/differential.py` runs each through pqca
   and `openssl verify` and compares verdicts and reasons.
2. **Bugs this caught in my own code:** `Result.__bool__` made `first_failure or res`
   always pick the newest failure and then discard it, so every failure was reported as
   `no_path`; the differential run showed 36/180 expected results until fixed. It also
   caught a wrong expectation in my own scenario (pathLen=1 with two CAs below must fail)
   and a stale mapping: OpenSSL 3 renumbered `X509_V_ERR_INVALID_CA` from 24 to 79.
   Separately, the OCSP tests took 37 s: `http.server.HTTPServer.server_bind()` does a reverse
   DNS lookup (`socket.getfqdn`) that blocked for 35 s here. Skipping it brought the whole
   suite to 1.9 s and fixed the demo's first OCSP request timing out.
3. **Interop demo** (`demo/tls_demo.sh`) — real OpenSSL tools against pqca's output.
   Finding worth knowing: after revocation, `s_client -status` prints `Cert Status: revoked`
   but still reports `Verification: OK`. A stapled response is only information; the relying
   party has to enforce it (step 5 of the demo does, with CRL and OCSP).

## Usage

```bash
uv venv -p 3.13 .venv && uv pip install -p .venv cryptography==51.0.1 pytest
.venv/bin/python -m pqca init-root ca/root --cn "Demo Root" --alg mldsa87
.venv/bin/python -m pqca init-sub ca/sub --parent ca/root --cn "Issuing CA" --alg mldsa65 --permit-dns example.test
.venv/bin/python -m pqca issue ca/sub --profile tls-server --cn www --san www.example.test --alg mldsa44 --out www
.venv/bin/python -m pqca verify www.cert.pem --anchor ca/root/ca.cert.pem --untrusted ca/sub/ca.cert.pem --purpose server --host www.example.test

.venv/bin/python -m pytest -q                 # unit + scenario tests
.venv/bin/python -m bench.differential        # vs OpenSSL (needs OpenSSL >= 3.5 for ML-DSA)
.venv/bin/python -m bench.sizes               # size / timing table
./demo/tls_demo.sh                            # TLS 1.3 + OCSP stapling demo (uses 127.0.0.1)
```
