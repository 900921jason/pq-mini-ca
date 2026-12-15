# Certificate sizes and costs per algorithm

Machine: arm64 / Darwin 24.6.0, Python 3.13.9. Timings are medians of 50 runs (RSA key generation: fewer) and include Python overhead; 'issue' is the whole pqca issuance (build, sign, write PEM and database).

| algorithm | public key (SPKI) | signature | leaf cert | TLS chain (leaf+CA) | chain vs P-256 | empty CRL | OCSP response | keygen ms | issue ms | verify ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| RSA-3072 | 422 B | 384 B | 1,097 B | 2,149 B | 2.5x | 533 B | 633 B | 131.93 | 2.14 | 0.051 |
| ECDSA P-256 | 91 B | 70 B | 444 B | 844 B | 1.0x | 211 B | 315 B | 0.01 | 0.57 | 0.071 |
| ML-DSA-44 | 1,334 B | 2,420 B | 4,041 B | 8,037 B | 9.5x | 2,565 B | 2,667 B | 0.05 | 0.86 | 0.058 |
| ML-DSA-65 | 1,974 B | 3,309 B | 5,570 B | 11,095 B | 13.1x | 3,454 B | 3,556 B | 0.09 | 0.90 | 0.087 |
| ML-DSA-87 | 2,614 B | 4,627 B | 7,528 B | 15,011 B | 17.8x | 4,772 B | 4,874 B | 0.13 | 1.01 | 0.145 |
