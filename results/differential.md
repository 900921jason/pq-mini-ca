# Differential test: pqca validator vs OpenSSL 3.6.3 9 Jun 2026 (Library: OpenSSL 3.6.3 9 Jun 2026)

- scenarios: 192
- our validator returned the expected result: 192/192
- same accept/reject verdict as OpenSSL: 192/192
- same verdict and same reason category: 192/192

| hierarchy | scenario | expected | pqca | openssl | verdict | reason |
|---|---|---|---|---|---|---|
| P-256 | good chain | OK | OK | OK | ✔ | ✔ |
| P-256 | leaf expired | expired | expired | 10 (expired) | ✔ | ✔ |
| P-256 | leaf not yet valid | not_yet_valid | not_yet_valid | 9 (not_yet_valid) | ✔ | ✔ |
| P-256 | intermediate expired | expired | expired | 10 (expired) | ✔ | ✔ |
| P-256 | root expired | expired | expired | 10 (expired) | ✔ | ✔ |
| P-256 | intermediate cA=FALSE | not_ca | not_ca | 79 (not_ca) | ✔ | ✔ |
| P-256 | intermediate without basicConstraints | not_ca | not_ca | 79 (not_ca) | ✔ | ✔ |
| P-256 | intermediate keyUsage lacks keyCertSign | key_usage | key_usage | 79 (not_ca) | ✔ | ✔ |
| P-256 | pathLen exceeded | path_length | path_length | 25 (path_length) | ✔ | ✔ |
| P-256 | pathLen respected (2 levels allowed) | OK | OK | OK | ✔ | ✔ |
| P-256 | unknown critical extension | critical_extension | critical_extension | 34 (critical_extension) | ✔ | ✔ |
| P-256 | leaf EKU clientAuth used as server | purpose | purpose | 26 (purpose) | ✔ | ✔ |
| P-256 | intermediate EKU forbids serverAuth | purpose | purpose | 26 (purpose) | ✔ | ✔ |
| P-256 | name constraints permit | OK | OK | OK | ✔ | ✔ |
| P-256 | name constraints violated | name_constraints | name_constraints | 47 (name_constraints) | ✔ | ✔ |
| P-256 | name constraints excluded | name_constraints | name_constraints | 48 (name_constraints) | ✔ | ✔ |
| P-256 | name constraints violated by an IP address | name_constraints | name_constraints | 47 (name_constraints) | ✔ | ✔ |
| P-256 | hostname mismatch | hostname | hostname | 62 (hostname) | ✔ | ✔ |
| P-256 | wildcard matches one label | OK | OK | OK | ✔ | ✔ |
| P-256 | wildcard does not match two labels | hostname | hostname | 62 (hostname) | ✔ | ✔ |
| P-256 | wildcard does not match bare domain | hostname | hostname | 62 (hostname) | ✔ | ✔ |
| P-256 | tampered leaf signature | bad_signature | bad_signature | 7 (bad_signature) | ✔ | ✔ |
| P-256 | signed by impostor with same issuer name | bad_signature | bad_signature | 7 (bad_signature) | ✔ | ✔ |
| P-256 | revoked leaf (CRL) | revoked | revoked | 23 (revoked) | ✔ | ✔ |
| P-256 | revoked intermediate (CRL) | revoked | revoked | 23 (revoked) | ✔ | ✔ |
| P-256 | not revoked (CRLs present) | OK | OK | OK | ✔ | ✔ |
| P-256 | CRL required but missing | crl_missing | crl_missing | 3 (crl_missing) | ✔ | ✔ |
| P-256 | CRL signed by wrong key | crl_missing | crl_missing | 3 (crl_missing) | ✔ | ✔ |
| P-256 | CRL expired | crl_missing | crl_missing | 12 (crl_missing) | ✔ | ✔ |
| P-256 | revoked in the newer of two valid CRLs | revoked | revoked | 23 (revoked) | ✔ | ✔ |
| P-256 | untrusted root | no_path | no_path | 20 (no_path) | ✔ | ✔ |
| P-256 | missing intermediate | no_path | no_path | 20 (no_path) | ✔ | ✔ |
| RSA-3072 | good chain | OK | OK | OK | ✔ | ✔ |
| RSA-3072 | leaf expired | expired | expired | 10 (expired) | ✔ | ✔ |
| RSA-3072 | leaf not yet valid | not_yet_valid | not_yet_valid | 9 (not_yet_valid) | ✔ | ✔ |
| RSA-3072 | intermediate expired | expired | expired | 10 (expired) | ✔ | ✔ |
| RSA-3072 | root expired | expired | expired | 10 (expired) | ✔ | ✔ |
| RSA-3072 | intermediate cA=FALSE | not_ca | not_ca | 79 (not_ca) | ✔ | ✔ |
| RSA-3072 | intermediate without basicConstraints | not_ca | not_ca | 79 (not_ca) | ✔ | ✔ |
| RSA-3072 | intermediate keyUsage lacks keyCertSign | key_usage | key_usage | 79 (not_ca) | ✔ | ✔ |
| RSA-3072 | pathLen exceeded | path_length | path_length | 25 (path_length) | ✔ | ✔ |
| RSA-3072 | pathLen respected (2 levels allowed) | OK | OK | OK | ✔ | ✔ |
| RSA-3072 | unknown critical extension | critical_extension | critical_extension | 34 (critical_extension) | ✔ | ✔ |
| RSA-3072 | leaf EKU clientAuth used as server | purpose | purpose | 26 (purpose) | ✔ | ✔ |
| RSA-3072 | intermediate EKU forbids serverAuth | purpose | purpose | 26 (purpose) | ✔ | ✔ |
| RSA-3072 | name constraints permit | OK | OK | OK | ✔ | ✔ |
| RSA-3072 | name constraints violated | name_constraints | name_constraints | 47 (name_constraints) | ✔ | ✔ |
| RSA-3072 | name constraints excluded | name_constraints | name_constraints | 48 (name_constraints) | ✔ | ✔ |
| RSA-3072 | name constraints violated by an IP address | name_constraints | name_constraints | 47 (name_constraints) | ✔ | ✔ |
| RSA-3072 | hostname mismatch | hostname | hostname | 62 (hostname) | ✔ | ✔ |
| RSA-3072 | wildcard matches one label | OK | OK | OK | ✔ | ✔ |
| RSA-3072 | wildcard does not match two labels | hostname | hostname | 62 (hostname) | ✔ | ✔ |
| RSA-3072 | wildcard does not match bare domain | hostname | hostname | 62 (hostname) | ✔ | ✔ |
| RSA-3072 | tampered leaf signature | bad_signature | bad_signature | 7 (bad_signature) | ✔ | ✔ |
| RSA-3072 | signed by impostor with same issuer name | bad_signature | bad_signature | 7 (bad_signature) | ✔ | ✔ |
| RSA-3072 | revoked leaf (CRL) | revoked | revoked | 23 (revoked) | ✔ | ✔ |
| RSA-3072 | revoked intermediate (CRL) | revoked | revoked | 23 (revoked) | ✔ | ✔ |
| RSA-3072 | not revoked (CRLs present) | OK | OK | OK | ✔ | ✔ |
| RSA-3072 | CRL required but missing | crl_missing | crl_missing | 3 (crl_missing) | ✔ | ✔ |
| RSA-3072 | CRL signed by wrong key | crl_missing | crl_missing | 3 (crl_missing) | ✔ | ✔ |
| RSA-3072 | CRL expired | crl_missing | crl_missing | 12 (crl_missing) | ✔ | ✔ |
| RSA-3072 | revoked in the newer of two valid CRLs | revoked | revoked | 23 (revoked) | ✔ | ✔ |
| RSA-3072 | untrusted root | no_path | no_path | 20 (no_path) | ✔ | ✔ |
| RSA-3072 | missing intermediate | no_path | no_path | 20 (no_path) | ✔ | ✔ |
| ML-DSA-44 | good chain | OK | OK | OK | ✔ | ✔ |
| ML-DSA-44 | leaf expired | expired | expired | 10 (expired) | ✔ | ✔ |
| ML-DSA-44 | leaf not yet valid | not_yet_valid | not_yet_valid | 9 (not_yet_valid) | ✔ | ✔ |
| ML-DSA-44 | intermediate expired | expired | expired | 10 (expired) | ✔ | ✔ |
| ML-DSA-44 | root expired | expired | expired | 10 (expired) | ✔ | ✔ |
| ML-DSA-44 | intermediate cA=FALSE | not_ca | not_ca | 79 (not_ca) | ✔ | ✔ |
| ML-DSA-44 | intermediate without basicConstraints | not_ca | not_ca | 79 (not_ca) | ✔ | ✔ |
| ML-DSA-44 | intermediate keyUsage lacks keyCertSign | key_usage | key_usage | 79 (not_ca) | ✔ | ✔ |
| ML-DSA-44 | pathLen exceeded | path_length | path_length | 25 (path_length) | ✔ | ✔ |
| ML-DSA-44 | pathLen respected (2 levels allowed) | OK | OK | OK | ✔ | ✔ |
| ML-DSA-44 | unknown critical extension | critical_extension | critical_extension | 34 (critical_extension) | ✔ | ✔ |
| ML-DSA-44 | leaf EKU clientAuth used as server | purpose | purpose | 26 (purpose) | ✔ | ✔ |
| ML-DSA-44 | intermediate EKU forbids serverAuth | purpose | purpose | 26 (purpose) | ✔ | ✔ |
| ML-DSA-44 | name constraints permit | OK | OK | OK | ✔ | ✔ |
| ML-DSA-44 | name constraints violated | name_constraints | name_constraints | 47 (name_constraints) | ✔ | ✔ |
| ML-DSA-44 | name constraints excluded | name_constraints | name_constraints | 48 (name_constraints) | ✔ | ✔ |
| ML-DSA-44 | name constraints violated by an IP address | name_constraints | name_constraints | 47 (name_constraints) | ✔ | ✔ |
| ML-DSA-44 | hostname mismatch | hostname | hostname | 62 (hostname) | ✔ | ✔ |
| ML-DSA-44 | wildcard matches one label | OK | OK | OK | ✔ | ✔ |
| ML-DSA-44 | wildcard does not match two labels | hostname | hostname | 62 (hostname) | ✔ | ✔ |
| ML-DSA-44 | wildcard does not match bare domain | hostname | hostname | 62 (hostname) | ✔ | ✔ |
| ML-DSA-44 | tampered leaf signature | bad_signature | bad_signature | 7 (bad_signature) | ✔ | ✔ |
| ML-DSA-44 | signed by impostor with same issuer name | bad_signature | bad_signature | 7 (bad_signature) | ✔ | ✔ |
| ML-DSA-44 | revoked leaf (CRL) | revoked | revoked | 23 (revoked) | ✔ | ✔ |
| ML-DSA-44 | revoked intermediate (CRL) | revoked | revoked | 23 (revoked) | ✔ | ✔ |
| ML-DSA-44 | not revoked (CRLs present) | OK | OK | OK | ✔ | ✔ |
| ML-DSA-44 | CRL required but missing | crl_missing | crl_missing | 3 (crl_missing) | ✔ | ✔ |
| ML-DSA-44 | CRL signed by wrong key | crl_missing | crl_missing | 3 (crl_missing) | ✔ | ✔ |
| ML-DSA-44 | CRL expired | crl_missing | crl_missing | 12 (crl_missing) | ✔ | ✔ |
| ML-DSA-44 | revoked in the newer of two valid CRLs | revoked | revoked | 23 (revoked) | ✔ | ✔ |
| ML-DSA-44 | untrusted root | no_path | no_path | 20 (no_path) | ✔ | ✔ |
| ML-DSA-44 | missing intermediate | no_path | no_path | 20 (no_path) | ✔ | ✔ |
| ML-DSA-65 | good chain | OK | OK | OK | ✔ | ✔ |
| ML-DSA-65 | leaf expired | expired | expired | 10 (expired) | ✔ | ✔ |
| ML-DSA-65 | leaf not yet valid | not_yet_valid | not_yet_valid | 9 (not_yet_valid) | ✔ | ✔ |
| ML-DSA-65 | intermediate expired | expired | expired | 10 (expired) | ✔ | ✔ |
| ML-DSA-65 | root expired | expired | expired | 10 (expired) | ✔ | ✔ |
| ML-DSA-65 | intermediate cA=FALSE | not_ca | not_ca | 79 (not_ca) | ✔ | ✔ |
| ML-DSA-65 | intermediate without basicConstraints | not_ca | not_ca | 79 (not_ca) | ✔ | ✔ |
| ML-DSA-65 | intermediate keyUsage lacks keyCertSign | key_usage | key_usage | 79 (not_ca) | ✔ | ✔ |
| ML-DSA-65 | pathLen exceeded | path_length | path_length | 25 (path_length) | ✔ | ✔ |
| ML-DSA-65 | pathLen respected (2 levels allowed) | OK | OK | OK | ✔ | ✔ |
| ML-DSA-65 | unknown critical extension | critical_extension | critical_extension | 34 (critical_extension) | ✔ | ✔ |
| ML-DSA-65 | leaf EKU clientAuth used as server | purpose | purpose | 26 (purpose) | ✔ | ✔ |
| ML-DSA-65 | intermediate EKU forbids serverAuth | purpose | purpose | 26 (purpose) | ✔ | ✔ |
| ML-DSA-65 | name constraints permit | OK | OK | OK | ✔ | ✔ |
| ML-DSA-65 | name constraints violated | name_constraints | name_constraints | 47 (name_constraints) | ✔ | ✔ |
| ML-DSA-65 | name constraints excluded | name_constraints | name_constraints | 48 (name_constraints) | ✔ | ✔ |
| ML-DSA-65 | name constraints violated by an IP address | name_constraints | name_constraints | 47 (name_constraints) | ✔ | ✔ |
| ML-DSA-65 | hostname mismatch | hostname | hostname | 62 (hostname) | ✔ | ✔ |
| ML-DSA-65 | wildcard matches one label | OK | OK | OK | ✔ | ✔ |
| ML-DSA-65 | wildcard does not match two labels | hostname | hostname | 62 (hostname) | ✔ | ✔ |
| ML-DSA-65 | wildcard does not match bare domain | hostname | hostname | 62 (hostname) | ✔ | ✔ |
| ML-DSA-65 | tampered leaf signature | bad_signature | bad_signature | 7 (bad_signature) | ✔ | ✔ |
| ML-DSA-65 | signed by impostor with same issuer name | bad_signature | bad_signature | 7 (bad_signature) | ✔ | ✔ |
| ML-DSA-65 | revoked leaf (CRL) | revoked | revoked | 23 (revoked) | ✔ | ✔ |
| ML-DSA-65 | revoked intermediate (CRL) | revoked | revoked | 23 (revoked) | ✔ | ✔ |
| ML-DSA-65 | not revoked (CRLs present) | OK | OK | OK | ✔ | ✔ |
| ML-DSA-65 | CRL required but missing | crl_missing | crl_missing | 3 (crl_missing) | ✔ | ✔ |
| ML-DSA-65 | CRL signed by wrong key | crl_missing | crl_missing | 3 (crl_missing) | ✔ | ✔ |
| ML-DSA-65 | CRL expired | crl_missing | crl_missing | 12 (crl_missing) | ✔ | ✔ |
| ML-DSA-65 | revoked in the newer of two valid CRLs | revoked | revoked | 23 (revoked) | ✔ | ✔ |
| ML-DSA-65 | untrusted root | no_path | no_path | 20 (no_path) | ✔ | ✔ |
| ML-DSA-65 | missing intermediate | no_path | no_path | 20 (no_path) | ✔ | ✔ |
| ML-DSA-87 | good chain | OK | OK | OK | ✔ | ✔ |
| ML-DSA-87 | leaf expired | expired | expired | 10 (expired) | ✔ | ✔ |
| ML-DSA-87 | leaf not yet valid | not_yet_valid | not_yet_valid | 9 (not_yet_valid) | ✔ | ✔ |
| ML-DSA-87 | intermediate expired | expired | expired | 10 (expired) | ✔ | ✔ |
| ML-DSA-87 | root expired | expired | expired | 10 (expired) | ✔ | ✔ |
| ML-DSA-87 | intermediate cA=FALSE | not_ca | not_ca | 79 (not_ca) | ✔ | ✔ |
| ML-DSA-87 | intermediate without basicConstraints | not_ca | not_ca | 79 (not_ca) | ✔ | ✔ |
| ML-DSA-87 | intermediate keyUsage lacks keyCertSign | key_usage | key_usage | 79 (not_ca) | ✔ | ✔ |
| ML-DSA-87 | pathLen exceeded | path_length | path_length | 25 (path_length) | ✔ | ✔ |
| ML-DSA-87 | pathLen respected (2 levels allowed) | OK | OK | OK | ✔ | ✔ |
| ML-DSA-87 | unknown critical extension | critical_extension | critical_extension | 34 (critical_extension) | ✔ | ✔ |
| ML-DSA-87 | leaf EKU clientAuth used as server | purpose | purpose | 26 (purpose) | ✔ | ✔ |
| ML-DSA-87 | intermediate EKU forbids serverAuth | purpose | purpose | 26 (purpose) | ✔ | ✔ |
| ML-DSA-87 | name constraints permit | OK | OK | OK | ✔ | ✔ |
| ML-DSA-87 | name constraints violated | name_constraints | name_constraints | 47 (name_constraints) | ✔ | ✔ |
| ML-DSA-87 | name constraints excluded | name_constraints | name_constraints | 48 (name_constraints) | ✔ | ✔ |
| ML-DSA-87 | name constraints violated by an IP address | name_constraints | name_constraints | 47 (name_constraints) | ✔ | ✔ |
| ML-DSA-87 | hostname mismatch | hostname | hostname | 62 (hostname) | ✔ | ✔ |
| ML-DSA-87 | wildcard matches one label | OK | OK | OK | ✔ | ✔ |
| ML-DSA-87 | wildcard does not match two labels | hostname | hostname | 62 (hostname) | ✔ | ✔ |
| ML-DSA-87 | wildcard does not match bare domain | hostname | hostname | 62 (hostname) | ✔ | ✔ |
| ML-DSA-87 | tampered leaf signature | bad_signature | bad_signature | 7 (bad_signature) | ✔ | ✔ |
| ML-DSA-87 | signed by impostor with same issuer name | bad_signature | bad_signature | 7 (bad_signature) | ✔ | ✔ |
| ML-DSA-87 | revoked leaf (CRL) | revoked | revoked | 23 (revoked) | ✔ | ✔ |
| ML-DSA-87 | revoked intermediate (CRL) | revoked | revoked | 23 (revoked) | ✔ | ✔ |
| ML-DSA-87 | not revoked (CRLs present) | OK | OK | OK | ✔ | ✔ |
| ML-DSA-87 | CRL required but missing | crl_missing | crl_missing | 3 (crl_missing) | ✔ | ✔ |
| ML-DSA-87 | CRL signed by wrong key | crl_missing | crl_missing | 3 (crl_missing) | ✔ | ✔ |
| ML-DSA-87 | CRL expired | crl_missing | crl_missing | 12 (crl_missing) | ✔ | ✔ |
| ML-DSA-87 | revoked in the newer of two valid CRLs | revoked | revoked | 23 (revoked) | ✔ | ✔ |
| ML-DSA-87 | untrusted root | no_path | no_path | 20 (no_path) | ✔ | ✔ |
| ML-DSA-87 | missing intermediate | no_path | no_path | 20 (no_path) | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | good chain | OK | OK | OK | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | leaf expired | expired | expired | 10 (expired) | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | leaf not yet valid | not_yet_valid | not_yet_valid | 9 (not_yet_valid) | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | intermediate expired | expired | expired | 10 (expired) | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | root expired | expired | expired | 10 (expired) | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | intermediate cA=FALSE | not_ca | not_ca | 79 (not_ca) | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | intermediate without basicConstraints | not_ca | not_ca | 79 (not_ca) | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | intermediate keyUsage lacks keyCertSign | key_usage | key_usage | 79 (not_ca) | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | pathLen exceeded | path_length | path_length | 25 (path_length) | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | pathLen respected (2 levels allowed) | OK | OK | OK | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | unknown critical extension | critical_extension | critical_extension | 34 (critical_extension) | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | leaf EKU clientAuth used as server | purpose | purpose | 26 (purpose) | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | intermediate EKU forbids serverAuth | purpose | purpose | 26 (purpose) | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | name constraints permit | OK | OK | OK | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | name constraints violated | name_constraints | name_constraints | 47 (name_constraints) | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | name constraints excluded | name_constraints | name_constraints | 48 (name_constraints) | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | name constraints violated by an IP address | name_constraints | name_constraints | 47 (name_constraints) | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | hostname mismatch | hostname | hostname | 62 (hostname) | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | wildcard matches one label | OK | OK | OK | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | wildcard does not match two labels | hostname | hostname | 62 (hostname) | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | wildcard does not match bare domain | hostname | hostname | 62 (hostname) | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | tampered leaf signature | bad_signature | bad_signature | 7 (bad_signature) | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | signed by impostor with same issuer name | bad_signature | bad_signature | 7 (bad_signature) | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | revoked leaf (CRL) | revoked | revoked | 23 (revoked) | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | revoked intermediate (CRL) | revoked | revoked | 23 (revoked) | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | not revoked (CRLs present) | OK | OK | OK | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | CRL required but missing | crl_missing | crl_missing | 3 (crl_missing) | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | CRL signed by wrong key | crl_missing | crl_missing | 3 (crl_missing) | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | CRL expired | crl_missing | crl_missing | 12 (crl_missing) | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | revoked in the newer of two valid CRLs | revoked | revoked | 23 (revoked) | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | untrusted root | no_path | no_path | 20 (no_path) | ✔ | ✔ |
| mixed (ML-DSA-87 root, P-256 CA, RSA leaf) | missing intermediate | no_path | no_path | 20 (no_path) | ✔ | ✔ |
