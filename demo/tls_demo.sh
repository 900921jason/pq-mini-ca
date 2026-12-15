#!/usr/bin/env bash
# End-to-end demo: post-quantum PKI used by a real TLS 1.3 handshake.
#   1. ML-DSA-87 root -> ML-DSA-65 issuing CA -> ML-DSA-44 server certificate (pqca CLI)
#   2. pqca OCSP responder, queried by OpenSSL's own `openssl ocsp` client
#   3. openssl s_server with the ML-DSA chain and a stapled OCSP response,
#      openssl s_client with X25519MLKEM768 key exchange, strict verification
#   4. revoke the server certificate and staple the new response. Note: s_client only *prints*
#      the stapled status; the handshake still reports "Verification: OK". Enforcing it is the
#      application's job, which step 5 does with pqca's own validator and OCSP client.
set -euo pipefail
cd "$(dirname "$0")/.."
OPENSSL=${OPENSSL:-/opt/homebrew/opt/openssl@3/bin/openssl}
PY=${PY:-.venv/bin/python}
W=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; wait 2>/dev/null; rm -rf "$W"' EXIT
OCSP_PORT=18888; TLS_PORT=18443
wait_port() { for _ in $(seq 1 60); do nc -z 127.0.0.1 "$1" 2>/dev/null && return 0; sleep 0.5; done
              echo "port $1 did not open" >&2; return 1; }

echo "== 1. build the PKI"
$PY -m pqca init-root "$W/root" --cn "Demo PQ Root" --alg mldsa87
$PY -m pqca init-sub "$W/sub" --parent "$W/root" --cn "Demo PQ Issuing CA" --alg mldsa65 --permit-dns example.test
$PY -m pqca issue "$W/sub" --profile tls-server --cn www.example.test --san www.example.test --alg mldsa44 --out "$W/www"
SERIAL=$($OPENSSL x509 -in "$W/www.cert.pem" -noout -serial | cut -d= -f2)
for f in root/ca.cert.pem sub/ca.cert.pem www.cert.pem; do
  printf '   %-18s %5d bytes DER  (%s)\n' "$f" "$($OPENSSL x509 -in "$W/$f" -outform DER | wc -c)" \
    "$($OPENSSL x509 -in "$W/$f" -noout -text | awk '/Public Key Algorithm/{print $4; exit}')"
done

echo "== 2. OCSP responder (pqca) <- openssl ocsp client"
$PY -m pqca ocsp-serve "$W/sub" --port $OCSP_PORT & wait_port $OCSP_PORT
$OPENSSL ocsp -issuer "$W/sub/ca.cert.pem" -cert "$W/www.cert.pem" -url http://127.0.0.1:$OCSP_PORT/ \
  -CAfile "$W/root/ca.cert.pem" -VAfile "$W/sub/ca.cert.pem" -respout "$W/ocsp.der" 2>&1 | sed 's/^/   /'

handshake() {
  $OPENSSL s_server -accept $TLS_PORT -cert "$W/www.cert.pem" -key "$W/www.key.pem" \
    -cert_chain "$W/sub/ca.cert.pem" -status_file "$W/ocsp.der" -tls1_3 -groups X25519MLKEM768 -www -quiet &
  SRV=$!; wait_port $TLS_PORT
  echo Q | $OPENSSL s_client -connect 127.0.0.1:$TLS_PORT -servername www.example.test \
    -CAfile "$W/root/ca.cert.pem" -verify_hostname www.example.test -verify_return_error \
    -groups X25519MLKEM768 -status 2>&1 \
    | grep -E "Negotiated TLS1.3 group|Peer signature type|Cert Status|Verification|Verify return code" | sed 's/^ */   /' || true
  kill $SRV; wait $SRV 2>/dev/null || true
}

echo "== 3. TLS 1.3 handshake, certificate good"
handshake

echo "== 4. revoke serial $SERIAL and staple a fresh response"
$PY -m pqca revoke "$W/sub" "$SERIAL" --reason key_compromise
$OPENSSL ocsp -issuer "$W/sub/ca.cert.pem" -cert "$W/www.cert.pem" -url http://127.0.0.1:$OCSP_PORT/ \
  -CAfile "$W/root/ca.cert.pem" -VAfile "$W/sub/ca.cert.pem" -respout "$W/ocsp.der" 2>&1 | sed 's/^/   /'
handshake

echo "== 5. enforce revocation in the relying party"
$PY -m pqca gen-crl "$W/sub" >/dev/null; $PY -m pqca gen-crl "$W/root" >/dev/null
$PY -m pqca verify "$W/www.cert.pem" --anchor "$W/root/ca.cert.pem" --untrusted "$W/sub/ca.cert.pem" \
  --purpose server --host www.example.test --crl "$W/sub/crl.pem" --crl "$W/root/crl.pem" \
  --require-revocation | sed 's/^/   CRL check:  /' || true
printf '   OCSP check: '; $PY -m pqca ocsp-check "$W/www.cert.pem" --issuer "$W/sub/ca.cert.pem" \
  --url http://127.0.0.1:$OCSP_PORT/ || true
