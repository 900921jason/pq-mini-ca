import threading

import pytest

from pqca import algs, ocsp
from pqca.ca import CertificateAuthority


@pytest.fixture
def responder(tmp_path):
    ca = CertificateAuthority.create_root(tmp_path / "ca", "OCSP CA", "mldsa65")
    srv = ocsp.serve(ca, "127.0.0.1", 0)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield ca, f"http://127.0.0.1:{srv.server_address[1]}/"
    srv.shutdown()


def test_good_revoked_unknown(responder, tmp_path):
    ca, url = responder
    k = algs.generate_key("p256")
    cert = ca.issue(k.public_key(), "tls-client", "alice")
    assert ocsp.check(cert, ca.cert, url) == "good"
    ca.revoke(cert.serial_number, "key_compromise")
    assert ocsp.check(cert, ca.cert, url) == "revoked"
    # A certificate from a different CA with the same issuer name: unknown serial.
    other = CertificateAuthority.create_root(tmp_path / "other", "OCSP CA", "mldsa65")
    stranger = other.issue(k.public_key(), "tls-client", "mallory")
    # Asked about it under our CA, the responder answers "unknown" (and signs it).
    assert ocsp.check(stranger, ca.cert, url) == "unknown"
    with pytest.raises(ocsp.OCSPError):
        # Issuer key hash differs, so signature check against the *other* issuer fails.
        ocsp.check(stranger, other.cert, url)


def test_response_signed_by_wrong_key_rejected(responder, tmp_path):
    ca, url = responder
    cert = ca.issue(algs.generate_key("p256").public_key(), "tls-client", "bob")
    impostor = CertificateAuthority.create_root(tmp_path / "imp", "OCSP CA", "mldsa65")
    with pytest.raises(ocsp.OCSPError, match="signature"):
        ocsp.check(cert, impostor.cert, url)


def test_malformed_request(responder):
    ca, _ = responder
    from cryptography.x509 import ocsp as x
    resp = x.load_der_ocsp_response(ocsp.build_response(ca, b"garbage"))
    assert resp.response_status == x.OCSPResponseStatus.MALFORMED_REQUEST
