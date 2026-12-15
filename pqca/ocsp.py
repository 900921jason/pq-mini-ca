"""OCSP (RFC 6960): a responder that answers for one CA, and a client-side check.

The CA key signs responses directly (no delegated responder certificate). The responder
echoes the request nonce so a client can detect replayed responses.
"""
from __future__ import annotations

import base64
import datetime as dt
import os
import socketserver
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import ocsp

from . import algs
from .ca import REVOCATION_REASONS, CertificateAuthority

DER = serialization.Encoding.DER


def build_response(ca: CertificateAuthority, request_der: bytes,
                   validity_minutes: int = 60) -> bytes:
    try:
        req = ocsp.load_der_ocsp_request(request_der)
    except ValueError:
        return ocsp.OCSPResponseBuilder.build_unsuccessful(
            ocsp.OCSPResponseStatus.MALFORMED_REQUEST).public_bytes(DER)

    # The request must be about a certificate this CA issued: compare issuer hashes.
    h = hashes.Hash(req.hash_algorithm)
    h.update(ca.cert.subject.public_bytes())
    name_hash = h.finalize()
    if name_hash != req.issuer_name_hash:
        return ocsp.OCSPResponseBuilder.build_unsuccessful(
            ocsp.OCSPResponseStatus.UNAUTHORIZED).public_bytes(DER)

    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    entry = ca.status(req.serial_number)
    cert = ca.get_issued(req.serial_number)
    builder = ocsp.OCSPResponseBuilder()
    if entry is None or cert is None:
        # Unknown serial: answer for a placeholder cert-id copied from the request.
        builder = builder.add_response_by_hash(
            issuer_name_hash=req.issuer_name_hash, issuer_key_hash=req.issuer_key_hash,
            serial_number=req.serial_number, algorithm=req.hash_algorithm,
            cert_status=ocsp.OCSPCertStatus.UNKNOWN, this_update=now,
            next_update=now + dt.timedelta(minutes=validity_minutes),
            revocation_time=None, revocation_reason=None)
    else:
        revoked = entry["status"] == "revoked"
        reason = REVOCATION_REASONS[entry["reason"]] if revoked else None
        builder = builder.add_response(
            cert=cert, issuer=ca.cert, algorithm=req.hash_algorithm,
            cert_status=ocsp.OCSPCertStatus.REVOKED if revoked else ocsp.OCSPCertStatus.GOOD,
            this_update=now, next_update=now + dt.timedelta(minutes=validity_minutes),
            revocation_time=dt.datetime.fromisoformat(entry["revoked_at"]) if revoked else None,
            revocation_reason=reason if reason != x509.ReasonFlags.unspecified else None)
    builder = builder.responder_id(ocsp.OCSPResponderEncoding.HASH, ca.cert)
    try:
        nonce = req.extensions.get_extension_for_class(x509.OCSPNonce).value
        builder = builder.add_extension(nonce, critical=False)
    except x509.ExtensionNotFound:
        pass
    return builder.sign(ca.key, algs.sign_hash_for(ca.key)).public_bytes(DER)


def serve(ca: CertificateAuthority, host: str = "127.0.0.1", port: int = 8888) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def _reply(self, body: bytes):
            self.send_response(200)
            self.send_header("Content-Type", "application/ocsp-response")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            if length > 64 * 1024:
                self.send_error(413)
                return
            self._reply(build_response(ca, self.rfile.read(length)))

        def do_GET(self):  # RFC 6960 Appendix A.1: base64 request in the path
            try:
                der = base64.b64decode(urllib.parse.unquote(self.path.rsplit("/", 1)[-1]))
            except ValueError:
                der = b""
            self._reply(build_response(ca, der))

        def log_message(self, *args):
            pass

    class Server(ThreadingHTTPServer):
        def server_bind(self):
            # HTTPServer.server_bind() calls socket.getfqdn(), a reverse DNS lookup that can
            # block for tens of seconds on a machine without a resolver for the address.
            # The server name is never used here, so skip it.
            socketserver.TCPServer.server_bind(self)
            self.server_name, self.server_port = self.server_address[:2]

    return Server((host, port), Handler)


class OCSPError(Exception):
    pass


def check(cert: x509.Certificate, issuer: x509.Certificate, url: str,
          timeout: float = 5.0) -> str:
    """Ask the responder about cert. Returns 'good', 'revoked' or 'unknown'.
    Raises OCSPError if the response is unsigned by the issuer, stale, or has the wrong nonce."""
    nonce = os.urandom(16)
    req = (ocsp.OCSPRequestBuilder()
           .add_certificate(cert, issuer, hashes.SHA256())
           .add_extension(x509.OCSPNonce(nonce), critical=False)
           .build())
    http_req = urllib.request.Request(url, data=req.public_bytes(DER),
                                      headers={"Content-Type": "application/ocsp-request"})
    with urllib.request.urlopen(http_req, timeout=timeout) as r:
        resp = ocsp.load_der_ocsp_response(r.read())
    if resp.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
        raise OCSPError(f"responder returned {resp.response_status.name}")
    if resp.serial_number != cert.serial_number:
        raise OCSPError("response is for a different certificate")
    try:
        algs.verify_signature(issuer.public_key(), resp.signature, resp.tbs_response_bytes,
                              resp.signature_hash_algorithm)
    except (InvalidSignature, ValueError) as e:
        raise OCSPError(f"response signature invalid: {e or 'bad signature'}") from e
    try:
        got = resp.extensions.get_extension_for_class(x509.OCSPNonce).value.nonce
    except x509.ExtensionNotFound:
        got = None
    if got != nonce:
        raise OCSPError("nonce mismatch (possible replay)")
    now = dt.datetime.now(dt.timezone.utc)
    if resp.next_update_utc is not None and now > resp.next_update_utc:
        raise OCSPError("response is stale")
    return resp.certificate_status.name.lower()

