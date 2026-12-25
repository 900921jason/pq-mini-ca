import datetime as dt
from concurrent.futures import ThreadPoolExecutor

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from pqca import algs, cli, validate
from pqca.ca import FIDO_AAGUID_OID, CertificateAuthority, PolicyError


@pytest.fixture
def pki(tmp_path):
    root = CertificateAuthority.create_root(tmp_path / "root", "Test Root", "mldsa65", path_len=1)
    sub = root.create_intermediate(tmp_path / "sub", "Test Issuing", "p256", path_len=0,
                                   permitted_dns=["example.test"])
    return root, sub


def test_issue_and_validate(pki):
    root, sub = pki
    key = algs.generate_key("mldsa44")
    cert = sub.issue(key.public_key(), "tls-server", "www", sans=["www.example.test"])
    r = validate.validate(cert, [sub.cert], [root.cert], purpose="server",
                          hostname="www.example.test")
    assert r.ok, r.detail
    assert [c.subject for c in r.chain] == [cert.subject, sub.cert.subject, root.cert.subject]


def test_ca_extensions(pki):
    root, sub = pki
    bc = sub.cert.extensions.get_extension_for_class(x509.BasicConstraints)
    assert bc.critical and bc.value.ca and bc.value.path_length == 0
    ku = sub.cert.extensions.get_extension_for_class(x509.KeyUsage).value
    assert ku.key_cert_sign and ku.crl_sign and not ku.digital_signature


def test_leaf_never_outlives_issuer(pki):
    root, sub = pki
    cert = sub.issue(algs.generate_key("p256").public_key(), "tls-client", "alice", days=100000)
    assert cert.not_valid_after_utc <= sub.cert.not_valid_after_utc


@pytest.mark.parametrize("kwargs,msg", [
    (dict(profile="tls-server", cn="x", sans=[]), "subjectAltName"),
    (dict(profile="tls-server", cn="x", sans=["evil.test"]), "name constraints"),
    (dict(profile="tls-server", cn="x", sans=["bad_name.example.test"]), "invalid DNS label"),
    (dict(profile="tls-server", cn="x", sans=["*.*.example.test"]), "invalid DNS label"),
    (dict(profile="tls-server", cn="x", sans=["*.test"]), None),
    (dict(profile="fido-attestation", cn="x"), "O and C"),
    (dict(profile="nope", cn="x"), "unknown profile"),
])
def test_policy_refusals(pki, kwargs, msg):
    root, sub = pki
    with pytest.raises(PolicyError) as e:
        sub.issue(algs.generate_key("p256").public_key(), **kwargs)
    if msg:
        assert msg in str(e.value)


def test_path_len_enforced_at_issuance(pki, tmp_path):
    root, sub = pki
    with pytest.raises(PolicyError, match="may not issue CA"):
        sub.create_intermediate(tmp_path / "deeper", "Deeper", "p256", path_len=None)
    with pytest.raises(PolicyError, match="pathLen must be"):
        root.create_intermediate(tmp_path / "x", "X", "p256", path_len=1)


def test_weak_rsa_refused(pki):
    from cryptography.hazmat.primitives.asymmetric import rsa
    _, sub = pki
    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    with pytest.raises(PolicyError, match="2048"):
        sub.issue(weak.public_key(), "tls-client", "x")


def test_csr_proof_of_possession_and_extension_stripping(pki):
    root, sub = pki
    key = ec.generate_private_key(ec.SECP256R1())
    # The CSR asks to be a CA; the CA must ignore that and apply the profile.
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "api")]))
           .add_extension(x509.SubjectAlternativeName([x509.DNSName("api.example.test")]), False)
           .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
           .sign(key, algs.sign_hash_for(key)))
    cert = sub.issue_from_csr(csr, "tls-server")
    assert cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False
    assert cert.public_key().public_numbers() == key.public_key().public_numbers()


def test_csr_with_bad_signature_refused(pki):
    _, sub = pki
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "api")]))
           .sign(key, algs.sign_hash_for(key)))
    from cryptography.hazmat.primitives.serialization import Encoding
    der = bytearray(csr.public_bytes(Encoding.DER))
    der[-1] ^= 1
    with pytest.raises(PolicyError, match="proof of possession"):
        sub.issue_from_csr(x509.load_der_x509_csr(bytes(der)), "tls-client")


def test_fido_attestation_profile(pki):
    _, sub = pki
    aaguid = bytes(range(16))
    cert = sub.issue(algs.generate_key("p256").public_key(), "fido-attestation", "Demo Key",
                     aaguid=aaguid, org="Demo Corp", country="TW")
    ou = cert.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)[0].value
    assert ou == "Authenticator Attestation"
    ext = cert.extensions.get_extension_for_oid(FIDO_AAGUID_OID)
    assert not ext.critical and ext.value.value == b"\x04\x10" + aaguid


def test_revoke_and_crl(pki):
    root, sub = pki
    k = algs.generate_key("p256")
    good = sub.issue(k.public_key(), "tls-server", "a", sans=["a.example.test"])
    bad = sub.issue(k.public_key(), "tls-server", "b", sans=["b.example.test"])
    sub.revoke(bad.serial_number, "key_compromise")
    crls = [sub.gen_crl(), root.gen_crl()]
    assert crls[0].get_revoked_certificate_by_serial_number(bad.serial_number) is not None
    kw = dict(purpose="server", crls=crls, require_revocation=True)
    assert validate.validate(good, [sub.cert], [root.cert], **kw).ok
    r = validate.validate(bad, [sub.cert], [root.cert], **kw)
    assert r.error == "revoked"


def test_concurrent_issuance_records_every_certificate(pki):
    """A certificate that is missing from the database can never be revoked."""
    _, sub = pki
    key = algs.generate_key("p256").public_key()

    def issue(i):
        return CertificateAuthority.load(sub.dir).issue(key, "tls-client", f"client-{i}")

    with ThreadPoolExecutor(8) as pool:
        certs = list(pool.map(issue, range(40)))
    assert [c for c in certs if sub.status(c.serial_number) is None] == []


def test_refused_sub_ca_leaves_no_record(pki):
    root, sub = pki
    before = root._db()
    with pytest.raises(FileExistsError):
        root.create_intermediate(sub.dir, "Again", "p256")
    assert root._db() == before


def test_cli_issues_fido_attestation(pki, tmp_path):
    _, sub = pki
    key = algs.generate_key("p256")
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Demo Key")]))
           .sign(key, algs.sign_hash_for(key)))
    (tmp_path / "csr.pem").write_bytes(csr.public_bytes(cli.PEM))
    options = ["--profile", "fido-attestation", "--org", "Demo Corp", "--country", "TW",
               "--aaguid", "00010203-0405-0607-0809-0a0b0c0d0e0f"]
    a, b = str(tmp_path / "a"), str(tmp_path / "b")
    assert cli.main(["issue", str(sub.dir), "--cn", "Demo Key", "--out", a, *options]) == 0
    assert cli.main(["sign-csr", str(sub.dir), "--csr", str(tmp_path / "csr.pem"),
                     "--out", b, *options]) == 0
    for path in (a + ".cert.pem", b):
        cert = cli._load_certs(path)[0]
        ext = cert.extensions.get_extension_for_oid(FIDO_AAGUID_OID)
        assert ext.value.value == b"\x04\x10" + bytes(range(16))


def test_load_round_trip(pki):
    root, sub = pki
    again = CertificateAuthority.load(sub.dir)
    assert again.cert == sub.cert and again.info.alg == "p256"
    with pytest.raises(FileExistsError):
        CertificateAuthority.create_root(root.dir, "dup", "p256")
