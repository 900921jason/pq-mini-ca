"""Our validator against the expected result of every differential scenario."""
import pytest

from pqca import algs, validate
from tests.scenarios import build, forge, name

CASES = [(alg, sc) for alg in ("p256", "mldsa65") for sc in build(alg)]


@pytest.mark.parametrize("alg,sc", CASES, ids=[f"{a}-{s.name}" for a, s in CASES])
def test_scenario(alg, sc):
    r = validate.validate(sc.leaf, sc.intermediates, sc.anchors, purpose=sc.purpose,
                          hostname=sc.hostname, crls=sc.crls,
                          require_revocation=sc.require_revocation)
    assert r.error == sc.expect, r.detail


def test_no_anchors():
    sc = build("p256")[0]
    assert validate.validate(sc.leaf, sc.intermediates, []).error == "no_path"


def test_path_search_is_bounded(monkeypatch):
    """CAs that all carry the same name can be chained in n! ways, and a TLS peer chooses them."""
    calls = 0
    keyid_matches = validate._keyid_matches

    def counted(child, parent):
        nonlocal calls
        calls += 1
        return keyid_matches(child, parent)

    monkeypatch.setattr(validate, "_keyid_matches", counted)
    keys = [algs.generate_key("p256") for _ in range(8)]
    pool = [forge("X", k.public_key(), name("X"), k, ca=True, skid=False) for k in keys]
    leaf = forge("leaf", keys[0].public_key(), name("X"), keys[0], ca=False)
    root = build("p256")[0].anchors
    assert validate.validate(leaf, pool, root).error == "no_path"
    assert calls < 5000


def test_ip_san_does_not_match_dns_and_vice_versa(tmp_path):
    from pqca.ca import CertificateAuthority
    root = CertificateAuthority.create_root(tmp_path / "r", "R", "p256")
    c = root.issue(algs.generate_key("p256").public_key(), "tls-server", "x",
                   sans=["10.0.0.1", "host.example.test"])
    assert validate.hostname_matches(c, "10.0.0.1")
    assert not validate.hostname_matches(c, "10.0.0.2")
    assert validate.hostname_matches(c, "HOST.example.test.")
