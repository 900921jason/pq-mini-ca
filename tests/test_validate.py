"""Our validator against the expected result of every differential scenario."""
import pytest

from pqca import validate
from tests.scenarios import build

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


def test_ip_san_does_not_match_dns_and_vice_versa(tmp_path):
    from pqca import algs
    from pqca.ca import CertificateAuthority
    root = CertificateAuthority.create_root(tmp_path / "r", "R", "p256")
    c = root.issue(algs.generate_key("p256").public_key(), "tls-server", "x",
                   sans=["10.0.0.1", "host.example.test"])
    assert validate.hostname_matches(c, "10.0.0.1")
    assert not validate.hostname_matches(c, "10.0.0.2")
    assert validate.hostname_matches(c, "HOST.example.test.")
