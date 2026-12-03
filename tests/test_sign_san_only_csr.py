"""A SAN-only CSR must be signable through OpenBao.

ACME clients (cert-manager, Caddy, certbot with newer defaults) send a CSR
with an empty subject and the names in subjectAltName. A PKI role that takes
the common name from the CSR rejects that with "the common_name field is
required", so the signer names the first DNS SAN as the common name.
"""
import pathlib
import subprocess
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "backend"))

import sign  # noqa: E402


def _csr(tmp_path, subject, sans):
    key = tmp_path / "k.pem"
    subprocess.run(["openssl", "genrsa", "-out", str(key), "2048"],
                   capture_output=True, check=True)
    out = subprocess.run(
        ["openssl", "req", "-new", "-key", str(key), "-subj", subject,
         "-addext", "subjectAltName=" + ",".join("DNS:" + s for s in sans)],
        capture_output=True, text=True, check=True)
    return out.stdout


@pytest.fixture()
def openbao(monkeypatch):
    sent = []
    monkeypatch.setattr(sign, "_openbao_addr_mount", lambda: ("https://bao.test", "pki"))
    monkeypatch.setattr(sign, "_openbao_login", lambda addr: "tok")
    monkeypatch.setattr(sign, "_obo_token", lambda addr, tok, actor: tok)

    def fake_http(url, payload=None, token=None, **kw):
        sent.append(payload)
        return {"data": {"certificate": "CERT", "issuing_ca": "CA"}}

    monkeypatch.setattr(sign, "_http", fake_http)
    return sent


def test_csr_name_parsing(tmp_path):
    assert sign._csr_cn_and_sans(_csr(tmp_path, "/", ["b.example.com", "a.example.com"])) == (
        "", ["b.example.com", "a.example.com"])
    assert sign._csr_cn_and_sans(_csr(tmp_path, "/O=Example/CN=web.example.com",
                                      ["web.example.com"])) == (
        "web.example.com", ["web.example.com"])
    assert sign._csr_cn_and_sans("not a csr") == ("", [])


def test_san_only_csr_gets_first_san_as_common_name(tmp_path, openbao):
    csr = _csr(tmp_path, "/", ["app.example.com", "www.example.com"])
    r = sign._sign_openbao(csr, {"openbao_role": "web"})
    assert r.cert_pem == "CERT"
    assert openbao[-1]["common_name"] == "app.example.com"
    assert openbao[-1]["csr"] == csr              # SANs still come from the CSR


def test_csr_with_a_common_name_is_sent_unchanged(tmp_path, openbao):
    csr = _csr(tmp_path, "/CN=web.example.com", ["web.example.com"])
    sign._sign_openbao(csr, {"openbao_role": "web", "max_ttl": 3600})
    assert "common_name" not in openbao[-1]
    assert openbao[-1]["ttl"] == "3600s"


def test_unparseable_csr_is_left_to_the_ca(openbao):
    sign._sign_openbao("garbage", {})
    assert "common_name" not in openbao[-1]
