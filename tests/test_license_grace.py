"""License expiry must not take certificate automation down on the same day.

An expired license keeps working for a grace period (length from the signed
payload, capped), every surface says it has expired, and the admins are
emailed before expiry, daily during the grace period and once when it ends.
"""
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "backend"))

import envcompat  # noqa: E402

DAY = 86400


@pytest.fixture(scope="module")
def env():
    tmp = tempfile.mkdtemp(prefix="licgrace-")
    if not (envcompat.getenv("CERTHEIM_DB_URL")
            or envcompat.getenv("CERTHEIM_DB_BACKEND", "").lower() in ("postgres", "postgresql")):
        os.environ["CERTHEIM_DB_PATH"] = os.path.join(tmp, "jobs.db")
    os.environ["CERTHEIM_ENV"] = os.path.join(tmp, "absent.env")
    priv, pub = os.path.join(tmp, "vendor.key"), os.path.join(tmp, "vendor.pem")
    subprocess.run(["openssl", "genrsa", "-out", priv, "2048"], capture_output=True)
    subprocess.run(["openssl", "rsa", "-in", priv, "-pubout", "-out", pub],
                   capture_output=True)
    import app as appmod
    appmod.app.config.update(TESTING=True)
    yield {"app": appmod, "priv": priv, "pub": open(pub).read()}


@pytest.fixture()
def lic(env, monkeypatch):
    """install(days, **payload) puts a signed license in place that expires
    `days` from now (negative = already expired)."""
    import licensing
    monkeypatch.setenv("CERTHEIM_LICENSE_PUBKEY", env["pub"])
    state = {"blob": None}
    monkeypatch.setattr(licensing, "_raw_license", lambda: state["blob"])

    def install(days, **extra):
        payload = {"customer": "Test Customer", "edition": "commercial",
                   "entitlements": [], "issued": int(time.time()) - 400 * DAY,
                   "expires": int(time.time() + days * DAY), **extra}
        pb = licensing.b64u(json.dumps(payload, separators=(",", ":"), sort_keys=True))
        sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", env["priv"]],
                             input=pb.encode(), capture_output=True).stdout
        state["blob"] = f"{pb}.{licensing.b64u(sig)}"
        licensing.reset_cache()
        return payload

    yield install
    licensing.reset_cache()


def test_valid_license_is_unchanged(lic):
    import licensing
    lic(200)
    i = licensing.info()
    assert i["valid"] and not i["in_grace"] and not i["expired"] and i["reason"] == "ok"
    assert licensing.alert_state() is None            # outside the first tier


def test_expired_license_keeps_working_through_the_grace_period(lic):
    import licensing
    lic(-3)
    i = licensing.info()
    assert i["valid"] and i["licensed"] and i["edition"] == "commercial"
    assert i["in_grace"] and i["expired"] and "grace" in i["reason"]
    assert any("expired on" in w and "grace period" in w for w in i["warnings"])
    n = licensing.expiry_notice(60)
    assert n["in_grace"] and n["days_left"] == 0 and n["grace_days_left"] == 11


def test_license_lapses_when_the_grace_period_ends(lic):
    import licensing
    lic(-(licensing.GRACE_DAYS_DEFAULT + 1))
    i = licensing.info()
    assert not i["valid"] and i["edition"] == "community"
    assert i["reason"] == "license expired"
    assert licensing.expiry_notice(60) is None


def test_grace_length_comes_from_the_signed_payload_and_is_capped(lic):
    import licensing
    lic(-1, grace_days=0)                    # vendor opted this license out
    assert not licensing.info()["valid"]
    lic(-20, grace_days=30)                  # vendor extended it
    assert licensing.info()["in_grace"]
    lic(-(licensing.GRACE_DAYS_MAX + 1), grace_days=3650)   # capped
    assert not licensing.info()["valid"]
    lic(-5, grace_days="nonsense")           # unreadable -> default
    assert licensing.info()["in_grace"]


def test_alert_state_phases_and_keys(lic):
    import licensing
    lic(45)
    a = licensing.alert_state()
    assert a["phase"] == "expiring" and a["key"].endswith(":60") and a["days_left"] == 45
    lic(6.5)
    b = licensing.alert_state()
    assert b["phase"] == "expiring" and b["key"].endswith(":7")
    lic(-2)
    g = licensing.alert_state()
    assert g["phase"] == "grace" and g["days_left"] == 12 and ":grace:12" in g["key"]
    lic(-40)
    z = licensing.alert_state()
    assert z["phase"] == "lapsed" and z["key"].endswith(":lapsed")
    for st in (a, g, z):
        subj, body = licensing.alert_message(st)
        assert "[Certheim]" in subj and "Admin -> License" in body
    assert "URGENT" in licensing.alert_message(g)[0]
    assert "has stopped" in licensing.alert_message(z)[0]


def test_expiry_alert_is_sent_once_per_step_and_retried_if_unsent(env, lic, monkeypatch):
    import diagnostics
    import routes_admin
    env["app"].set_setting("license_alert_key", "")
    monkeypatch.setattr(diagnostics, "_watchdog_recipients",
                        lambda get_setting, db: ["admin@example.com"])
    mails, ok = [], {"send": False}

    def send(to, subj, body):
        if ok["send"]:
            mails.append(subj)
        return ok["send"]

    monkeypatch.setattr(diagnostics, "_send_mail", send)
    lic(10)
    assert routes_admin.license_expiry_alert() is None      # email down: not consumed
    ok["send"] = True
    assert routes_admin.license_expiry_alert() == "expiring"
    assert routes_admin.license_expiry_alert() is None      # same tier: once
    assert len(mails) == 1 and "expires in 10 days" in mails[0]
    lic(-1)                                                  # expired: grace, daily
    assert routes_admin.license_expiry_alert() == "grace"
    assert routes_admin.license_expiry_alert() is None
    lic(-2)
    assert routes_admin.license_expiry_alert() == "grace"
    lic(-30)
    assert routes_admin.license_expiry_alert() == "lapsed"
    assert routes_admin.license_expiry_alert() is None
    assert len(mails) == 4
    # and it rides the daily expiry-warning pass
    env["app"].set_setting("license_alert_key", "")
    routes_admin.run_expiry_warnings()
    assert len(mails) == 5


def test_diagnostics_flags_a_license_in_grace(env, lic):
    import diagnostics
    lic(-4)
    c = diagnostics.check_license(env["app"].get_setting, env["app"].db)
    assert c["status"] == "error" and "grace period ends in" in c["summary"]
