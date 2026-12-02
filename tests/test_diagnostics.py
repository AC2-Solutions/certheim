"""Configuration self-checks (diagnostics.py) - the health-check battery the
admin UI runs on demand and the support bundle embeds. Community tier."""
import io
import json
import os
import pathlib
import sys
import tempfile
import time
import zipfile

import pytest

pytestmark = pytest.mark.tier(0)

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "backend"))

import envcompat  # noqa: E402

ADMIN = "CN=TEST.ADMIN.0000000001,OU=PKI,O=Example,C=US"
USER = "CN=TEST.USER.0000000002,OU=PKI,O=Example,C=US"


def cac(dn):
    return {"X-Client-Verify": "SUCCESS", "X-Client-DN": dn, "X-Client-Serial": "S1"}


@pytest.fixture(scope="module")
def env():
    tmp = tempfile.mkdtemp(prefix="diag-")
    if not (envcompat.getenv("CERTHEIM_DB_URL")
            or envcompat.getenv("CERTHEIM_DB_BACKEND", "").lower() in ("postgres", "postgresql")):
        os.environ["CERTHEIM_DB_PATH"] = os.path.join(tmp, "jobs.db")
    os.environ["CERTHEIM_ENV"] = os.path.join(tmp, "absent.env")
    os.environ["CERTHEIM_BOOTSTRAP_FIRST_ADMIN"] = "1"
    import app as appmod
    appmod.app.config.update(TESTING=True)
    c = appmod.app.test_client()
    c.get("/api/me", headers=cac(ADMIN))
    c.get("/api/me", headers=cac(USER))
    yield {"app": appmod, "client": c, "tmp": tmp}


def _report(env):
    import diagnostics
    return diagnostics.run_all(env["app"].get_setting, env["app"].db)


def _by_id(report):
    return {c["id"]: c for c in report["checks"]}


def test_report_shape_and_never_raises(env):
    report = _report(env)
    assert report["overall"] in ("ok", "warn", "error", "fail")
    assert report["checks"], "no checks ran"
    for c in report["checks"]:
        assert c["status"] in ("ok", "warn", "fail", "skip", "error")
        assert c["id"] and c["summary"]


def test_core_checks_pass_on_healthy_fixture(env):
    checks = _by_id(_report(env))
    assert checks["database"]["status"] == "ok"
    # test env keeps the bootstrap flag on with users present -> the check
    # must call it out as set-but-INERT (it only fires on an empty user table)
    assert checks["auth"]["status"] == "warn"
    assert "BOOTSTRAP" in checks["auth"]["summary"]
    assert "inert" in checks["auth"]["summary"]
    # no email config in the fixture -> warn with guidance, not a crash
    assert checks["email"]["status"] == "warn"


def test_scheduler_marker_lifecycle(env):
    import routes_admin
    # never ran -> warn
    assert _by_id(_report(env))["scheduler"]["status"] == "warn"
    # running the pass records the marker -> ok
    routes_admin.run_expiry_warnings()
    assert _by_id(_report(env))["scheduler"]["status"] == "ok"
    # stale marker -> warn again
    env["app"].set_setting("last_expiry_warn_at", str(time.time() - 3 * 86400))
    c = _by_id(_report(env))["scheduler"]
    assert c["status"] == "warn" and "days ago" in c["summary"]


def test_stuck_jobs_detected(env):
    with env["app"].db() as conn:
        conn.execute(
            "INSERT INTO jobs (id, requester_dn, target_host, status, "
            "created_at, csr_pem) VALUES (?,?,?,?,?,?)",
            ("diagjob01", USER, "old.example.com", "pending",
             time.time() - 10 * 86400, "-"))
    try:
        c = _by_id(_report(env))["stuck-jobs"]
        assert c["status"] == "warn" and "pending" in c["summary"]
    finally:
        with env["app"].db() as conn:
            conn.execute("DELETE FROM jobs WHERE id = 'diagjob01'")
    assert _by_id(_report(env))["stuck-jobs"]["status"] == "ok"


def test_local_auth_without_admin_password_fails(env):
    env["app"].set_setting("auth_mode", "local")
    try:
        c = _by_id(_report(env))["auth"]
        assert c["status"] == "fail" and "password" in c["summary"]
    finally:
        env["app"].set_setting("auth_mode", "mtls")


def test_endpoint_admin_only_and_bundle_embeds(env):
    c = env["client"]
    assert c.get("/api/admin/diagnostics", headers=cac(USER)).status_code == 403
    r = c.get("/api/admin/diagnostics", headers=cac(ADMIN))
    assert r.status_code == 200
    assert r.get_json()["checks"]
    # bundle carries the same report
    r = c.get("/api/admin/support-bundle", headers=cac(ADMIN))
    assert r.status_code == 200
    z = zipfile.ZipFile(io.BytesIO(r.data))
    assert "diagnostics.json" in z.namelist()
    assert "diagnostics.txt" in z.namelist()
    diag = json.loads(z.read("diagnostics.json"))
    assert diag["checks"] and diag["overall"] in ("ok", "warn", "error", "fail")


def test_no_secret_material_in_output(env):
    env["app"].set_setting("openbao_addr", "https://vault.example.com")
    env["app"].set_setting("signing_default_backend", "manual")
    blob = json.dumps(_report(env))
    for needle in ("password_hash", "-----BEGIN", "glpat-", "xoxb-"):
        assert needle not in blob


# --- pass heartbeats, the new automation checks, and the watchdog -----------

def _clear_pass_state(env):
    for name in ("expiry_warn", "auto_renew", "deliver"):
        for f in ("started", "ok", "error", "result"):
            env["app"].set_setting(f"pass_{name}_{f}", "")
    for k in ("health_watchdog_since", "health_watchdog_state",
              "health_watchdog_alerted_at", "last_expiry_warn_at"):
        env["app"].set_setting(k, "")


def test_pass_heartbeat_records_success_and_failure(env):
    import diagnostics
    _clear_pass_state(env)
    g, s = env["app"].get_setting, env["app"].set_setting
    assert diagnostics.pass_status(g, "auto-renew")["state"] == "never"
    diagnostics.pass_started(s, "auto-renew")
    diagnostics.pass_finished(s, "auto-renew", result=(1, 0, 0))
    st = diagnostics.pass_status(g, "auto-renew")
    assert st["state"] == "ok" and st["age"] < 5
    # a crash after a good run is "failing", with the reason
    s("pass_auto_renew_started", str(time.time() + 1))
    diagnostics.pass_finished(s, "auto-renew", error=RuntimeError("db locked"))
    st = diagnostics.pass_status(g, "auto-renew")
    assert st["state"] == "failing" and "db locked" in st["error"]
    # the next clean run clears it
    diagnostics.pass_started(s, "auto-renew")
    diagnostics.pass_finished(s, "auto-renew", result=(0, 0, 0))
    assert diagnostics.pass_status(g, "auto-renew")["state"] == "ok"
    # and an old success goes stale
    s("pass_auto_renew_ok", str(time.time() - 3 * 86400))
    s("pass_auto_renew_started", str(time.time() - 3 * 86400))
    assert diagnostics.pass_status(g, "auto-renew")["state"] == "stale"


def test_decorated_pass_records_heartbeat_and_failure(env):
    import diagnostics
    import routes_admin
    _clear_pass_state(env)
    g = env["app"].get_setting
    routes_admin.run_expiry_warnings()          # decorated at its definition
    assert diagnostics.pass_status(g, "expiry-warn")["state"] == "ok"
    env["app"].run_expiry_warnings()            # the timer's entrypoint: same function
    assert diagnostics.pass_status(g, "expiry-warn")["state"] == "ok"

    @diagnostics.heartbeat("auto-renew")
    def boom():
        raise RuntimeError("signing backend exploded")

    with pytest.raises(RuntimeError):
        boom()                                   # the error still propagates
    st = diagnostics.pass_status(g, "auto-renew")
    assert st["state"] == "failing" and "exploded" in st["error"]

    @diagnostics.heartbeat("auto-renew")
    def fine():
        return (1, 0, 0)

    assert fine() == (1, 0, 0)
    assert diagnostics.pass_status(g, "auto-renew")["state"] == "ok"


def test_premium_pass_checks_skip_when_absent_or_off(env, monkeypatch):
    import diagnostics
    _clear_pass_state(env)
    monkeypatch.setattr(diagnostics, "_module_present", lambda name: False)
    checks = _by_id(_report(env))
    for cid in ("auto-renew-pass", "delivery-pass", "renewals", "alert-channel"):
        assert checks[cid]["status"] == "skip", cid
    # present but switched off / nothing configured: still not a warning
    monkeypatch.setattr(diagnostics, "_module_present", lambda name: True)
    env["app"].set_setting("auto_renew_enabled", "0")
    checks = _by_id(_report(env))
    assert checks["auto-renew-pass"]["status"] == "skip"
    assert checks["delivery-pass"]["status"] == "skip"


def test_auto_renew_pass_check_when_enabled(env, monkeypatch):
    import diagnostics
    _clear_pass_state(env)
    monkeypatch.setattr(diagnostics, "_module_present", lambda name: True)
    env["app"].set_setting("auto_renew_enabled", "1")
    try:
        c = _by_id(_report(env))["auto-renew-pass"]
        assert c["status"] == "warn" and "ever recorded" in c["summary"]
        diagnostics.heartbeat("auto-renew")(lambda: (0, 0, 0))()
        assert _by_id(_report(env))["auto-renew-pass"]["status"] == "ok"
        env["app"].set_setting("pass_auto_renew_ok", str(time.time() - 3 * 86400))
        env["app"].set_setting("pass_auto_renew_started", str(time.time() - 3 * 86400))
        c = _by_id(_report(env))["auto-renew-pass"]
        assert c["status"] == "warn" and "hours ago" in c["summary"]
    finally:
        env["app"].set_setting("auto_renew_enabled", "0")


def test_deliveries_check_reads_real_tables(env):
    """The check used to query a table that never existed and always skipped."""
    import diagnostics
    with env["app"].db() as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS delivery_state (job_id TEXT,"
                     " destination_id INTEGER, status TEXT, detail TEXT,"
                     " attempts INTEGER DEFAULT 0, next_attempt REAL,"
                     " delivered_at REAL, verified_at REAL, updated_at REAL)")
        conn.execute("INSERT INTO jobs (id, requester_dn, target_host, status,"
                     " created_at, csr_pem) VALUES (?,?,?,?,?,?)",
                     ("diagdeliv01", USER, "web.example.com", "issued", time.time(), "-"))
        conn.execute("INSERT INTO delivery_state (job_id, destination_id, status)"
                     " VALUES ('diagdeliv01', 1, 'abandoned')")
    try:
        c = diagnostics.check_deliveries(env["app"].get_setting, env["app"].db)
        assert c["status"] == "warn" and "1 destination" in c["summary"]
        with env["app"].db() as conn:
            conn.execute("UPDATE delivery_state SET status='delivered'"
                         " WHERE job_id='diagdeliv01'")
        c = diagnostics.check_deliveries(env["app"].get_setting, env["app"].db)
        assert c["status"] == "ok"
    finally:
        with env["app"].db() as conn:
            conn.execute("DELETE FROM delivery_state WHERE job_id='diagdeliv01'")
            conn.execute("DELETE FROM jobs WHERE id='diagdeliv01'")


def test_watchdog_alerts_on_dead_pass_renotifies_and_recovers(env, monkeypatch):
    import diagnostics
    _clear_pass_state(env)
    g, s, db = env["app"].get_setting, env["app"].set_setting, env["app"].db
    monkeypatch.setattr(diagnostics, "_module_present", lambda name: True)
    monkeypatch.setattr(diagnostics, "_watchdog_recipients",
                        lambda get_setting, db: ["ops@example.com"])
    s("auto_renew_enabled", "1")
    mails = []

    def send(to, subj, body):
        mails.append((subj, body))
        return True

    t0 = time.time()
    try:
        # fresh install: nothing has run yet, and that is not an alarm
        assert diagnostics.watchdog(g, s, db, current="expiry-warn", now=t0, send=send) == []
        assert not mails
        # both passes run once, then auto-renew stops for three days
        for name in ("expiry-warn", "auto-renew"):
            s(diagnostics._key(name, "started"), str(t0))
            s(diagnostics._key(name, "ok"), str(t0))
        t1 = t0 + 3 * 86400
        s(diagnostics._key("expiry-warn", "ok"), str(t1))
        probs = diagnostics.watchdog(g, s, db, current="expiry-warn", now=t1, send=send)
        assert len(probs) == 1 and probs[0].startswith("auto-renew pass last completed")
        assert len(mails) == 1 and "not running" in mails[0][0]
        assert "auto-renew pass" in mails[0][1]
        # still dead an hour later: no second email; a day later: reminder
        diagnostics.watchdog(g, s, db, current="expiry-warn", now=t1 + 3600, send=send)
        assert len(mails) == 1
        s(diagnostics._key("expiry-warn", "ok"), str(t1 + 86400))
        diagnostics.watchdog(g, s, db, current="expiry-warn", now=t1 + 86400, send=send)
        assert len(mails) == 2
        # it comes back: one recovery notice, then quiet
        t2 = t1 + 86400 + 60
        s(diagnostics._key("auto-renew", "ok"), str(t2))
        assert diagnostics.watchdog(g, s, db, current="expiry-warn", now=t2, send=send) == []
        assert len(mails) == 3 and "recovered" in mails[2][0]
        diagnostics.watchdog(g, s, db, current="expiry-warn", now=t2 + 60, send=send)
        assert len(mails) == 3
    finally:
        s("auto_renew_enabled", "0")
        _clear_pass_state(env)


def test_watchdog_reports_a_pass_that_never_starts(env, monkeypatch):
    import diagnostics
    _clear_pass_state(env)
    g, s, db = env["app"].get_setting, env["app"].set_setting, env["app"].db
    monkeypatch.setattr(diagnostics, "_module_present", lambda name: True)
    s("auto_renew_enabled", "1")
    t0 = time.time()
    try:
        diagnostics.watchdog(g, s, db, current="expiry-warn", now=t0, send=lambda *a: True)
        # three days of expiry-warn runs and auto-renew has still never run
        s(diagnostics._key("expiry-warn", "ok"), str(t0 + 3 * 86400))
        probs = diagnostics.watchdog_problems(g, db, current="expiry-warn",
                                              now=t0 + 3 * 86400)
        assert probs == ["auto-renew pass has never run"]
    finally:
        s("auto_renew_enabled", "0")
        _clear_pass_state(env)
