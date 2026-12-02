"""diagnostics.py - configuration self-checks for supportability.

Runs a battery of read-only(ish) health checks against the live deployment and
returns structured results. Two consumers:

  * GET /api/admin/diagnostics - the admin UI's "Run health check" button, so
    an operator sees obvious misconfigurations (broken scheduler, unconfigured
    email, expired license, unreachable signing backend) BEFORE opening a
    support ticket, and
  * the support bundle - results are embedded as diagnostics.json + a
    human-readable summary, so a ticket that does get opened arrives with the
    obvious causes already ruled in or out.

Design rules: every check is exception-proofed (a diagnostics failure must
never 500 or block a bundle), no check output may contain secret material
(reuse only key NAMES / hostnames / counts), premium-only surfaces are probed
via import/table guards so the same module runs on every edition, and network
probes use short timeouts (5s) against endpoints the app is already configured
to talk to - nothing new is contacted.

Statuses: ok | warn | fail | skip | error.  `overall` is the worst status
present (fail > error > warn > ok; skip is neutral).
"""
import os
import shutil
import socket
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

import envcompat

_SEVERITY = {"ok": 0, "skip": 0, "warn": 1, "error": 2, "fail": 3}

# Scheduler staleness: the expiry-warn pass is expected at least daily on every
# supported install (systemd timer / K8s CronJob); double it for slack.
STALE_PASS_SECONDS = 48 * 3600
STUCK_JOB_SECONDS = 7 * 24 * 3600


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _result(check_id, category, status, summary, hint=None):
    out = {"id": check_id, "category": category, "status": status,
           "summary": summary[:300]}
    if hint:
        out["hint"] = hint[:300]
    return out


def _table_exists(db, name):
    try:
        with db() as conn:
            try:
                r = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
                    (name,)).fetchone()
            except Exception:               # postgres backend
                r = conn.execute(
                    "SELECT tablename FROM pg_tables WHERE schemaname='public' "
                    "AND tablename=?", (name,)).fetchone()
        return r is not None
    except Exception:
        return False


def _columns(db, table):
    try:
        import db as dbx
        with db() as conn:
            return set(dbx.table_columns(conn, table))
    except Exception:                       # noqa: BLE001
        return set()


def _module_present(name):
    """Is an edition module shipped in this build? (find_spec, not import:
    importing has side effects and the lower editions omit premium modules.)"""
    try:
        import importlib.util
        return importlib.util.find_spec(name) is not None
    except Exception:                       # noqa: BLE001
        return False


def _truthy(v):
    return str(v or "").strip().lower() in ("1", "true", "yes", "on")


# ---------------------------------------------------------------------------
# Pass heartbeats. Every background pass records when it started, when it last
# finished cleanly, and its last error, so a stopped or crashing pass is
# visible instead of looking like "nothing needed doing".
# ---------------------------------------------------------------------------
# name -> seconds after which a pass with no clean run is overdue. The
# auto-renew and expiry passes are at least daily on every supported install;
# delivery runs every few minutes.
PASS_MAX_AGE = {
    "expiry-warn": 48 * 3600,
    "auto-renew": 48 * 3600,
    "deliver": 2 * 3600,
}


def _key(name, field):
    return "pass_%s_%s" % (name.replace("-", "_"), field)


def pass_started(set_setting, name):
    try:
        set_setting(_key(name, "started"), str(time.time()))
    except Exception:                       # noqa: BLE001 - never break the pass
        pass


def pass_finished(set_setting, name, result=None, error=None):
    try:
        if error is None:
            set_setting(_key(name, "ok"), str(time.time()))
            set_setting(_key(name, "error"), "")
            set_setting(_key(name, "result"), str(result)[:200])
        else:
            set_setting(_key(name, "error"),
                        ("%s: %s" % (error.__class__.__name__, error))[:200])
    except Exception:                       # noqa: BLE001
        pass


def pass_status(get_setting, name, now=None):
    """{state, age, error} for one pass. state: ok | never | stale | failing."""
    now = time.time() if now is None else now

    def _f(field):
        try:
            return float(get_setting(_key(name, field)) or 0)
        except (TypeError, ValueError):
            return 0.0
    ok_at, started = _f("ok"), _f("started")
    err = (get_setting(_key(name, "error")) or "").strip()
    age = (now - ok_at) if ok_at else None
    if err and started >= ok_at:
        state = "failing"
    elif not ok_at:
        state = "never"
    elif age > PASS_MAX_AGE.get(name, 48 * 3600):
        state = "stale"
    else:
        state = "ok"
    return {"state": state, "age": age, "error": err}


def heartbeat(name):
    """Decorator for a background-pass entrypoint: record its heartbeat, then
    let it check on the other passes (see watchdog below). The app module is
    resolved at call time, when the pass is running inside it anyway."""
    import functools

    def deco(fn):
        @functools.wraps(fn)
        def wrap(*a, **k):
            try:
                import app as _app
                gs, ss, dbf = _app.get_setting, _app.set_setting, _app.db
            except Exception:               # noqa: BLE001 - never block the pass
                return fn(*a, **k)
            pass_started(ss, name)
            try:
                r = fn(*a, **k)
            except Exception as e:
                pass_finished(ss, name, error=e)
                raise
            pass_finished(ss, name, result=r)
            try:
                watchdog(gs, ss, dbf, current=name)
            except Exception:               # noqa: BLE001 - never fail the pass
                pass
            return r
        return wrap
    return deco


def _pass_check(get_setting, check_id, name, label, hint):
    st = pass_status(get_setting, name)
    if st["state"] == "ok":
        return _result(check_id, "automation", "ok",
                       "%s pass ran %.1f hours ago" % (label, st["age"] / 3600))
    if st["state"] == "failing":
        return _result(check_id, "automation", "error",
                       "%s pass is failing: %s" % (label, st["error"][:160]), hint)
    if st["state"] == "never":
        return _result(check_id, "automation", "warn",
                       "no %s pass has ever recorded a run" % label, hint)
    return _result(check_id, "automation", "warn",
                   "%s pass last ran %.1f hours ago" % (label, st["age"] / 3600),
                   hint)


def _http_reachable(url, timeout=5):
    """(reachable, note). Any HTTP status counts as reachable - we're testing
    the network path + TLS, not the endpoint's semantics."""
    try:
        req = urllib.request.Request(url, method="GET",
                                     headers={"User-Agent": "certheim-diagnostics"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return True, "HTTP %s" % r.status
    except urllib.error.HTTPError as e:
        return True, "HTTP %s" % e.code
    except Exception as e:                  # noqa: BLE001
        return False, str(e)[:120]


# --- individual checks -------------------------------------------------------

def check_database(get_setting, db):
    """DB reachable and WRITABLE (a read-only filesystem or lost PVC mount is a
    classic 'everything 500s' cause)."""
    probe_key = "diagnostics_probe"
    with db() as conn:
        conn.execute(
            "INSERT INTO app_settings (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (probe_key, _now()))
        conn.execute("DELETE FROM app_settings WHERE key = ?", (probe_key,))
    return _result("database", "core", "ok", "database reachable and writable")


def check_disk_space(get_setting, db):
    """Free space where the DB lives - sqlite corrupts workflows long before
    ENOSPC by failing WAL writes."""
    path = envcompat.getenv("CERTHEIM_DB_PATH", "/var/lib/certheim/jobs.db")
    d = os.path.dirname(path) or "."
    if not os.path.isdir(d):
        return _result("disk-space", "core", "skip",
                       "data directory not present (external DB backend)")
    usage = shutil.disk_usage(d)
    free_pct = usage.free * 100.0 / usage.total if usage.total else 0
    free_gb = usage.free / (1024 ** 3)
    label = "%.1f GB free (%.0f%%) at %s" % (free_gb, free_pct, d)
    if free_pct < 3 or free_gb < 0.2:
        return _result("disk-space", "core", "fail", label,
                       "the database will start failing writes - free space now")
    if free_pct < 10 or free_gb < 1:
        return _result("disk-space", "core", "warn", label,
                       "under 10% free - plan cleanup or growth")
    return _result("disk-space", "core", "ok", label)


def check_email(get_setting, db):
    """Email delivery configured - expiry warnings, signup links and alerts all
    silently go nowhere without it."""
    import notify
    if notify.is_enabled():
        return _result("email", "notifications", "ok",
                       "email delivery is configured and enabled")
    reason = ""
    try:
        reason = notify.disabled_reason() or ""
    except Exception:                       # noqa: BLE001
        pass
    return _result("email", "notifications", "warn",
                   "email delivery is DISABLED%s" % (
                       " (%s)" % reason[:120] if reason else ""),
                   "expiry warnings and account emails cannot be sent; "
                   "configure Admin -> Email")


def check_auth(get_setting, db):
    """Auth mode sanity: a local-auth install with no password-capable admin is
    locked out one session-expiry from now; a lingering bootstrap flag grants
    admin to the first stranger who logs in."""
    mode = (get_setting("auth_mode") or "mtls").strip().lower()
    if mode == "local":
        with db() as conn:
            n = conn.execute(
                "SELECT COUNT(*) FROM users WHERE is_admin = 1 "
                "AND password_hash IS NOT NULL AND password_hash != ''"
            ).fetchone()[0]
        if n == 0:
            return _result("auth", "access", "fail",
                           "local auth mode but NO admin has a password set",
                           "you will be locked out at session expiry; set an "
                           "admin password or bootstrap one")
    if envcompat.getenv("CERTHEIM_BOOTSTRAP_FIRST_ADMIN", "") in ("1", "true", "on"):
        # The flag is self-disabling: both bootstrap paths only fire while the
        # users table is EMPTY, so on a populated install it is inert - the
        # risk is latent (a reset/lost data store would silently crown the
        # first identity to appear), not active.
        with db() as conn:
            total = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if total == 0:
            return _result("auth", "access", "ok",
                           "CERTHEIM_BOOTSTRAP_FIRST_ADMIN is set and waiting "
                           "to make the first account an admin (expected "
                           "during initial setup)")
        return _result("auth", "access", "warn",
                       "CERTHEIM_BOOTSTRAP_FIRST_ADMIN is still set (inert: "
                       "%d account(s) already exist)" % total,
                       "it only ever fires on an EMPTY user table, so it does "
                       "nothing today - but unset it so a reset or lost data "
                       "store can't silently make the first sign-in an admin")
    return _result("auth", "access", "ok", "auth mode '%s' looks sane" % mode)


def check_license(get_setting, db):
    """License validity + the edition/build mismatch that makes a paid license
    'do nothing' on a lower-tier image."""
    import build_mode
    import licensing
    info = licensing.info() or {}
    reason = (info.get("reason") or "")
    if info.get("in_grace"):
        try:
            left = max(0, int((float(info["grace_ends"]) - time.time()) / 86400))
        except (KeyError, TypeError, ValueError):
            left = 0
        return _result("license", "licensing", "error",
                       "license has EXPIRED; grace period ends in %d day(s)" % left,
                       "licensed features still work for now. When the grace "
                       "period ends, automated signing and renewal stop; "
                       "install a renewed license under Admin -> License")
    if "expired" in reason.lower():
        return _result("license", "licensing", "fail",
                       "license is EXPIRED",
                       "premium features are disabled; renew via your "
                       "customer portal")
    if info.get("edition_mismatch"):
        return _result("license", "licensing", "warn",
                       "license grants '%s' but this is the %s build" % (
                           info.get("edition"), info.get("build_edition")),
                       "upgrading means redeploying the matching edition image "
                       "(pull creds are in your license email), not just "
                       "installing the license")
    if info.get("licensed"):
        exp = info.get("expires")
        if exp:
            try:
                days = (float(exp) - time.time()) / 86400
                if days < 30:
                    return _result("license", "licensing", "warn",
                                   "license expires in %d day(s)" % max(0, int(days)),
                                   "renew before expiry to avoid a feature lapse")
            except (TypeError, ValueError):
                pass
        return _result("license", "licensing", "ok",
                       "license valid (%s edition)" % (info.get("edition") or "?"))
    if getattr(build_mode, "EDITION", "community") != "community":
        return _result("license", "licensing", "warn",
                       "%s build running without a license" % build_mode.EDITION,
                       reason or "premium features are locked until a license "
                       "is installed")
    return _result("license", "licensing", "ok",
                   "community build, no license required")


def check_signing_backend(get_setting, db):
    """The configured signing backend answers on the network - the most common
    'approve does nothing' cause is a dead/unreachable backend."""
    backend = (get_setting("signing_default_backend") or "manual").strip().lower()
    if backend in ("", "manual"):
        return _result("signing-backend", "issuance", "ok",
                       "manual signing (no backend to probe)")
    if backend == "openbao":
        addr = (get_setting("openbao_addr") or "").strip().rstrip("/")
        if not addr or "example.com" in addr:
            return _result("signing-backend", "issuance", "warn",
                           "openbao is the default backend but openbao_addr "
                           "is not configured")
        ok, note = _http_reachable(addr + "/v1/sys/health")
        return _result("signing-backend", "issuance", "ok" if ok else "warn",
                       "openbao at %s: %s" % (
                           urllib.parse.urlparse(addr).netloc, note),
                       None if ok else "signing requests will fail until the "
                       "backend is reachable (network/TLS trust/DNS)")
    if backend == "acme":
        url = (get_setting("acme_directory_url") or "").strip()
        if not url:
            return _result("signing-backend", "issuance", "warn",
                           "acme is the default backend but no directory URL is set")
        ok, note = _http_reachable(url)
        return _result("signing-backend", "issuance", "ok" if ok else "warn",
                       "ACME directory %s: %s" % (
                           urllib.parse.urlparse(url).netloc, note),
                       None if ok else "issuance will fail until the ACME "
                       "directory is reachable")
    return _result("signing-backend", "issuance", "ok",
                   "default backend '%s' (no generic probe)" % backend)


def check_scheduler(get_setting, db):
    """Background passes actually firing - a disabled timer/CronJob is the top
    silent failure (no warnings, no renewals, nobody notices until an outage)."""
    raw = get_setting("last_expiry_warn_at")
    if not raw:
        return _result("scheduler", "automation", "warn",
                       "no expiry-warning pass has ever recorded a run",
                       "check the certheim-expiry-warn timer / CronJob is "
                       "installed and enabled")
    try:
        age = time.time() - float(raw)
    except (TypeError, ValueError):
        return _result("scheduler", "automation", "error",
                       "last_expiry_warn_at is unreadable")
    if age > STALE_PASS_SECONDS:
        return _result("scheduler", "automation", "warn",
                       "expiry-warning pass last ran %.1f days ago" % (age / 86400),
                       "the scheduler looks broken - check the timer/CronJob")
    return _result("scheduler", "automation", "ok",
                   "expiry-warning pass ran %.1f hours ago" % (age / 3600))


def check_stuck_jobs(get_setting, db):
    """Requests sitting in 'pending' for over a week usually mean approvals are
    routing to nobody (or notifications are down - see the email check)."""
    cutoff = time.time() - STUCK_JOB_SECONDS
    with db() as conn:
        n = conn.execute(
            "SELECT COUNT(*) FROM jobs WHERE status = 'pending' "
            "AND created_at < ?", (cutoff,)).fetchone()[0]
    if n:
        return _result("stuck-jobs", "issuance", "warn",
                       "%d request(s) pending for more than 7 days" % n,
                       "check approver group membership and email delivery")
    return _result("stuck-jobs", "issuance", "ok", "no long-pending requests")


def check_auto_renew_pass(get_setting, db):
    """The auto-renew pass is firing (premium; skipped when the module is
    absent or auto-renew is switched off). A dead renewal timer is invisible
    until certificates start expiring."""
    if not _module_present("renew"):
        return _result("auto-renew-pass", "automation", "skip",
                       "automated renewal not present in this edition")
    if not _truthy(get_setting("auto_renew_enabled")):
        return _result("auto-renew-pass", "automation", "skip",
                       "automated renewal is switched off")
    return _pass_check(get_setting, "auto-renew-pass", "auto-renew", "auto-renew",
                       "check the certheim-auto-renew timer / CronJob is "
                       "installed, enabled and succeeding")


def _delivery_configured(db):
    """Is anything set up to be delivered? (Otherwise an idle delivery pass is
    not worth a warning.)"""
    try:
        with db() as conn:
            for sql in (
                    "SELECT 1 FROM destinations LIMIT 1",
                    "SELECT 1 FROM collection_members LIMIT 1",
                    "SELECT 1 FROM cert_templates WHERE COALESCE(delivery_backend,"
                    " 'none') NOT IN ('', 'none') LIMIT 1"):
                try:
                    if conn.execute(sql).fetchone():
                        return True
                except Exception:           # noqa: BLE001 - table/column absent
                    try:
                        conn.rollback()     # postgres: clear the failed statement
                    except Exception:       # noqa: BLE001
                        pass
    except Exception:                       # noqa: BLE001
        pass
    return False


def check_delivery_pass(get_setting, db):
    """The delivery pass is firing (premium; skipped when the engine is absent
    or nothing is configured for delivery)."""
    if not _module_present("deliver"):
        return _result("delivery-pass", "automation", "skip",
                       "delivery engine not present in this edition")
    if not _delivery_configured(db):
        return _result("delivery-pass", "automation", "skip",
                       "no delivery destinations or collections configured")
    return _pass_check(get_setting, "delivery-pass", "deliver", "delivery",
                       "check the certheim-deliver timer / CronJob is "
                       "installed, enabled and succeeding")


def check_deliveries(get_setting, db):
    """Deliveries that have not landed (premium; skipped when the delivery
    tables are absent): failed, abandoned or drifted (certificate, destination)
    pairs for certificates still in force, and collection members whose
    published version has not been delivered."""
    if not _table_exists(db, "delivery_state"):
        return _result("deliveries", "delivery", "skip",
                       "delivery engine not present in this edition")
    now = time.time()
    with db() as conn:
        pairs = conn.execute(
            "SELECT COUNT(*) FROM delivery_state s JOIN jobs j ON j.id = s.job_id"
            " WHERE j.status = 'issued' AND s.status IN"
            " ('failed', 'abandoned', 'drift') AND NOT EXISTS (SELECT 1 FROM"
            " jobs k WHERE k.renewed_from = j.id AND k.status = 'issued')"
            ).fetchone()[0]
    members = 0
    if "last_delivered_job_id" in _columns(db, "collection_members"):
        with db() as conn:
            members = conn.execute(
                "SELECT COUNT(*) FROM collection_members m JOIN jobs j"
                " ON j.id = m.published_job_id WHERE m.published_job_id IS NOT NULL"
                " AND m.published_job_id != COALESCE(m.last_delivered_job_id, '')"
                " AND j.created_at < ?", (now - 3600,)).fetchone()[0]
    if pairs or members:
        bits = []
        if pairs:
            bits.append("%d destination delivery(ies) failing" % pairs)
        if members:
            bits.append("%d collection member(s) not delivered" % members)
        return _result("deliveries", "delivery", "warn", "; ".join(bits),
                       "see Admin -> Automation -> Delivery and the collection "
                       "pages for per-target errors")
    return _result("deliveries", "delivery", "ok", "no outstanding delivery failures")


def check_renewals(get_setting, db):
    """Certificates whose automatic renewal is failing, or that nothing will
    renew and are already inside their renewal window (premium; skipped when
    automated renewal is absent or off)."""
    if not _module_present("renew"):
        return _result("renewals", "automation", "skip",
                       "automated renewal not present in this edition")
    if not _truthy(get_setting("auto_renew_enabled")):
        return _result("renewals", "automation", "skip",
                       "automated renewal is switched off")
    failing = 0
    if "renew_failures" in _columns(db, "jobs"):
        with db() as conn:
            failing = conn.execute(
                "SELECT COUNT(*) FROM jobs WHERE status = 'issued' AND"
                " expires_at > ? AND COALESCE(renew_failures, 0) > 0 AND"
                " auto_renewed_at IS NULL", (time.time(),)).fetchone()[0]
    uncovered = 0
    try:
        import renew
        if hasattr(renew, "coverage"):
            uncovered = sum(1 for c in renew.coverage()["certs"]
                            if c["state"] in ("manual", "waiting") and c["in_window"])
    except Exception:                       # noqa: BLE001 - best-effort signal
        pass
    if failing:
        return _result("renewals", "automation", "error",
                       "%d certificate(s) failing to renew automatically%s" % (
                           failing, ("; %d more not automated and due" % uncovered)
                           if uncovered else ""),
                       "see Admin -> Automation -> Renewals -> Coverage")
    if uncovered:
        return _result("renewals", "automation", "warn",
                       "%d certificate(s) due for renewal that nothing will "
                       "renew" % uncovered,
                       "see Admin -> Automation -> Renewals -> Coverage")
    return _result("renewals", "automation", "ok",
                   "no failing or uncovered renewals")


def check_alert_channel(get_setting, db):
    """Expiry alerts can reach someone (premium alerting; skipped when absent).
    With no email and no webhook subscribed, alerts are computed and dropped."""
    if not _module_present("alerts"):
        return _result("alert-channel", "notifications", "skip",
                       "inventory alerting not present in this edition")
    if str(get_setting("alerts_enabled") or "1").strip().lower() in (
            "0", "false", "no", "off"):
        return _result("alert-channel", "notifications", "skip",
                       "alerting is switched off")
    try:
        import alerts
        avail = getattr(alerts, "channel_available", None)
        ok = avail() if avail else None
    except Exception:                       # noqa: BLE001
        ok = None
    try:
        pending = int(get_setting("alerts_undelivered") or 0)
    except (TypeError, ValueError):
        pending = 0
    if ok is False or pending:
        return _result("alert-channel", "notifications", "warn",
                       "expiry alerts have no working channel%s" % (
                           " (%d held back)" % pending if pending else ""),
                       "configure Admin -> Email, or subscribe a webhook to "
                       "cert.expiring")
    if ok is None:
        return _result("alert-channel", "notifications", "skip",
                       "alert channel state unavailable")
    return _result("alert-channel", "notifications", "ok",
                   "expiry alerts have a working channel")


def check_helper(get_setting, db):
    """VM installs: the privileged helper must exist and be executable
    (container installs run helperless by design)."""
    # Container detection from env, NOT `import app`: importing app has side
    # effects (db path resolution, data-dir mkdir) that poison bare-process
    # unit tests and any context where the app isn't meant to boot.
    if envcompat.getenv("CERTHEIM_CONTAINER", "0").strip().lower() in ("1", "true", "on"):
        return _result("helper", "core", "skip", "container mode (no helper)")
    path = envcompat.getenv("CERTHEIM_HELPER_PATH",
                            "/opt/certheim/helper/certheim_helper.sh")
    if not os.path.exists(path):
        return _result("helper", "core", "warn",
                       "helper not found at %s" % path,
                       "on-host key generation and trust-store installs will fail")
    if not os.access(path, os.X_OK):
        return _result("helper", "core", "warn",
                       "helper at %s is not executable" % path)
    return _result("helper", "core", "ok", "helper present and executable")


def check_fleet_scan(get_setting, db):
    """Fleet inventory freshness (premium; skipped when absent/empty): a stale
    fleet means the external scanner stopped reporting."""
    if not _table_exists(db, "fleet_certs"):
        return _result("fleet-scan", "visibility", "skip",
                       "fleet inventory not present in this edition")
    with db() as conn:
        row = conn.execute(
            "SELECT COUNT(*), MAX(last_seen) FROM fleet_certs").fetchone()
    count, last_seen = row[0], row[1]
    if not count:
        return _result("fleet-scan", "visibility", "skip", "no fleet records")
    age = time.time() - float(last_seen or 0)
    if age > STALE_PASS_SECONDS:
        return _result("fleet-scan", "visibility", "warn",
                       "no fleet scan for %.1f days (%d records)" % (
                           age / 86400, count),
                       "the external cert scanner has stopped reporting")
    return _result("fleet-scan", "visibility", "ok",
                   "fleet scan current (%d records, last %.1f hours ago)" % (
                       count, age / 3600))


CHECKS = (
    check_database,
    check_disk_space,
    check_email,
    check_auth,
    check_license,
    check_signing_backend,
    check_scheduler,
    check_auto_renew_pass,
    check_delivery_pass,
    check_renewals,
    check_alert_channel,
    check_stuck_jobs,
    check_deliveries,
    check_helper,
    check_fleet_scan,
)


def run_all(get_setting, db):
    """Run every check, never raising. Returns the full report dict."""
    results = []
    for fn in CHECKS:
        cid = fn.__name__.replace("check_", "").replace("_", "-")
        try:
            results.append(fn(get_setting, db))
        except Exception as e:              # noqa: BLE001
            results.append(_result(cid, "core", "error",
                                   "check crashed: %s" % str(e)[:160]))
    worst = max((_SEVERITY.get(r["status"], 0) for r in results), default=0)
    overall = {0: "ok", 1: "warn", 2: "error", 3: "fail"}[worst]
    return {"generated_at": _now(), "overall": overall, "checks": results}


# ---------------------------------------------------------------------------
# Watchdog. The passes watch each other: at the end of every pass the others'
# heartbeats are checked, and a pass that has stopped or keeps crashing is
# emailed. This needs no extra timer or CronJob, so it behaves the same on a
# VM, in a container and on Kubernetes. (If EVERY pass stops, nothing in the
# app can notice; that case needs an external monitor on the metrics.)
# ---------------------------------------------------------------------------
_WATCHED = (
    ("expiry-warn", None),
    ("auto-renew", check_auto_renew_pass),
    ("deliver", check_delivery_pass),
)
WATCHDOG_RENOTIFY = 24 * 3600


def _watchdog_recipients(get_setting, db):
    raw = get_setting("alert_default_recipients") or ""
    to = [a.strip() for a in str(raw).split(",") if a.strip()]
    if to:
        return to
    try:
        with db() as conn:
            rows = conn.execute(
                "SELECT email FROM users WHERE is_admin = 1 AND is_active = 1"
                " AND email IS NOT NULL AND email != ''").fetchall()
        return sorted({r["email"].strip() for r in rows if r["email"].strip()})
    except Exception:                       # noqa: BLE001
        return []


def _send_mail(to, subject, body):
    try:
        import notify
        if not to or not notify.is_enabled():
            return False
        from email.message import EmailMessage
        msg = EmailMessage()
        try:
            frm = notify._config.get("from", "address").strip()
        except Exception:                   # noqa: BLE001
            frm = ""
        if frm:
            msg["From"] = frm
        msg["To"] = ", ".join(to)
        msg["Subject"] = subject
        msg.set_content(body)
        notify._send_message(msg, list(to))
        return True
    except Exception:                       # noqa: BLE001
        return False


def watchdog_problems(get_setting, db, current=None, now=None):
    """Passes (other than `current`, which is running right now) that are
    overdue or failing. A pass that has never recorded a run only counts once
    the watchdog itself has been watching for longer than that pass's allowed
    age, so a fresh install or an upgrade does not raise a false alarm."""
    now = time.time() if now is None else now
    try:
        since = float(get_setting("health_watchdog_since") or 0)
    except (TypeError, ValueError):
        since = 0.0
    out = []
    for name, gate in _WATCHED:
        if name == current:
            continue
        if gate is not None and gate(get_setting, db)["status"] == "skip":
            continue                        # feature absent / off / unused here
        st = pass_status(get_setting, name, now)
        if name == "expiry-warn" and st["state"] == "never":
            # heartbeat predates this pass's wrapper on upgraded installs
            try:
                legacy = float(get_setting("last_expiry_warn_at") or 0)
            except (TypeError, ValueError):
                legacy = 0.0
            if legacy and (now - legacy) <= PASS_MAX_AGE[name]:
                continue
        if st["state"] == "ok":
            continue
        if st["state"] == "never" and (not since or (now - since) <= PASS_MAX_AGE[name]):
            continue
        if st["state"] == "failing":
            out.append("%s pass is failing: %s" % (name, st["error"][:160]))
        elif st["state"] == "never":
            out.append("%s pass has never run" % name)
        else:
            out.append("%s pass last completed %.1f hours ago" % (
                name, st["age"] / 3600))
    return out


def watchdog(get_setting, set_setting, db, current=None, now=None, send=None):
    """State-based: email on healthy -> problem, again every WATCHDOG_RENOTIFY
    while it lasts, and once on recovery. Returns the list of problems."""
    now = time.time() if now is None else now
    send = send or _send_mail
    if not get_setting("health_watchdog_since"):
        set_setting("health_watchdog_since", str(now))
    problems = watchdog_problems(get_setting, db, current, now)
    prev = (get_setting("health_watchdog_state") or "ok").strip()
    try:
        last = float(get_setting("health_watchdog_alerted_at") or 0)
    except (TypeError, ValueError):
        last = 0.0
    to = _watchdog_recipients(get_setting, db)
    if problems:
        if prev != "fail" or (now - last) >= WATCHDOG_RENOTIFY:
            body = ("Certheim's background automation is not running as expected:"
                    "\n\n" + "\n".join("- " + p for p in problems) +
                    "\n\nWhile a pass is stopped, certificates are not renewed,"
                    " delivered or warned about. Check the certheim-* timers"
                    " (systemd) or CronJobs (Kubernetes) and their logs.\n")
            if send(to, "[Certheim] Background automation is not running", body):
                set_setting("health_watchdog_alerted_at", str(now))
            set_setting("health_watchdog_state", "fail")
    elif prev == "fail":
        send(to, "[Certheim] Background automation recovered",
             "All Certheim background passes are running again.\n")
        set_setting("health_watchdog_state", "ok")
    return problems


def to_text(report):
    """Human-readable rendering for the support bundle."""
    lines = ["Certheim configuration self-check",
             "Generated: %s" % report["generated_at"],
             "Overall:   %s" % report["overall"].upper(), ""]
    for r in report["checks"]:
        lines.append("[%-5s] %-16s %s" % (r["status"].upper(), r["id"], r["summary"]))
        if r.get("hint"):
            lines.append("        hint: %s" % r["hint"])
    return "\n".join(lines) + "\n"
