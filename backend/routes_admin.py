"""routes_admin blueprint - extracted from app.py (paths unchanged)."""
import db as dbx
from flask import Blueprint, abort, g, jsonify, request, session
import json, re, secrets, sqlite3, string, time, uuid
from pathlib import Path
import capabilities
import diagnostics
import notify
import csr_subject
from app import (  # noqa: E402
    DB_PATH, EMAIL_RE, GROUP_NAME_RE, ISSUED_DIR, JOB_ID_RE, KEY_NAME_RE, NAME_RE, _cn_from_dn, _group_by_id, _group_email, _group_owner_emails, _group_role, _normalize_cert_types, _normalize_name_part, _parse_helper_listing, _signer_recipients, _user_group_ids, _user_groups, _validate_email, audit, auth_mode, db, derive_username, fire_webhooks, get_setting, hash_password, log_event, password_policy_errors, require_admin, require_auth, require_csrf, run_helper, set_setting)
bp = Blueprint("admin", __name__)

# ============================================================
# Admin: users
# ============================================================
@bp.get("/api/admin/users")
@require_admin
def admin_list_users():
    with db() as conn:
        rows = conn.execute("""
            SELECT dn, cn, email, is_admin, is_active, username, auth_status,
                   first_name, last_name,
                   created_at, last_seen_at, notes
              FROM users
             ORDER BY last_seen_at DESC
        """).fetchall()
        # Each user's group memberships (so the user-edit modal can show + edit
        # all groups at once). owner_group_ids are not removable via that modal.
        member_groups, owner_groups = {}, {}
        for m in conn.execute("SELECT user_dn, group_id, role FROM user_groups").fetchall():
            member_groups.setdefault(m["user_dn"], []).append(m["group_id"])
            if m["role"] == "owner":
                owner_groups.setdefault(m["user_dn"], []).append(m["group_id"])
    log_event("admin_list_users", "ok", count=len(rows))
    return jsonify(users=[{
        "dn": r["dn"], "cn": r["cn"], "email": r["email"],
        "is_admin": bool(r["is_admin"]), "is_active": bool(r["is_active"]),
        "username": r["username"], "auth_status": r["auth_status"],
        "first_name": r["first_name"], "last_name": r["last_name"],
        "created_at": r["created_at"], "last_seen_at": r["last_seen_at"],
        "notes": r["notes"],
        "group_ids": member_groups.get(r["dn"], []),
        "owner_group_ids": owner_groups.get(r["dn"], []),
    } for r in rows])

@bp.put("/api/admin/users")
@require_admin
@require_csrf
def admin_update_user():
    """Update a user. DN is in the request body since it contains characters
    that are awkward in a URL path."""
    payload = request.get_json(silent=True) or {}
    target_dn = (payload.get("dn") or "").strip()
    if not target_dn or len(target_dn) > 512:
        return jsonify(error="invalid dn"), 400

    # Self-demotion footgun protection
    if target_dn == g.user["dn"] and "is_admin" in payload and not payload["is_admin"]:
        return jsonify(error="cannot remove your own admin status"), 400
    if target_dn == g.user["dn"] and "is_active" in payload and not payload["is_active"]:
        return jsonify(error="cannot deactivate yourself"), 400

    fields = {}
    if "is_admin" in payload:
        fields["is_admin"] = 1 if payload["is_admin"] else 0
    if "is_active" in payload:
        fields["is_active"] = 1 if payload["is_active"] else 0
    if "email" in payload:
        ok, email, err = _validate_email(payload["email"])
        if not ok:
            return jsonify(error=f"email: {err}"), 400
        fields["email"] = email
    if "notes" in payload:
        notes = payload["notes"]
        if notes is not None and not isinstance(notes, str):
            return jsonify(error="notes must be string"), 400
        if isinstance(notes, str) and len(notes) > 4096:
            return jsonify(error="notes too long (max 4KB)"), 400
        fields["notes"] = notes

    # First/last name edits regenerate the unified username (first.last). This
    # is the admin correction path - e.g. fixing an auto-parsed CAC name, or
    # backfilling names for an existing user so they get a proper username.
    regen_username = False
    new_first = new_last = None
    if "first_name" in payload:
        new_first = (payload["first_name"] or "").strip()[:64]
        fields["first_name"] = new_first or None
        regen_username = True
    if "last_name" in payload:
        new_last = (payload["last_name"] or "").strip()[:64]
        fields["last_name"] = new_last or None
        regen_username = True

    # Optional: set the user's full group membership in one save (the user-edit
    # modal's multi-group selector). Adds as 'member'; never removes an 'owner'
    # membership (those are managed from the group/owner side).
    group_ids = None
    if "group_ids" in payload:
        if not isinstance(payload["group_ids"], list):
            return jsonify(error="group_ids must be a list"), 400
        try:
            group_ids = {int(x) for x in payload["group_ids"]}
        except (TypeError, ValueError):
            return jsonify(error="group_ids must be integers"), 400

    if not fields and group_ids is None:
        return jsonify(error="no fields to update"), 400

    with db() as conn:
        # Validate BEFORE any write — a `return` inside this `with` commits, so a
        # late validation failure must not follow a partial write.
        if not conn.execute("SELECT 1 FROM users WHERE dn = ?", (target_dn,)).fetchone():
            return jsonify(error="user not found"), 404
        if group_ids is not None:
            for gid in group_ids:
                if not conn.execute("SELECT 1 FROM groups WHERE id = ?", (gid,)).fetchone():
                    return jsonify(error=f"group {gid} does not exist"), 400

        # If names changed, compute the new username inside this transaction so
        # the collision check + update are atomic.
        if regen_username:
            row = conn.execute(
                "SELECT first_name, last_name, username FROM users WHERE dn = ?",
                (target_dn,)).fetchone()
            eff_first = new_first if new_first is not None else (row["first_name"] or "")
            eff_last = new_last if new_last is not None else (row["last_name"] or "")
            if _normalize_name_part(eff_first) or _normalize_name_part(eff_last):
                cur_username = row["username"]
                # If the names still reduce to the user's existing base, keep
                # their current username (don't bump the suffix on re-save).
                base = ".".join(p for p in (_normalize_name_part(eff_first),
                                            _normalize_name_part(eff_last)) if p)
                if cur_username and (cur_username == base or
                        re.match(r"^" + re.escape(base) + r"\d*$", cur_username or "")):
                    pass  # already a valid first.last[N] for these names; keep it
                else:
                    fields["username"] = derive_username(eff_first, eff_last, conn)

        if fields:
            set_clause = ", ".join(f"{k} = ?" for k in fields)
            conn.execute(f"UPDATE users SET {set_clause} WHERE dn = ?",
                         list(fields.values()) + [target_dn])

        if group_ids is not None:
            current = {r["group_id"]: r["role"] for r in conn.execute(
                "SELECT group_id, role FROM user_groups WHERE user_dn = ?",
                (target_dn,)).fetchall()}
            for gid in group_ids - set(current):
                conn.execute(
                    "INSERT INTO user_groups (user_dn, group_id, added_at, role) "
                    "VALUES (?, ?, ?, 'member') ON CONFLICT DO NOTHING",
                    (target_dn, gid, time.time()))
            for gid, role in current.items():
                if gid not in group_ids and role != "owner":
                    conn.execute("DELETE FROM user_groups WHERE user_dn = ? AND group_id = ?",
                                 (target_dn, gid))

    log_event("admin_user_update", "ok", target_dn=target_dn[:128],
              fields=",".join(fields.keys()) + ("+groups" if group_ids is not None else ""))
    return jsonify(ok=True, username=fields.get("username"))

@bp.post("/api/admin/users/set-password")
@require_admin
@require_csrf
def admin_set_password():
    """Admin sets or resets a user's password. Works for any user (CAC or
    local); giving a CAC user a password enables the password fallback for
    them. The user needs a username - if they don't have one yet, the admin
    should set first/last names first so a username is generated."""
    payload = request.get_json(silent=True) or {}
    target_dn = (payload.get("dn") or "").strip()
    password = payload.get("password") or ""
    if not target_dn:
        return jsonify(error="dn required"), 400
    pol = password_policy_errors(password)
    if pol:
        return jsonify(error="password needs " + ", ".join(pol)), 400
    with db() as conn:
        row = conn.execute(
            "SELECT username FROM users WHERE dn = ?", (target_dn,)).fetchone()
        if not row:
            return jsonify(error="user not found"), 404
        if not row["username"]:
            return jsonify(error="set the user's first/last name first so a "
                                 "username exists"), 400
        conn.execute(
            "UPDATE users SET password_hash = ?, failed_attempts = 0, "
            "locked_until = 0 WHERE dn = ?",
            (hash_password(password), target_dn))
    log_event("admin_set_password", "ok", target_dn=target_dn[:128])
    return jsonify(ok=True)

def _gen_temp_password(n=16):
    """A random initial password that satisfies the password policy."""
    pool = string.ascii_letters + string.digits + "!@#$%^&*-_=+"
    for _ in range(50):
        pw = "".join(secrets.choice(pool) for _ in range(n))
        if not password_policy_errors(pw):
            return pw
    return "Aa1!" + secrets.token_urlsafe(14)   # belt-and-suspenders fallback


@bp.post("/api/admin/users")
@require_admin
@require_csrf
def admin_create_user():
    """Admin-create a user. In LOCAL mode: first/last + email + an initial
    password (admin-supplied or auto-generated) -> a login-ready account with an
    auto-derived first.last username. In mTLS mode: pre-create by CAC DN (the
    user fills in on first login; no password)."""
    payload = request.get_json(silent=True) or {}
    is_admin = 1 if payload.get("is_admin") else 0
    now = time.time()

    if auth_mode() == "local":
        first = (payload.get("first_name") or "").strip()
        last = (payload.get("last_name") or "").strip()
        if not NAME_RE.match(first) or not NAME_RE.match(last):
            return jsonify(error="a valid first and last name are required"), 400
        ok, email, err = _validate_email(payload.get("email"))
        if not ok:
            return jsonify(error=f"email: {err}"), 400
        password = (payload.get("password") or "").strip()
        generated = not password
        if generated:
            password = _gen_temp_password()
        pol = password_policy_errors(password)
        if pol:
            return jsonify(error="password needs " + ", ".join(pol)), 400
        pwhash = hash_password(password)
        display = (first + " " + last).strip()[:128]
        try:
            with db() as conn:
                username = derive_username(first, last, conn)
                conn.execute(
                    "INSERT INTO users (dn, cn, email, username, password_hash, "
                    "first_name, last_name, is_admin, is_active, auth_status, "
                    "created_at, last_seen_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 'active', ?, ?)",
                    ("local:" + username, display, email, username, pwhash,
                     first, last, is_admin, now, now))
        except dbx.IntegrityError:
            return jsonify(error="a user with that name already exists"), 409
        log_event("admin_user_create", "ok", username=username, is_admin=is_admin)
        out = {"ok": True, "mode": "local", "username": username}
        if generated:
            out["temp_password"] = password   # shown once so the admin can share it
        return jsonify(**out)

    # mTLS: pre-create by CAC DN (no password).
    target_dn = (payload.get("dn") or "").strip()
    if not target_dn or len(target_dn) > 512:
        return jsonify(error="invalid dn"), 400
    ok, email, err = _validate_email(payload.get("email"))
    if not ok:
        return jsonify(error=f"email: {err}"), 400
    cn = _cn_from_dn(target_dn)
    with db() as conn:
        if conn.execute("SELECT dn FROM users WHERE dn = ?", (target_dn,)).fetchone():
            return jsonify(error="user already exists"), 409
        conn.execute(
            "INSERT INTO users (dn, cn, email, is_admin, is_active, "
            "created_at, last_seen_at) VALUES (?, ?, ?, ?, 1, ?, ?)",
            (target_dn, cn, email, is_admin, now, now))
    log_event("admin_user_create", "ok", target_dn=target_dn[:128], is_admin=is_admin)
    return jsonify(ok=True, mode="mtls")

@bp.delete("/api/admin/users")
@require_admin
@require_csrf
def admin_delete_user():
    """Delete a user. DN is in the request body (it contains URL-awkward
    characters). Removes the user's group memberships too. Their jobs and
    templates are historical records and are left intact (the requester_dn /
    owner_dn columns remain as an audit trail), unless ?purge=1 is given to
    also detach owned templates back to no-owner. Jobs are never deleted here -
    use job cleanup for that."""
    payload = request.get_json(silent=True) or {}
    target_dn = (payload.get("dn") or "").strip()
    if not target_dn or len(target_dn) > 512:
        return jsonify(error="invalid dn"), 400

    # You cannot delete yourself - prevents an admin locking themselves out
    # mid-session and orphaning the instance if they're the only admin.
    if target_dn == g.user["dn"]:
        return jsonify(error="cannot delete your own account"), 400

    with db() as conn:
        existing = conn.execute(
            "SELECT dn, is_admin FROM users WHERE dn = ?", (target_dn,)
        ).fetchone()
        if not existing:
            return jsonify(error="user not found"), 404

        # Don't allow deleting the last remaining admin - that would leave the
        # instance with no one who can administer it.
        if existing["is_admin"]:
            admin_count = conn.execute(
                "SELECT COUNT(*) AS n FROM users WHERE is_admin = 1"
            ).fetchone()["n"]
            if admin_count <= 1:
                return jsonify(error="cannot delete the last admin"), 400

        # Count what references this user, for the response summary.
        job_count = conn.execute(
            "SELECT COUNT(*) AS n FROM jobs WHERE requester_dn = ?", (target_dn,)
        ).fetchone()["n"]
        tmpl_count = conn.execute(
            "SELECT COUNT(*) AS n FROM cert_templates WHERE owner_dn = ?", (target_dn,)
        ).fetchone()["n"]

        # Remove group memberships (these are the user's own associations and
        # are safe to drop).
        conn.execute("DELETE FROM user_groups WHERE user_dn = ?", (target_dn,))

        # Optionally detach owned templates so they survive as instance/global
        # rather than pointing at a deleted owner.
        if payload.get("purge"):
            conn.execute(
                "UPDATE cert_templates SET owner_dn = NULL WHERE owner_dn = ?",
                (target_dn,),
            )

        conn.execute("DELETE FROM users WHERE dn = ?", (target_dn,))

    log_event("admin_user_delete", "ok",
              target_dn=target_dn[:128],
              jobs_retained=job_count, templates=tmpl_count)
    return jsonify(ok=True, jobs_retained=job_count, templates=tmpl_count)

# ============================================================
# Admin: job cleanup
# ============================================================
def _delete_job_files(rows):
    """Delete key + issued cert files for the given job rows.
    Returns count of files actually removed."""
    removed = 0
    for r in rows:
        if r["has_local_key"] and r["local_key_name"]:
            rc, _, _ = run_helper(["delete-key", r["local_key_name"]])
            if rc == 0:
                removed += 1
        if r["status"] == "issued":
            cert_name = f"{r['target_host']}.cer"
            rc, _, _ = run_helper(["delete-issued", cert_name])
            if rc == 0:
                removed += 1
    return removed

@bp.delete("/api/admin/jobs/<job_id>")
@require_admin
@require_csrf
def admin_delete_job(job_id):
    if not JOB_ID_RE.match(job_id):
        abort(400)
    delete_files = request.args.get("delete_files", "false").lower() == "true"

    with db() as conn:
        row = conn.execute(
            "SELECT id, target_host, local_key_name, has_local_key, status "
            "FROM jobs WHERE id = ?", (job_id,)
        ).fetchone()
    if not row:
        return jsonify(error="not found"), 404

    files_removed = _delete_job_files([row]) if delete_files else 0

    with db() as conn:
        conn.execute("DELETE FROM jobs WHERE id = ?", (job_id,))

    log_event("admin_delete_job", "ok", job_id=job_id,
              target=row["target_host"], files_removed=files_removed)
    return jsonify(ok=True, files_removed=files_removed)

@bp.post("/api/admin/jobs/bulk-delete")
@require_admin
@require_csrf
def admin_bulk_delete_jobs():
    payload = request.get_json(silent=True) or {}
    delete_files = bool(payload.get("delete_files", False))

    where, params = [], []
    if ids := payload.get("ids"):
        if not isinstance(ids, list) or not all(isinstance(i, str) and JOB_ID_RE.match(i) for i in ids):
            return jsonify(error="invalid ids"), 400
        placeholders = ",".join("?" * len(ids))
        where.append(f"id IN ({placeholders})")
        params.extend(ids)
    status = payload.get("status")
    if ids:
        # Explicit id list may carry its own status filter, optional
        if status and status not in ("pending", "issued", "failed", "cancelled", "expired"):
            return jsonify(error="invalid status"), 400
        if status:
            where.append("status = ?"); params.append(status)
    else:
        # Criteria-based cleanup MUST name a status. "Any" is no longer
        # accepted -- too easy to wipe valid jobs by accident.
        if not status:
            return jsonify(error="status filter is required for bulk cleanup"), 400
        if status not in ("pending", "issued", "failed", "cancelled", "expired"):
            return jsonify(error="invalid status"), 400
        where.append("status = ?"); params.append(status)
    if source := payload.get("source"):
        if source not in ("rhel", "external"):
            return jsonify(error="invalid source"), 400
        where.append("source = ?"); params.append(source)
    if older_than_days := payload.get("older_than_days"):
        try:
            cutoff = time.time() - int(older_than_days) * 86400
            where.append("created_at < ?"); params.append(cutoff)
        except (TypeError, ValueError):
            return jsonify(error="invalid older_than_days"), 400

    if not where:
        return jsonify(error="at least one filter required"), 400

    with db() as conn:
        rows = conn.execute(
            f"SELECT id, target_host, local_key_name, has_local_key, status, "
            f"source, created_at, requester_email, requester_dn "
            f"FROM jobs WHERE {' AND '.join(where)} ORDER BY created_at DESC",
            params,
        ).fetchall()

    # Preview mode: return the matching records without deleting anything,
    # so the admin can review and deselect before committing.
    if payload.get("preview"):
        capped = rows[:500]
        log_event("admin_bulk_delete", "preview", matched=len(rows))
        return jsonify(
            preview=True, total=len(rows), truncated=(len(rows) > 500),
            jobs=[{
                "id": r["id"], "target_host": r["target_host"],
                "status": r["status"], "source": r["source"],
                "created_at": r["created_at"],
                "requester_display": r["requester_email"]
                    or _cn_from_dn(r["requester_dn"]) or r["requester_dn"],
            } for r in capped],
        )

    if not rows:
        return jsonify(ok=True, deleted=0, files_removed=0)

    files_removed = _delete_job_files(rows) if delete_files else 0

    with db() as conn:
        cur = conn.execute(
            f"DELETE FROM jobs WHERE {' AND '.join(where)}", params
        )
        deleted = cur.rowcount

    log_event("admin_bulk_delete", "ok", deleted=deleted,
              files_removed=files_removed,
              filters=",".join(payload.keys())[:128])
    return jsonify(ok=True, deleted=deleted, files_removed=files_removed)

# ============================================================
# Admin: orphan keys + certs
# ============================================================
@bp.get("/api/admin/orphans/keys")
@require_admin
def admin_list_orphan_keys():
    rc, out, _ = run_helper(["list-keys"])
    all_keys = _parse_helper_listing(out) if rc == 0 else []

    with db() as conn:
        rows = conn.execute(
            "SELECT local_key_name FROM jobs "
            "WHERE has_local_key=1 AND local_key_name IS NOT NULL"
        ).fetchall()
    referenced = {r["local_key_name"] for r in rows}

    orphans = [k for k in all_keys if k["name"] not in referenced]
    log_event("admin_list_orphan_keys", "ok",
              total=len(all_keys), orphans=len(orphans))
    return jsonify(keys=orphans,
                   total=len(all_keys), orphan_count=len(orphans))

@bp.delete("/api/admin/orphans/keys/<name>")
@require_admin
@require_csrf
def admin_delete_orphan_key(name):
    if not KEY_NAME_RE.match(name):
        abort(400)
    with db() as conn:
        row = conn.execute(
            "SELECT id FROM jobs WHERE local_key_name = ?", (name,)
        ).fetchone()
    if row:
        return jsonify(error="key is still referenced by a job"), 409

    rc, _, _ = run_helper(["delete-key", name])
    if rc != 0:
        log_event("admin_delete_orphan_key", "error", name=name, rc=rc)
        return jsonify(error="delete failed"), 500
    log_event("admin_delete_orphan_key", "ok", name=name)
    return jsonify(ok=True)

@bp.post("/api/admin/keys/migrate-to-vault")
@require_admin
@require_csrf
def admin_migrate_keys_to_vault():
    """Phase 4a: sweep legacy on-disk private keys into the credential manager."""
    import keystore
    result = keystore.migrate_host_keys()
    log_event("admin_migrate_keys", "ok", actor=g.identity["dn"][:128], **{
        k: v for k, v in result.items() if isinstance(v, int)})
    return jsonify(result)

@bp.get("/api/admin/orphans/certs")
@require_admin
def admin_list_orphan_certs():
    issued_dir = Path(ISSUED_DIR)
    all_certs = []
    if issued_dir.exists():
        for f in issued_dir.iterdir():
            if not (f.is_file() and f.name.endswith(".cer")):
                continue
            st = f.stat()
            all_certs.append({
                "name": f.name,
                "size": st.st_size,
                "mtime": time.strftime("%Y-%m-%d %H:%M",
                                       time.localtime(st.st_mtime)),
                "mtime_epoch": st.st_mtime,
            })

    with db() as conn:
        rows = conn.execute(
            "SELECT target_host FROM jobs WHERE status='issued'"
        ).fetchall()
    referenced = {f"{r['target_host']}.cer" for r in rows}

    orphans = [c for c in all_certs if c["name"] not in referenced]
    log_event("admin_list_orphan_certs", "ok",
              total=len(all_certs), orphans=len(orphans))
    return jsonify(certs=orphans,
                   total=len(all_certs), orphan_count=len(orphans))

@bp.delete("/api/admin/orphans/certs/<name>")
@require_admin
@require_csrf
def admin_delete_orphan_cert(name):
    if not re.match(r"^[A-Za-z0-9._-]+\.cer$", name):
        abort(400)
    rc, _, _ = run_helper(["delete-issued", name])
    if rc != 0:
        log_event("admin_delete_orphan_cert", "error", name=name, rc=rc)
        return jsonify(error="delete failed"), 500
    log_event("admin_delete_orphan_cert", "ok", name=name)
    return jsonify(ok=True)

# ============================================================
# Admin: service stats
# ============================================================
@bp.get("/api/admin/stats")
@require_admin
def admin_stats():
    with db() as conn:
        status_rows = conn.execute(
            "SELECT status, COUNT(*) FROM jobs GROUP BY status"
        ).fetchall()
        source_rows = conn.execute(
            "SELECT source, COUNT(*) FROM jobs GROUP BY source"
        ).fetchall()
        user_total = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        admin_total = conn.execute(
            "SELECT COUNT(*) FROM users WHERE is_admin=1"
        ).fetchone()[0]
        active_total = conn.execute(
            "SELECT COUNT(*) FROM users WHERE is_active=1"
        ).fetchone()[0]
        fb_rows = conn.execute(
            "SELECT status, COUNT(*) FROM feedback GROUP BY status"
        ).fetchall()
        expiring_60 = conn.execute(
            "SELECT COUNT(*) FROM jobs WHERE status='issued' "
            "AND expires_at IS NOT NULL AND expires_at <= ?",
            (time.time() + 60 * 86400,),
        ).fetchone()[0]
        fleet_total = conn.execute("SELECT COUNT(*) FROM fleet_certs").fetchone()[0]
        fleet_expiring = conn.execute(
            "SELECT COUNT(*) FROM fleet_certs WHERE expires_at IS NOT NULL "
            "AND expires_at <= ?", (time.time() + 60 * 86400,),
        ).fetchone()[0]

    by_status = {r[0]: r[1] for r in status_rows}
    by_source = {r[0]: r[1] for r in source_rows}
    fb_by_status = {r[0]: r[1] for r in fb_rows}

    try:
        db_size = Path(DB_PATH).stat().st_size
    except Exception:
        db_size = 0

    email_status = {"enabled": False, "reason": "module not loaded"}
    try:
        import notify
        email_status = {
            "enabled": notify.is_enabled(),
            "reason": notify.disabled_reason() or "ok",
        }
    except Exception as e:
        email_status = {"enabled": False, "reason": str(e)[:128]}

    return jsonify({
        "jobs": {
            "by_status": by_status,
            "by_source": by_source,
            "total": sum(by_status.values()),
            "expiring_60d": expiring_60,
        },
        "fleet": {
            "total": fleet_total,
            "expiring_60d": fleet_expiring,
        },
        "users": {
            "total": user_total,
            "admin": admin_total,
            "active": active_total,
        },
        "db": {
            "path": DB_PATH,
            "size_bytes": db_size,
        },
        "feedback": {
            "by_status": fb_by_status,
            "total": sum(fb_by_status.values()),
            "new": fb_by_status.get("new", 0),
        },
        "email": email_status,
    })

# ============================================================
# Groups: read-mine (any auth user)
# ============================================================
@bp.get("/api/me/groups")
@require_auth
def get_my_groups():
    groups = _user_groups(g.identity["dn"])
    return jsonify(groups=groups)

# ============================================================
# Cert-type templates (personal + group scoped)
# ============================================================
@bp.get("/api/templates")
@require_auth
def list_templates():
    """Templates visible to the caller: their personal ones, plus group
    templates for groups they belong to. Admins additionally see every
    group template (so they can manage shared ones), but never other
    users' personal templates."""
    me = g.identity["dn"]
    is_admin = bool(g.user and g.user.get("is_admin"))
    my_groups = _user_group_ids(me)

    with db() as conn:
        rows = conn.execute("""
            SELECT t.*, gr.name AS group_name
              FROM cert_templates t
              LEFT JOIN groups gr ON gr.id = t.group_id
             ORDER BY t.name COLLATE NOCASE
        """).fetchall()

    out = []
    for r in rows:
        d = dict(r)
        is_global = d["group_id"] is None and d["owner_dn"] is None
        personal = d["group_id"] is None and d["owner_dn"] is not None
        if is_global:
            pass  # visible to everyone
        elif personal:
            if d["owner_dn"] != me:
                continue
        else:
            if not is_admin and d["group_id"] not in my_groups:
                continue
        d["scope"] = "builtin" if is_global else ("personal" if personal else "group")
        # Deletable from the user-facing Templates tab only by the person
        # who created it. Instance-wide templates are admin-UI-managed.
        d["can_edit"] = (
            (personal and d["owner_dn"] == me)
            or (not is_global and not personal and d["created_by_dn"] == me)
        )
        d["can_use"] = is_global or personal or (d["group_id"] in my_groups) or is_admin
        d.pop("owner_dn", None)
        out.append(d)

    return jsonify(templates=out)


@bp.post("/api/templates")
@require_auth
@require_csrf
def create_template():
    """Create a template. group_id absent/null -> personal. Group templates
    require membership in that group (admins exempt)."""
    payload = request.get_json(silent=True) or {}
    name = (payload.get("name") or "").strip()
    description = (payload.get("description") or "").strip() or None

    if not name or len(name) > 64:
        return jsonify(error="name is required (max 64 chars)"), 400
    if description and len(description) > 256:
        return jsonify(error="description too long (max 256 chars)"), 400

    ok_ct, cert_types, err_ct = _normalize_cert_types(payload.get("cert_types"))
    if not ok_ct:
        return jsonify(error=err_ct), 400
    if not cert_types:
        return jsonify(error="cert_types is required"), 400

    group_id = payload.get("group_id")
    scope = (payload.get("scope") or "").strip().lower()
    is_admin = bool(g.user and g.user.get("is_admin"))

    if scope == "global":
        # Instance-wide template, visible to every user. Admin only.
        if not is_admin:
            return jsonify(error="only admins can create instance-wide templates"), 403
        if group_id is not None:
            return jsonify(error="global scope and group_id are mutually exclusive"), 400
        owner_dn = None
    elif group_id is not None:
        try:
            group_id = int(group_id)
        except (TypeError, ValueError):
            return jsonify(error="invalid group_id"), 400
        if not _group_by_id(group_id):
            return jsonify(error="group does not exist"), 400
        if not is_admin and _group_role(g.identity["dn"], group_id) != "owner":
            return jsonify(error="only the group owner or an admin can create "
                                 "group templates"), 403
        owner_dn = None
    else:
        owner_dn = g.identity["dn"]

    # Duplicate-name check within the same scope
    with db() as conn:
        if scope == "global":
            dup = conn.execute(
                "SELECT 1 FROM cert_templates WHERE group_id IS NULL "
                "AND owner_dn IS NULL AND name = ? COLLATE NOCASE",
                (name,),
            ).fetchone()
        elif group_id is not None:
            dup = conn.execute(
                "SELECT 1 FROM cert_templates WHERE group_id = ? AND name = ? COLLATE NOCASE",
                (group_id, name),
            ).fetchone()
        else:
            dup = conn.execute(
                "SELECT 1 FROM cert_templates WHERE owner_dn = ? AND name = ? COLLATE NOCASE",
                (owner_dn, name),
            ).fetchone()
        if dup:
            return jsonify(error="a template with that name already exists in this scope"), 409

        tid = dbx.insert_returning_id(conn, """
            INSERT INTO cert_templates (name, description, cert_types,
                                        owner_dn, group_id, created_at, created_by_dn)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (name, description, cert_types, owner_dn, group_id,
              time.time(), g.identity["dn"]))

    log_event("template_create", "ok", template_id=tid, name=name,
              scope=("global" if scope == "global"
                     else "group:%s" % group_id if group_id else "personal"),
              cert_types=cert_types)
    return jsonify(ok=True, id=tid, cert_types=cert_types)


@bp.put("/api/admin/templates/<int:template_id>/signing")
@require_admin
@require_csrf
def admin_set_template_signing(template_id):
    """Set a template's signing policy (admin only - it controls CA issuance).
    signer_backend 'manual' inherits the global signing default; 'openbao' uses
    this template's role/ttl and optional auto_sign (issue on request, no human
    approval)."""
    payload = request.get_json(silent=True) or {}
    backend = (payload.get("signer_backend") or "manual").strip()
    import sign
    if backend not in sign.BACKENDS:
        return jsonify(error=f"signer_backend must be one of {list(sign.BACKENDS)}"), 400
    role = (payload.get("openbao_role") or "").strip() or None
    ttl = payload.get("max_ttl")
    if ttl in (None, ""):
        ttl = None
    else:
        try:
            ttl = int(ttl)
            if ttl <= 0:
                raise ValueError
        except (TypeError, ValueError):
            return jsonify(error="max_ttl must be a positive integer (seconds)"), 400
    auto_sign = 1 if payload.get("auto_sign") else 0
    # Automated renewal opt-in + optional per-template window (days before expiry).
    auto_renew = 1 if payload.get("auto_renew") else 0
    renew_days = payload.get("renew_before_days")
    if renew_days in (None, ""):
        renew_days = None
    else:
        try:
            renew_days = max(1, min(int(renew_days), 365))
        except (TypeError, ValueError):
            return jsonify(error="renew_before_days must be 1-365"), 400
    # Certificate delivery (P1): per-template destination + key handling.
    # Premium: absent in the Community build, where delivery must be 'none'.
    try:
        import deliver
    except ImportError:
        deliver = None
    dbackend = (payload.get("delivery_backend") or "none").strip()
    if deliver is None:
        if dbackend != "none":
            return jsonify(error="automated delivery requires a Certheim license"), 403
        key_mode = "destination"
    else:
        if dbackend not in ({"none"} | set(deliver.PROVIDERS)):
            return jsonify(error="delivery_backend must be one of "
                                 f"{['none'] + list(deliver.PROVIDERS)}"), 400
        key_mode = (payload.get("key_mode") or "destination").strip()
        if key_mode not in deliver.KEY_MODES:
            return jsonify(error=f"key_mode must be one of {list(deliver.KEY_MODES)}"), 400
    dtarget = (payload.get("delivery_target") or "").strip() or None
    dreload = (payload.get("delivery_reload") or "").strip() or None
    # Key-handling Phase 3: per-template key-storage override ("" / "default" =
    # inherit the global policy -> stored as NULL).
    import keystore
    kstore = (payload.get("key_storage") or "").strip()
    if kstore in ("", "default"):
        kstore = None
    elif kstore not in keystore.KEY_STORAGE_MODES:
        return jsonify(error="key_storage must be one of "
                             f"{['default'] + list(keystore.KEY_STORAGE_MODES)}"), 400
    with db() as conn:
        if not conn.execute("SELECT 1 FROM cert_templates WHERE id = ?",
                            (template_id,)).fetchone():
            return jsonify(error="template not found"), 404
        conn.execute(
            "UPDATE cert_templates SET signer_backend = ?, openbao_role = ?, "
            "max_ttl = ?, auto_sign = ?, auto_renew = ?, renew_before_days = ?, "
            "delivery_backend = ?, key_mode = ?, delivery_target = ?, "
            "delivery_reload = ?, key_storage = ? WHERE id = ?",
            (backend, role, ttl, auto_sign, auto_renew, renew_days,
             dbackend, key_mode, dtarget, dreload, kstore, template_id))
    log_event("template_signing", "update", template_id=template_id,
              backend=backend, auto_sign=auto_sign, auto_renew=auto_renew,
              delivery=dbackend, key_mode=key_mode, key_storage=(kstore or "default"),
              actor=g.identity["dn"][:128])
    return jsonify(ok=True, template_id=template_id, signer_backend=backend,
                   openbao_role=role, max_ttl=ttl, auto_sign=bool(auto_sign),
                   auto_renew=bool(auto_renew), renew_before_days=renew_days,
                   delivery_backend=dbackend, key_mode=key_mode,
                   delivery_target=dtarget, delivery_reload=dreload,
                   key_storage=(kstore or "default"))


# ----- CSR subject / organization identity (configurable, not hardcoded) -----
def _subject_jlist(key):
    try:
        v = json.loads(get_setting(key) or "[]")
        return v if isinstance(v, list) else []
    except (TypeError, ValueError):
        return []


def _subject_config():
    return {
        "country": get_setting("subject_country") or "",
        "state": get_setting("subject_state") or "",
        "locality": get_setting("subject_locality") or "",
        "org": get_setting("subject_org") or "",
        "ous": _subject_jlist("subject_ous"),
        "domain_suffix": get_setting("subject_domain_suffix") or "",
        # Advanced tags (configurable, broaden the CSR): alternate selectable
        # domain suffixes, custom DN attributes, extra SANs on every cert.
        "domain_suffixes": _subject_jlist("subject_domain_suffixes"),
        "custom_dn": _subject_jlist("subject_custom_dn"),
        "extra_sans": _subject_jlist("subject_extra_sans"),
    }


@bp.get("/api/admin/csr-subject")
@require_admin
def get_csr_subject():
    """Current subject DN config + org-profile presets + suggested OU tags.
    `configured` drives the first-run (OOBE) setup prompt."""
    cfg = _subject_config()
    import capabilities
    gov = capabilities.available("profiles.public_sector")
    return jsonify(
        config=cfg,
        configured=(get_setting("subject_configured") == "1"),
        profiles=csr_subject.org_profiles(public_sector=gov),
        suggested_ous=csr_subject.suggested_ous(public_sector=gov),
        preview=csr_subject.preview_dn(cfg),
        # Named, savable subject profiles (pick one per request).
        subject_profiles=_profiles_with_default_fallback(),
    )


@bp.put("/api/admin/csr-subject")
@require_admin
@require_csrf
def put_csr_subject():
    """Save the subject DN config (admin) and push it to the signing helper so
    new CSRs use it. The helper validates + persists subject.conf."""
    cfg = csr_subject.clean_config(request.get_json(silent=True) or {})
    # Apply to the helper first; if it rejects, don't persist a half state.
    rc, _out, err = run_helper(["write-subject"], stdin=csr_subject.render_conf(cfg))
    if rc != 0:
        log_event("csr_subject", "write_fail", rc=rc, err=(err or "").strip()[:160])
        return jsonify(error="the signing helper rejected the subject: "
                             + (err or "").strip()[:200]), 502
    set_setting("subject_country", cfg["country"])
    set_setting("subject_state", cfg["state"])
    set_setting("subject_locality", cfg["locality"])
    set_setting("subject_org", cfg["org"])
    set_setting("subject_ous", json.dumps(cfg["ous"]))
    set_setting("subject_domain_suffix", cfg["domain_suffix"])
    set_setting("subject_domain_suffixes", json.dumps(cfg["domain_suffixes"]))
    set_setting("subject_custom_dn", json.dumps(cfg["custom_dn"]))
    set_setting("subject_extra_sans", json.dumps(cfg["extra_sans"]))
    set_setting("subject_configured", "1")
    log_event("csr_subject", "update", actor=g.identity["dn"][:128],
              org=cfg["org"][:64], ous=len(cfg["ous"]))
    return jsonify(ok=True, config=cfg, configured=True,
                   preview=csr_subject.preview_dn(cfg))


# ----- named subject profiles (save several subjects; pick one per request) ---
def _load_subject_profiles():
    try:
        v = json.loads(get_setting("subject_profiles") or "[]")
        return v if isinstance(v, list) else []
    except (TypeError, ValueError):
        return []


def _profiles_with_default_fallback():
    """The saved profiles; if none exist yet but a legacy single subject was
    configured, synthesize a 'Default' profile from it (no DB migration)."""
    profs = _load_subject_profiles()
    if not profs and get_setting("subject_configured") == "1":
        profs = [{"slug": "default", "name": "Default", "is_default": True,
                  "config": _subject_config()}]
    return profs


def _apply_default_profile(profs):
    """Mirror the default profile to the main subject.conf + legacy subject_*
    settings, so non-profile generation and the existing GET stay consistent."""
    default = next((p for p in profs if p.get("is_default")), profs[0] if profs else None)
    if not default:
        return
    cfg = csr_subject.clean_config(default.get("config") or {})
    run_helper(["write-subject"], stdin=csr_subject.render_conf(cfg))
    set_setting("subject_country", cfg["country"])
    set_setting("subject_state", cfg["state"])
    set_setting("subject_locality", cfg["locality"])
    set_setting("subject_org", cfg["org"])
    set_setting("subject_ous", json.dumps(cfg["ous"]))
    set_setting("subject_domain_suffix", cfg["domain_suffix"])
    set_setting("subject_domain_suffixes", json.dumps(cfg["domain_suffixes"]))
    set_setting("subject_custom_dn", json.dumps(cfg["custom_dn"]))
    set_setting("subject_extra_sans", json.dumps(cfg["extra_sans"]))


@bp.put("/api/admin/csr-subject/profile")
@require_admin
@require_csrf
def put_csr_subject_profile():
    """Create or update a NAMED subject profile. Writes subjects/<slug>.conf via
    the helper; the default profile also mirrors to the main subject.conf."""
    body = request.get_json(silent=True) or {}
    name = (body.get("name") or "").strip()
    if not name:
        return jsonify(error="profile name is required"), 400
    slug = csr_subject.slugify(name)
    cfg = csr_subject.clean_config(body.get("config") or {})
    is_default = bool(body.get("is_default"))
    rc, _o, err = run_helper(["write-subject", slug], stdin=csr_subject.render_conf(cfg))
    if rc != 0:
        log_event("csr_subject", "profile_write_fail", slug=slug, rc=rc, err=(err or "").strip()[:160])
        return jsonify(error="the signing helper rejected the subject: "
                             + (err or "").strip()[:200]), 502
    profs = [p for p in _profiles_with_default_fallback() if p.get("slug") != slug]
    if is_default:
        for p in profs:
            p["is_default"] = False
    profs.append({"slug": slug, "name": name, "is_default": is_default, "config": cfg})
    if not any(p.get("is_default") for p in profs):
        profs[0]["is_default"] = True
    _apply_default_profile(profs)
    set_setting("subject_profiles", json.dumps(profs))
    set_setting("subject_configured", "1")
    log_event("csr_subject", "profile_save", actor=g.identity["dn"][:128],
              slug=slug, default=is_default)
    return jsonify(ok=True, slug=slug, profiles=profs,
                   preview=csr_subject.preview_dn(cfg))


@bp.delete("/api/admin/csr-subject/profile/<slug>")
@require_admin
@require_csrf
def delete_csr_subject_profile(slug):
    slug = csr_subject.slugify(slug)
    profs = _profiles_with_default_fallback()
    if len(profs) <= 1:
        return jsonify(error="cannot delete the only subject profile"), 400
    was_default = any(p.get("slug") == slug and p.get("is_default") for p in profs)
    profs = [p for p in profs if p.get("slug") != slug]
    run_helper(["delete-subject-profile", slug])
    if was_default and profs:
        profs[0]["is_default"] = True
    _apply_default_profile(profs)
    set_setting("subject_profiles", json.dumps(profs))
    log_event("csr_subject", "profile_delete", actor=g.identity["dn"][:128], slug=slug)
    return jsonify(ok=True, profiles=profs)


# ----- License / entitlements (premium editions, offline-verifiable) -----
def _license_view():
    import licensing
    import capabilities
    info = licensing.info()
    # Effective entitlements = the edition's bundle + any explicit extras.
    eff = capabilities.edition_capabilities(info.get("edition", "")) | set(info.get("entitlements") or [])
    info["effective_entitlements"] = sorted(eff) if info.get("valid") else []
    info["gateable"] = sorted(capabilities.LICENSED_CAPABILITIES)
    info["editions"] = list(capabilities.EDITIONS)
    return info


@bp.get("/api/admin/license")
@require_admin
def get_license():
    return jsonify(**_license_view())


@bp.put("/api/admin/license")
@require_admin
@require_csrf
def put_license():
    """Install a signed license blob. Rejected if it doesn't verify against the
    embedded vendor key (so a bad paste can't silently do nothing)."""
    import licensing
    blob = ((request.get_json(silent=True) or {}).get("license") or "").strip()
    if not blob:
        return jsonify(error="no license provided"), 400
    set_setting("license_blob", blob)
    licensing.reset_cache()
    info = licensing.info()
    if not info["valid"]:
        # leave it stored so the admin can see the reason, but report failure
        log_event("license", "install_invalid", reason=info["reason"][:120])
        return jsonify(error=f"license not valid: {info['reason']}", **_license_view()), 400
    log_event("license", "installed", customer=str(info.get("customer"))[:64],
              edition=str(info.get("edition"))[:32], actor=g.identity["dn"][:128])
    return jsonify(ok=True, **_license_view())


@bp.delete("/api/admin/license")
@require_admin
@require_csrf
def delete_license():
    import licensing
    set_setting("license_blob", "")
    licensing.reset_cache()
    log_event("license", "removed", actor=g.identity["dn"][:128])
    return jsonify(ok=True, **_license_view())


@bp.delete("/api/templates/<int:template_id>")
@require_auth
@require_csrf
def delete_template(template_id):
    me = g.identity["dn"]
    is_admin = bool(g.user and g.user.get("is_admin"))
    with db() as conn:
        row = conn.execute(
            "SELECT name, owner_dn, group_id, created_by_dn "
            "FROM cert_templates WHERE id = ?", (template_id,)
        ).fetchone()
        if not row:
            return jsonify(error="template not found"), 404

        is_global = row["group_id"] is None and row["owner_dn"] is None
        personal = row["group_id"] is None and row["owner_dn"] is not None
        if is_global:
            return jsonify(error="instance-wide templates are managed from "
                                 "the admin panel"), 403
        # Only the template's creator may delete it here. Admins use the
        # dedicated admin endpoint (admin UI) instead.
        allowed = (
            (personal and row["owner_dn"] == me)
            or (not personal and row["created_by_dn"] == me)
        )
        if not allowed:
            log_event("template_delete", "deny_not_authorized",
                      template_id=template_id)
            return jsonify(error="only the template's creator can delete it "
                                 "(admins: use the admin panel)"), 403

        conn.execute("DELETE FROM cert_templates WHERE id = ?", (template_id,))

    log_event("template_delete", "ok", template_id=template_id,
              name=row["name"])
    return jsonify(ok=True)


@bp.delete("/api/admin/templates/<int:template_id>")
@require_admin
@require_csrf
def admin_delete_template(template_id):
    """Admin deletion of any template (personal, group, or instance-wide).
    This is the only path through which admins delete templates."""
    with db() as conn:
        row = conn.execute(
            "SELECT name, owner_dn, group_id FROM cert_templates WHERE id = ?",
            (template_id,)).fetchone()
        if not row:
            return jsonify(error="template not found"), 404
        conn.execute("DELETE FROM cert_templates WHERE id = ?", (template_id,))
    scope = ("global" if row["group_id"] is None and row["owner_dn"] is None
             else "personal" if row["group_id"] is None else f"group:{row['group_id']}")
    log_event("admin_template_delete", "ok", template_id=template_id,
              name=row["name"], scope=scope)
    return jsonify(ok=True)


# ============================================================
# Expiry warnings (run by systemd timer or the admin trigger)
# ============================================================
EXPIRY_WARN_THRESHOLDS = (30, 14, 7)

def license_expiry_alert(now=None):
    """Email the admins as the license approaches expiry (60/30/14/7/3/1
    days), daily while it is in its grace period, and once when the grace
    period has run out. Rides the daily expiry-warning pass. Each reminder is
    sent once (keyed in `license_alert_key`); one that could not be sent is
    retried on the next pass. Returns the phase alerted, or None."""
    import licensing
    st = licensing.alert_state(now)
    if not st or (get_setting("license_alert_key") or "") == st["key"]:
        return None
    to = diagnostics._watchdog_recipients(get_setting, db)
    subject, body = licensing.alert_message(st)
    if not diagnostics._send_mail(to, subject, body):
        log_event("license", "expiry_alert_unsent", phase=st["phase"],
                  days_left=st["days_left"])
        return None
    set_setting("license_alert_key", st["key"])
    log_event("license", "expiry_alert", phase=st["phase"],
              days_left=st["days_left"])
    return st["phase"]


@diagnostics.heartbeat("expiry-warn")
def run_expiry_warnings():
    """Send tiered expiry warnings (30/14/7 days) for issued certs. Each
    threshold fires at most once per job (tracked in jobs.expiry_warned).
    Safe to call repeatedly. Returns (sent, errors)."""
    # Record that the pass fired at all - diagnostics uses this to detect a
    # dead timer/CronJob, the most common silent failure.
    try:
        set_setting("last_expiry_warn_at", str(time.time()))
    except Exception:                       # noqa: BLE001
        pass
    try:
        license_expiry_alert()
    except Exception:                       # noqa: BLE001 - never block the pass
        pass
    # When the inventory alerting engine is present (Commercial+) and licensed it
    # supersedes this jobs-only pass with an inventory-wide one, so there's a
    # single alert path and no double-notification. In the Community build the
    # `alerts` module isn't shipped -> ImportError -> we run the base pass below.
    try:
        import capabilities
        import alerts
        if capabilities.is_entitled("visibility.inventory"):
            return alerts.run_alerts()
    except ImportError:
        pass
    now = time.time()
    horizon = now + max(EXPIRY_WARN_THRESHOLDS) * 86400
    with db() as conn:
        rows = conn.execute(
            "SELECT id, target_host, requester_email, group_id, expires_at, "
            "expiry_warned FROM jobs WHERE status='issued' "
            "AND expires_at IS NOT NULL AND expires_at > ? AND expires_at <= ?",
            (now, horizon),
        ).fetchall()

    sent = errors = 0
    for r in rows:
        days_left = int((r["expires_at"] - now) / 86400)
        eligible = [t for t in EXPIRY_WARN_THRESHOLDS if days_left <= t]
        if not eligible:
            continue
        level = min(eligible)
        last = r["expiry_warned"] or 0
        if last and last <= level:
            continue  # already warned at this tier or a closer one
        try:
            cc = [e for e in
                  ([_group_email(r["group_id"])] + _group_owner_emails(r["group_id"]))
                  if e]
            ok, reason = notify.send_expiry_warning(
                {"id": r["id"], "target_host": r["target_host"],
                 "requester_email": r["requester_email"],
                 "expires_at": r["expires_at"]},
                days_left,
                group_email=cc,
            )
            if ok:
                sent += 1
                with db() as conn:
                    conn.execute("UPDATE jobs SET expiry_warned = ? WHERE id = ?",
                                 (level, r["id"]))
            fire_webhooks("job.expiring", {
                "job_id": r["id"], "target_host": r["target_host"],
                "days_left": days_left, "expires_at": r["expires_at"],
                "requester_email": r["requester_email"],
            })
        except Exception:
            errors += 1

    # Fleet-imported certs: same tiers, but deduplicated by fingerprint -
    # one email per unique certificate listing every location it was found,
    # rather than one email per host:path. Recipient preference: the first
    # notify_email among the records, else the signer-group recipients.
    with db() as conn:
        frows = conn.execute(
            "SELECT id, host, path, cn, fingerprint, notify_email, "
            "expires_at, expiry_warned FROM fleet_certs "
            "WHERE expires_at IS NOT NULL AND expires_at > ? AND expires_at <= ?",
            (now, horizon),
        ).fetchall()

    by_fp = {}
    for r in frows:
        by_fp.setdefault(r["fingerprint"], []).append(r)

    fallback_recipients = None
    for fp, group in by_fp.items():
        expires_at = group[0]["expires_at"]
        days_left = int((expires_at - now) / 86400)
        eligible = [t for t in EXPIRY_WARN_THRESHOLDS if days_left <= t]
        if not eligible:
            continue
        level = min(eligible)
        # The group is due if ANY of its rows hasn't been warned at this tier
        due_ids = [r["id"] for r in group
                   if not (r["expiry_warned"] and r["expiry_warned"] <= level)]
        if not due_ids:
            continue
        recipient = next(((r["notify_email"] or "").strip() for r in group
                          if (r["notify_email"] or "").strip()), "")
        if not recipient:
            if fallback_recipients is None:
                fallback_recipients = _signer_recipients()
            if not fallback_recipients:
                continue
            recipient = fallback_recipients[0]
        locations = sorted({f"{r['host']}:{r['path']}" for r in group})
        cn = group[0]["cn"] or locations[0]
        label = (f"{cn} ({len(locations)} locations)" if len(locations) > 1
                 else f"{cn} on {group[0]['host']}")
        try:
            ok, _reason = notify.send_expiry_warning(
                {"id": f"fleet-{fp[:12]}", "target_host": label,
                 "requester_email": recipient, "expires_at": expires_at,
                 "locations": locations},
                days_left, group_email=None,
            )
            if ok:
                sent += 1
                ph = ",".join("?" * len(group))
                with db() as conn:
                    conn.execute(
                        f"UPDATE fleet_certs SET expiry_warned = ? WHERE id IN ({ph})",
                        [level] + [r["id"] for r in group])
            fire_webhooks("fleet_cert.expiring", {
                "fingerprint": fp, "cn": cn, "locations": locations,
                "days_left": days_left, "expires_at": expires_at,
            })
        except Exception:
            errors += 1
    return sent, errors


@bp.post("/api/admin/run-expiry-warnings")
@require_admin
@require_csrf
def admin_run_expiry_warnings():
    sent, errors = run_expiry_warnings()
    log_event("expiry_warnings", "ok", sent=sent, errors=errors)
    return jsonify(ok=True, sent=sent, errors=errors)


@bp.post("/api/admin/run-auto-renew")
@require_admin
@require_csrf
def admin_run_auto_renew():
    """Manually trigger the automated-renewal pass (also runs on the
    certheim-auto-renew timer). No-op unless the master switch is on and templates
    opt in. Imported lazily to avoid an import cycle with app."""
    try:                                # premium: auto-renew is Full-build only
        from renew import run_auto_renew
    except ImportError:
        return jsonify(error="automated renewal requires a Certheim license"), 403
    renewed, skipped, errors = run_auto_renew()
    log_event("auto_renew", "run", renewed=renewed, skipped=skipped, errors=errors)
    return jsonify(ok=True, renewed=renewed, skipped=skipped, errors=errors)


# ============================================================
# Admin: audit log viewer
# ============================================================
@bp.get("/api/admin/audit")
@require_admin
def admin_audit():
    a = request.args
    where, params = [], []
    if action := (a.get("action") or "").strip():
        where.append("action LIKE ?"); params.append(f"%{action}%")
    if actor := (a.get("actor") or "").strip():
        where.append("actor LIKE ?"); params.append(f"%{actor}%")
    if q := (a.get("q") or "").strip():
        where.append("(detail LIKE ? OR result LIKE ?)")
        params.extend([f"%{q}%", f"%{q}%"])
    try:
        limit = min(int(a.get("limit", 100)), 500)
        offset = max(int(a.get("offset", 0)), 0)
    except ValueError:
        limit, offset = 100, 0
    sql = "SELECT * FROM audit_log"
    csql = "SELECT COUNT(*) FROM audit_log"
    if where:
        clause = " WHERE " + " AND ".join(where)
        sql += clause; csql += clause
    sql += " ORDER BY ts DESC LIMIT ? OFFSET ?"
    with db() as conn:
        total = conn.execute(csql, params).fetchone()[0]
        rows = conn.execute(sql, params + [limit, offset]).fetchall()
    return jsonify(total=total, events=[{
        "id": r["id"], "ts": r["ts"], "actor": r["actor"],
        "action": r["action"], "result": r["result"],
        "detail": json.loads(r["detail"] or "{}"),
    } for r in rows])


# ============================================================
# Fleet certificates (imported by the scan playbook)
# ============================================================
@bp.get("/api/fleet-certs")
@require_auth
def list_fleet_certs():
    a = request.args
    where, params = [], []
    if host := (a.get("host") or "").strip():
        where.append("host LIKE ?"); params.append(f"%{host}%")
    if q := (a.get("q") or "").strip():
        where.append("(cn LIKE ? OR path LIKE ? OR host LIKE ? OR issuer LIKE ?)")
        params.extend([f"%{q}%"] * 4)
    if ew := a.get("expiring_within"):
        try:
            days = max(1, min(int(ew), 365))
            where.append("expires_at IS NOT NULL AND expires_at <= ?")
            params.append(time.time() + days * 86400)
        except (TypeError, ValueError):
            return jsonify(error="invalid expiring_within"), 400
    try:
        limit = min(int(a.get("limit", 200)), 1000)
        offset = max(int(a.get("offset", 0)), 0)
    except ValueError:
        limit, offset = 200, 0

    clause = (" WHERE " + " AND ".join(where)) if where else ""
    dedupe = request.args.get("dedupe") in ("1", "true")

    with db() as conn:
        if dedupe:
            # One row per unique certificate (fingerprint); the representative
            # row is the lowest id, with a count + list of all locations.
            base = f"WITH filt AS (SELECT * FROM fleet_certs{clause})"
            total = conn.execute(
                base + " SELECT COUNT(DISTINCT fingerprint) FROM filt",
                params).fetchone()[0]
            rows = conn.execute(
                base + """
                SELECT f.*, g.location_count, g.locations
                FROM filt f
                JOIN (SELECT fingerprint, MIN(id) AS mid, COUNT(*) AS location_count,
                             GROUP_CONCAT(host || ':' || path, '\n') AS locations
                      FROM filt GROUP BY fingerprint) g
                  ON f.id = g.mid
                ORDER BY f.expires_at IS NULL, f.expires_at ASC
                LIMIT ? OFFSET ?""",
                params + [limit, offset]).fetchall()
        else:
            total = conn.execute(
                f"SELECT COUNT(*) FROM fleet_certs{clause}", params).fetchone()[0]
            rows = conn.execute(
                f"SELECT *, 1 AS location_count, host || ':' || path AS locations "
                f"FROM fleet_certs{clause} "
                f"ORDER BY expires_at IS NULL, expires_at ASC LIMIT ? OFFSET ?",
                params + [limit, offset]).fetchall()
    now = time.time()
    return jsonify(total=total, certs=[{
        "id": r["id"], "host": r["host"], "path": r["path"],
        "fingerprint": r["fingerprint"], "cn": r["cn"],
        "sans": json.loads(r["sans_json"] or "[]"),
        "issuer": r["issuer"], "not_before": r["not_before"],
        "expires_at": r["expires_at"], "cert_types": r["cert_types"],
        "notify_email": r["notify_email"],
        "first_seen": r["first_seen"], "last_seen": r["last_seen"],
        "expired": bool(r["expires_at"] and r["expires_at"] <= now),
        "location_count": r["location_count"],
        "locations": r["locations"],
    } for r in rows])


@bp.delete("/api/fleet-certs/<int:cert_id>")
@require_admin
@require_csrf
def delete_fleet_cert(cert_id):
    with db() as conn:
        row = conn.execute("SELECT host, path FROM fleet_certs WHERE id = ?",
                           (cert_id,)).fetchone()
        if not row:
            return jsonify(error="not found"), 404
        conn.execute("DELETE FROM fleet_certs WHERE id = ?", (cert_id,))
    log_event("fleet_cert_delete", "ok", cert_id=cert_id,
              host=row["host"], path=row["path"])
    return jsonify(ok=True)


# ============================================================
# Admin: email / SMG settings
# ============================================================
def _redact_dsn(dsn):
    return re.sub(r"://([^:/@]+):[^@]+@", r"://\1:***@", dsn or "")


def _psycopg_present():
    try:
        import psycopg  # noqa: F401
        return True
    except Exception:
        return False


@bp.get("/api/admin/database")
@require_admin
def admin_get_database():
    """Current DB backend + location, for the admin Database page. The backend is
    selected by env (CERTHEIM_DB_URL / CERTHEIM_DB_BACKEND) and switched by a migrate +
    restart, so this is read-only status (the page renders the migrate steps)."""
    backend = dbx.backend()
    location = _redact_dsn(dbx.dsn()) if backend == "postgres" else dbx.sqlite_path()
    return jsonify(backend=backend, location=location,
                   postgres_driver=_psycopg_present())


@bp.post("/api/admin/database/test")
@require_admin
@require_csrf
def admin_test_database():
    """Test a target PostgreSQL DSN (connect + version) before the operator runs
    the migration. Never stores it - the switch is an env change + restart."""
    dsn = ((request.get_json(silent=True) or {}).get("dsn") or "").strip()
    if not dsn:
        return jsonify(ok=False, error="dsn is required"), 400
    if not _psycopg_present():
        return jsonify(ok=False, error="the postgres driver (psycopg) is not "
                       "installed; add requirements-postgres.txt to this deployment")
    try:
        import psycopg
        with psycopg.connect(dsn, connect_timeout=8) as c:
            ver = c.execute("SELECT version()").fetchone()[0]
        return jsonify(ok=True, server=ver.split(" on ")[0])
    except Exception as e:  # noqa: BLE001
        return jsonify(ok=False, error=str(e)[:300])


@bp.get("/api/admin/email-config")
@require_admin
def admin_get_email_config():
    return jsonify(notify.get_settings())


@bp.put("/api/admin/email-config")
@require_admin
@require_csrf
def admin_put_email_config():
    payload = request.get_json(silent=True) or {}

    method = (payload.get("method") or "smg").strip().lower()
    if method != "none" and method not in notify.EMAIL_METHODS:
        return jsonify(error="unknown email method"), 400
    fields = payload.get("fields") or {}
    if not isinstance(fields, dict):
        return jsonify(error="fields must be an object"), 400
    from_address = (payload.get("from_address") or "").strip()
    dashboard_url = (payload.get("dashboard_url") or "").strip()
    cc = (payload.get("cc") or "").strip()

    # "none" disables email entirely - skip the delivery-field validation.
    if method == "none":
        ok, reason = notify.save_settings({
            "method": "none", "fields": {},
            "from_address": from_address, "cc": cc, "dashboard_url": dashboard_url,
        })
        if not ok:
            return jsonify(error=reason), 500
        log_event("admin_email_config", "ok", method="none")
        return jsonify(ok=True, reason=reason, **notify.get_settings())

    # Common validation.
    if from_address:
        ok_e, from_address, err_e = _validate_email(from_address)
        if not ok_e or not from_address:
            return jsonify(error=f"invalid from address: {err_e or 'required'}"), 400
    else:
        return jsonify(error="from address is required"), 400
    if cc:
        for addr in [a.strip() for a in cc.split(",") if a.strip()]:
            if not EMAIL_RE.match(addr):
                return jsonify(error=f"invalid cc address: {addr}"), 400
    if dashboard_url and not dashboard_url.startswith("https://"):
        return jsonify(error="dashboard_url must start with https://"), 400

    # Method-specific shape checks (notify reports "disabled" if a required
    # connection field is missing, but catch the obvious ones here).
    for k in ("port", "timeout"):
        v = fields.get(k)
        if v not in (None, ""):
            try:
                iv = int(v)
            except (TypeError, ValueError):
                return jsonify(error=f"{k} must be an integer"), 400
            if k == "port" and not (1 <= iv <= 65535):
                return jsonify(error="port out of range"), 400
            if k == "timeout" and not (1 <= iv <= 120):
                return jsonify(error="timeout out of range (1-120s)"), 400
    if method in ("mailgun", "sendgrid") \
            and not capabilities.available("notify.email.api"):
        return jsonify(error="HTTP email providers (Mailgun/SendGrid) are not "
                             "available in this deployment (no outbound "
                             "internet). Use an SMTP/SMG relay instead."), 400
    if method in ("smg", "smtp"):
        host = (fields.get("host") or "").strip()
        if not host or not re.match(r"^[A-Za-z0-9._-]+$", host):
            return jsonify(error="host is required (hostname or IP)"), 400
    if method == "mailgun":
        dom = (fields.get("domain") or "").strip()
        if not dom or not re.match(r"^[A-Za-z0-9.-]+$", dom):
            return jsonify(error="mailgun sending domain is required"), 400

    ok, reason = notify.save_settings({
        "method": method, "fields": fields,
        "from_address": from_address, "cc": cc, "dashboard_url": dashboard_url,
    })
    if not ok:
        log_event("admin_email_config", "error", reason=reason[:128])
        return jsonify(error=reason), 500

    log_event("admin_email_config", "ok", method=method)
    return jsonify(ok=True, reason=reason, **notify.get_settings())


# ============================================================
# Admin: groups CRUD
# ============================================================
@bp.get("/api/admin/groups")
@require_admin
def admin_list_groups():
    with db() as conn:
        rows = conn.execute("""
            SELECT g.id, g.name, g.description, g.email, g.notify_on_new, g.created_at,
                   (SELECT COUNT(*) FROM user_groups WHERE group_id = g.id) AS member_count,
                   (SELECT COUNT(*) FROM jobs WHERE group_id = g.id) AS job_count
              FROM groups g
             ORDER BY g.name
        """).fetchall()
    log_event("admin_list_groups", "ok", count=len(rows))
    return jsonify(groups=[dict(r) for r in rows])

@bp.post("/api/admin/groups")
@require_admin
@require_csrf
def admin_create_group():
    payload = request.get_json(silent=True) or {}
    name = (payload.get("name") or "").strip()
    description = (payload.get("description") or "").strip() or None
    email_raw = payload.get("email")
    if email_raw is not None and isinstance(email_raw, str):
        email_raw = email_raw.strip() or None
    else:
        email_raw = None

    if not GROUP_NAME_RE.match(name):
        return jsonify(error="group name must start with a letter and contain only [A-Za-z0-9._-], max 64 chars"), 400
    if description and len(description) > 512:
        return jsonify(error="description too long (max 512 chars)"), 400
    if email_raw:
        ok, _norm, err = _validate_email(email_raw)
        if not ok:
            return jsonify(error=f"invalid group email: {err}"), 400

    enabled_notify = 1 if payload.get("notify_on_new") else 0

    now = time.time()
    try:
        with db() as conn:
            gid = dbx.insert_returning_id(
                conn,
                "INSERT INTO groups (name, description, email, notify_on_new, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (name, description, email_raw, enabled_notify, now),
            )
    except dbx.IntegrityError:
        return jsonify(error="group name already exists"), 409

    log_event("admin_group_create", "ok", group_id=gid, name=name,
              email=("set" if email_raw else "none"),
              notify_on_new=enabled_notify)
    return jsonify(ok=True, id=gid, name=name, description=description,
                   email=email_raw, notify_on_new=bool(enabled_notify))

@bp.put("/api/admin/groups/<int:group_id>")
@require_admin
@require_csrf
def admin_update_group(group_id):
    payload = request.get_json(silent=True) or {}
    fields, params = [], []
    if "name" in payload:
        name = (payload["name"] or "").strip()
        if not GROUP_NAME_RE.match(name):
            return jsonify(error="invalid group name"), 400
        fields.append("name = ?"); params.append(name)
    if "description" in payload:
        desc = payload["description"]
        if desc is not None and not isinstance(desc, str):
            return jsonify(error="description must be string"), 400
        if isinstance(desc, str) and len(desc) > 512:
            return jsonify(error="description too long"), 400
        fields.append("description = ?"); params.append(desc)
    if "email" in payload:
        e = payload["email"]
        if e is not None:
            if not isinstance(e, str):
                return jsonify(error="email must be string or null"), 400
            e = e.strip() or None
            if e:
                ok, _norm, err = _validate_email(e)
                if not ok:
                    return jsonify(error=f"invalid group email: {err}"), 400
        fields.append("email = ?"); params.append(e)

    if "notify_on_new" in payload:
        fields.append("notify_on_new = ?")
        params.append(1 if payload["notify_on_new"] else 0)

    if not fields:
        return jsonify(error="no fields to update"), 400
    params.append(group_id)

    try:
        with db() as conn:
            cur = conn.execute(
                f"UPDATE groups SET {', '.join(fields)} WHERE id = ?", params
            )
            if cur.rowcount == 0:
                return jsonify(error="group not found"), 404
    except dbx.IntegrityError:
        return jsonify(error="group name already exists"), 409

    log_event("admin_group_update", "ok", group_id=group_id)
    return jsonify(ok=True)

@bp.delete("/api/admin/groups/<int:group_id>")
@require_admin
@require_csrf
def admin_delete_group(group_id):
    with db() as conn:
        row = conn.execute("SELECT name FROM groups WHERE id = ?", (group_id,)).fetchone()
        if not row:
            return jsonify(error="group not found"), 404
        # Soft-cascade: clear job.group_id, drop memberships, then delete
        conn.execute("UPDATE jobs SET group_id = NULL WHERE group_id = ?", (group_id,))
        conn.execute("DELETE FROM user_groups WHERE group_id = ?", (group_id,))
        conn.execute("DELETE FROM groups WHERE id = ?", (group_id,))

    log_event("admin_group_delete", "ok", group_id=group_id, name=row["name"])
    return jsonify(ok=True)

@bp.get("/api/admin/groups/<int:group_id>/members")
@require_admin
def admin_group_members(group_id):
    with db() as conn:
        if not conn.execute("SELECT 1 FROM groups WHERE id = ?", (group_id,)).fetchone():
            return jsonify(error="group not found"), 404
        rows = conn.execute("""
            SELECT u.dn, u.cn, u.email, u.is_admin, u.is_active, ug.added_at,
                   ug.role
              FROM user_groups ug
              JOIN users u ON u.dn = ug.user_dn
             WHERE ug.group_id = ?
             ORDER BY ug.role DESC, u.cn COLLATE NOCASE
        """, (group_id,)).fetchall()
    return jsonify(members=[{
        "dn": r["dn"], "cn": r["cn"], "email": r["email"],
        "is_admin": bool(r["is_admin"]), "is_active": bool(r["is_active"]),
        "added_at": r["added_at"], "role": r["role"] or "member",
    } for r in rows])

@bp.post("/api/admin/groups/<int:group_id>/members")
@require_admin
@require_csrf
def admin_group_add_member(group_id):
    payload = request.get_json(silent=True) or {}
    target_dn = (payload.get("dn") or "").strip()
    if not target_dn or len(target_dn) > 512:
        return jsonify(error="invalid dn"), 400

    with db() as conn:
        if not conn.execute("SELECT 1 FROM groups WHERE id = ?", (group_id,)).fetchone():
            return jsonify(error="group not found"), 404
        if not conn.execute("SELECT 1 FROM users WHERE dn = ?", (target_dn,)).fetchone():
            return jsonify(error="user not found (they must log in once before being added)"), 404
        try:
            conn.execute(
                "INSERT INTO user_groups (user_dn, group_id, added_at) VALUES (?, ?, ?)",
                (target_dn, group_id, time.time()),
            )
        except dbx.IntegrityError:
            return jsonify(error="user is already in this group"), 409

    log_event("admin_group_add_member", "ok",
              group_id=group_id, target_dn=target_dn[:128])
    return jsonify(ok=True)

@bp.delete("/api/admin/groups/<int:group_id>/members")
@require_admin
@require_csrf
def admin_group_remove_member(group_id):
    # DN comes from request body (path-encoding DNs is awkward)
    payload = request.get_json(silent=True) or {}
    target_dn = (payload.get("dn") or "").strip()
    if not target_dn:
        return jsonify(error="missing dn"), 400

    with db() as conn:
        cur = conn.execute(
            "DELETE FROM user_groups WHERE group_id = ? AND user_dn = ?",
            (group_id, target_dn),
        )
        if cur.rowcount == 0:
            return jsonify(error="membership not found"), 404

    log_event("admin_group_remove_member", "ok",
              group_id=group_id, target_dn=target_dn[:128])
    return jsonify(ok=True)

@bp.post("/api/admin/test-email")
@require_admin
@require_csrf
def admin_test_email():
    """Send a test email to verify SMTP wiring. Recipient defaults to the
    requesting admin's saved email; can be overridden by JSON {to: '...'}."""
    payload = request.get_json(silent=True) or {}
    recipient = (payload.get("to") or "").strip() or (g.user or {}).get("email")
    if not recipient:
        return jsonify(error="no recipient: set your email in Settings, or pass {\"to\":\"...\"}"), 400

    if not notify.is_enabled():
        return jsonify(error=f"notify disabled: {notify.disabled_reason()}"), 503

    fake_job = {
        "id": "TEST-" + uuid.uuid4().hex[:8],
        "target_host": "test.example.com",
        "requester_email": recipient,
    }
    ok, reason = notify.send_cert_issued(fake_job, g.identity["dn"])
    log_event("admin_test_email", "ok" if ok else "fail",
              recipient=recipient, reason=reason)
    if ok:
        return jsonify(ok=True, sent_to=recipient, reason=reason)
    return jsonify(error=reason, sent_to=recipient), 502


FEEDBACK_CATEGORIES = ("bug", "feature", "general")


# ============================================================


# ============================================================
# Admin: support bundle (redacted diagnostics for tickets)
# ============================================================
@bp.get("/api/admin/diagnostics")
@require_admin
def admin_diagnostics():
    """Run the configuration self-checks on demand (same battery the support
    bundle embeds), so an operator can rule out the obvious causes before
    opening a ticket."""
    import diagnostics
    report = diagnostics.run_all(get_setting, db)
    log_event("diagnostics", report.get("overall", "error"),
              checks=len(report.get("checks", [])))
    return jsonify(report)


@bp.get("/api/admin/support-bundle")
@require_admin
def admin_support_bundle():
    """Assemble a redacted diagnostic ZIP (versions, capability/FIPS posture,
    schema shape, redacted settings, audit tail). No keys/tokens/license/PII."""
    import support_bundle
    from app import app, APP_VERSION
    import build_mode
    try:
        data, fname = support_bundle.build(
            get_setting=get_setting, db=db, app_version=APP_VERSION,
            edition=build_mode.EDITION, log_event=log_event)
    except Exception as e:  # noqa: BLE001 - never leave the admin without a reason
        log_event("support_bundle", "error", error=str(e)[:200])
        return jsonify(error=f"could not build support bundle: {e}"), 500
    return app.response_class(
        data, mimetype="application/zip",
        headers={"Content-Disposition": f"attachment; filename={fname}"})
