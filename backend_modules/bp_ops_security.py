# =========================================================================
# SECURITY, BACKUP, RBAC STAFF, SUPPORT, OWNER TOOLS & MAINTENANCE
# Covers: 9. Security Management, 10. Backup & Recovery (SHA-256 Verified),
#         11. Admin & Staff Control, 12. Support Desk,
#         13. Advanced Owner Tools, 14. Advanced Security, 15. Maintenance
# =========================================================================
import hashlib
import json
import secrets
import uuid

from flask import Blueprint, jsonify, request

from core.auth_audit import now_ist_str, recent_audit, record_audit, require_owner
from core.database import DB
from core.vault_crypto import VAULT

BP_META = {
    "id": "ops_security",
    "name": "Security, Backup, RBAC Staff, Support, Owner Tools & Maintenance",
    "version": "1.0.0",
    "phase": 2,
}

bp = Blueprint("ops_security", __name__)

STAFF_COL = "rbac_staff"
SUPPORT_COL = "support_tickets"
BACKUP_COL = "os_backups"

DEFAULT_SEC = {
    "mfaRequired": True,
    "strictHttpsOnly": True,
    "ssrfShield": True,
    "sessionTimeoutMins": 60,
    "rateLimitRpm": 120,
    "autoBlockBruteForce": True,
    "ipAllowlist": [],
    "recoveryCodes": [],
    "threatLog": [],
}

DEFAULT_MAINT = {
    "globalMaintenance": False,
    "readOnlyLock": False,
    "aiKillSwitch": False,
    "deployFreeze": False,
    "maintenanceTitle": "System Under Scheduled Upgrade",
    "maintenanceMessage": "Ham system upgrade kar rahe hain. 15 minute mein wapas live ho jayega.",
    "broadcastNotice": "",
    "broadcastEnabled": False,
    "serviceSwitches": {
        "coachingsPortal": True,
        "utrPayments": True,
        "testSeries": True,
        "telegramBots": True,
        "termuxSync": True,
        "newRegistrations": True,
    },
}


@bp.route("/api/ops/summary", methods=["GET"])
def ops_public_summary():
    tickets = DB.col_list(SUPPORT_COL, limit=400)
    open_tkt = sum(1 for t in tickets if str(t.get("status", "")).lower() in ("open", "pending", "in_progress"))
    maint = {**DEFAULT_MAINT, **(DB.get_doc("ops_maintenance", {}) or {})}
    return jsonify({
        "ok": True,
        "staff_total": len(DB.col_list(STAFF_COL, limit=200)),
        "tickets_open": open_tkt,
        "backups_total": len(DB.col_list(BACKUP_COL, limit=100)),
        "global_maintenance": bool(maint.get("globalMaintenance")),
        "read_only": bool(maint.get("readOnlyLock")),
    })


# =========================================================================
# 9 & 14. SECURITY MANAGEMENT & ADVANCED SECURITY
# =========================================================================
@bp.route("/api/ops/security", methods=["GET", "POST"])
@require_owner
def ops_security():
    cur = {**DEFAULT_SEC, **(DB.get_doc("ops_security", {}) or {})}
    if request.method == "GET":
        return jsonify({
            "ok": True,
            "security": cur,
            "vault_refs": VAULT.list_refs(),
            "audit": recent_audit(limit=50),
        })

    body = request.get_json(silent=True) or {}
    if body.get("rotateRecoveryCodes"):
        cur["recoveryCodes"] = [
            f"RAJ-{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}" for _ in range(4)
        ]
        DB.set_doc("ops_security", cur)
        record_audit("RECOVERY_CODES_ROTATE", "ops_security", "ok")
        return jsonify({"ok": True, "security": cur})

    for bkey in ("mfaRequired", "strictHttpsOnly", "ssrfShield", "autoBlockBruteForce"):
        if bkey in body:
            cur[bkey] = bool(body[bkey])
    for nkey in ("sessionTimeoutMins", "rateLimitRpm"):
        if nkey in body:
            cur[nkey] = max(5, int(body[nkey]))
    if isinstance(body.get("ipAllowlist"), list):
        cur["ipAllowlist"] = [str(x).strip() for x in body["ipAllowlist"] if str(x).strip()]

    DB.set_doc("ops_security", cur)
    record_audit("SECURITY_POLICY_SAVE", "ops_security", "ok")
    return jsonify({"ok": True, "security": cur})


# =========================================================================
# 10. BACKUP & RECOVERY (REAL SHA-256 VERIFIED SNAPSHOTS IN MONGODB)
# =========================================================================
@bp.route("/api/ops/backups", methods=["GET", "POST"])
@require_owner
def ops_backups():
    if request.method == "GET":
        items = DB.col_list(BACKUP_COL, limit=100)
        # Strip heavy payload from list view
        summary_list = [{k: v for k, v in b.items() if k != "snapshotData"} for b in items]
        return jsonify({"ok": True, "backups": summary_list, "mongo": DB.get_mongo_stats()})

    body = request.get_json(silent=True) or {}
    scope = str(body.get("scope") or "Full OS Metadata + Collections (Secret-Free)").strip()

    # Build real secret-free JSON snapshot across collections!
    snap_cols = {}
    export_names = [
        "coachings", "infra_servers", "infra_workers", "infra_mongodbs",
        "infra_termux", "infra_bots", "custom_platforms",
        "finance_utrs", "finance_coupons", "finance_codes",
        "rbac_staff", "support_tickets",
    ]
    total_records = 0
    for cn in export_names:
        rows = DB.col_list(cn, limit=500)
        snap_cols[cn] = rows
        total_records += len(rows)

    snapshot_obj = {
        "scope": scope,
        "created_at": now_ist_str(),
        "os_state": {
            "maintenance": DB.get_doc("ops_maintenance", DEFAULT_MAINT),
            "finance_config": DB.get_doc("finance_config", {}),
            "nodes": DB.get_doc("nodes", {}),
        },
        "collections": snap_cols,
    }
    raw_bytes = json.dumps(snapshot_obj, ensure_ascii=False, sort_keys=True).encode("utf-8")
    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    size_kb = round(len(raw_bytes) / 1024.0, 2)
    bkp_id = f"BKP-{uuid.uuid4().hex[:8].upper()}"

    doc = {
        "id": bkp_id,
        "scope": scope,
        "sizeKb": size_kb,
        "recordsCount": total_records,
        "sha256": sha256,
        "verified": True,
        "created_at": now_ist_str(),
        "snapshotData": snapshot_obj,
    }
    DB.col_upsert(BACKUP_COL, doc)
    record_audit("BACKUP_CREATE", bkp_id, "ok", {"sha256": sha256[:16], "records": total_records})
    return jsonify({"ok": True, "backup": {k: v for k, v in doc.items() if k != "snapshotData"}, "mongo": DB.get_mongo_stats()}), 201


@bp.route("/api/ops/backups/<bkp_id>/verify", methods=["POST"])
@require_owner
def ops_backup_verify(bkp_id):
    b = next((x for x in DB.col_list(BACKUP_COL, limit=100) if x.get("id") == bkp_id), None)
    if not b:
        return jsonify({"ok": False, "message": "Backup nahi mila"}), 404
    raw = json.dumps(b.get("snapshotData") or {}, ensure_ascii=False, sort_keys=True).encode("utf-8")
    calc = hashlib.sha256(raw).hexdigest()
    matched = (calc == b.get("sha256"))
    record_audit("BACKUP_VERIFY", bkp_id, "ok" if matched else "mismatch")
    return jsonify({"ok": matched, "matched": matched, "sha256": calc, "records": b.get("recordsCount", 0)})


@bp.route("/api/ops/backups/<bkp_id>/download", methods=["GET"])
@require_owner
def ops_backup_download(bkp_id):
    b = next((x for x in DB.col_list(BACKUP_COL, limit=100) if x.get("id") == bkp_id), None)
    if not b:
        return jsonify({"ok": False, "message": "Backup nahi mila"}), 404
    return jsonify({"ok": True, "backup_id": bkp_id, "sha256": b.get("sha256"), "data": b.get("snapshotData")})


@bp.route("/api/ops/backups/<bkp_id>", methods=["DELETE"])
@require_owner
def ops_backup_delete(bkp_id):
    DB.col_delete(BACKUP_COL, bkp_id)
    record_audit("BACKUP_DELETE", bkp_id, "ok")
    return jsonify({"ok": True, "deleted": True, "mongo": DB.get_mongo_stats()})


# =========================================================================
# 11. ADMIN & STAFF CONTROL (RBAC)
# =========================================================================
@bp.route("/api/ops/staff", methods=["GET", "POST"])
@require_owner
def ops_staff():
    if request.method == "GET":
        return jsonify({"ok": True, "staff": DB.col_list(STAFF_COL, limit=200)})

    body = request.get_json(silent=True) or {}
    name = str(body.get("name") or "").strip()
    if not name:
        return jsonify({"ok": False, "message": "Staff Name required hai"}), 400
    doc = {
        "id": str(body.get("id") or f"stf_{uuid.uuid4().hex[:6]}"),
        "name": name,
        "role": str(body.get("role") or "SUPPORT").upper(),
        "scope": str(body.get("scope") or "RWA Sky Only").strip(),
        "contact": str(body.get("contact") or "").strip(),
        "status": str(body.get("status") or "active").lower(),
        "permissions": list(body.get("permissions") or ["read"]),
        "created_at": now_ist_str(),
    }
    saved = DB.col_upsert(STAFF_COL, doc)
    record_audit("RBAC_STAFF_SAVE", saved["id"], "ok", {"name": name, "role": doc["role"]})
    return jsonify({"ok": True, "member": saved, "mongo": DB.get_mongo_stats()}), 201


@bp.route("/api/ops/staff/<sid>", methods=["PATCH", "DELETE"])
@require_owner
def ops_staff_item(sid):
    m = next((x for x in DB.col_list(STAFF_COL, limit=200) if x.get("id") == sid), None)
    if not m:
        return jsonify({"ok": False, "message": "Staff member nahi mila"}), 404
    if request.method == "DELETE":
        DB.col_delete(STAFF_COL, sid)
        record_audit("RBAC_STAFF_DEL", sid, "ok")
        return jsonify({"ok": True, "deleted": True})
    body = request.get_json(silent=True) or {}
    for k in ("name", "role", "scope", "contact", "status"):
        if k in body:
            m[k] = str(body[k]).strip()
    saved = DB.col_upsert(STAFF_COL, m)
    record_audit("RBAC_STAFF_UPDATE", sid, "ok", {"status": saved.get("status")})
    return jsonify({"ok": True, "member": saved})


# =========================================================================
# 12. SUPPORT DESK (TICKETS, REQUESTS, REVIEWS & 2-WAY REPLIES)
# =========================================================================
@bp.route("/api/ops/support", methods=["GET", "POST"])
@require_owner
def ops_support():
    if request.method == "GET":
        return jsonify({"ok": True, "tickets": DB.col_list(SUPPORT_COL, limit=400)})

    body = request.get_json(silent=True) or {}
    subject = str(body.get("subject") or "").strip()
    if not subject:
        return jsonify({"ok": False, "message": "Subject required hai"}), 400
    doc = {
        "id": str(body.get("id") or f"TKT-{uuid.uuid4().hex[:5].upper()}"),
        "kind": str(body.get("kind") or "support").lower(),
        "priority": str(body.get("priority") or "medium").lower(),
        "status": str(body.get("status") or "open").lower(),
        "userName": str(body.get("userName") or "Student").strip(),
        "phone": str(body.get("phone") or "").strip(),
        "subject": subject,
        "message": str(body.get("message") or "").strip(),
        "replies": [],
        "created_at": now_ist_str(),
    }
    saved = DB.col_upsert(SUPPORT_COL, doc)
    record_audit("SUPPORT_CREATE", saved["id"], "ok", {"subject": subject})
    return jsonify({"ok": True, "ticket": saved, "mongo": DB.get_mongo_stats()}), 201


@bp.route("/api/ops/support/<tid>/reply", methods=["POST"])
@require_owner
def ops_support_reply(tid):
    tk = next((x for x in DB.col_list(SUPPORT_COL, limit=400) if x.get("id") == tid), None)
    if not tk:
        return jsonify({"ok": False, "message": "Ticket nahi mila"}), 404
    body = request.get_json(silent=True) or {}
    msg = str(body.get("message") or "").strip()
    if msg:
        tk.setdefault("replies", []).append({"sender": "Owner", "message": msg, "at": now_ist_str()})
    if body.get("status"):
        tk["status"] = str(body["status"]).lower()
    saved = DB.col_upsert(SUPPORT_COL, tk)
    record_audit("SUPPORT_REPLY", tid, "ok", {"status": saved["status"]})
    return jsonify({"ok": True, "ticket": saved})


@bp.route("/api/ops/support/<tid>", methods=["DELETE"])
@require_owner
def ops_support_delete(tid):
    DB.col_delete(SUPPORT_COL, tid)
    record_audit("SUPPORT_DELETE", tid, "ok")
    return jsonify({"ok": True, "deleted": True})


# =========================================================================
# 13 & 15. MAINTENANCE, KILL SWITCHES & ADVANCED OWNER TOOLS
# =========================================================================
@bp.route("/api/ops/maintenance", methods=["GET", "POST"])
@require_owner
def ops_maintenance():
    cur = {**DEFAULT_MAINT, **(DB.get_doc("ops_maintenance", {}) or {})}
    if request.method == "GET":
        return jsonify({"ok": True, "maintenance": cur})

    body = request.get_json(silent=True) or {}
    for bkey in ("globalMaintenance", "readOnlyLock", "aiKillSwitch", "deployFreeze", "broadcastEnabled"):
        if bkey in body:
            cur[bkey] = bool(body[bkey])
    for skey in ("maintenanceTitle", "maintenanceMessage", "broadcastNotice"):
        if skey in body:
            cur[skey] = str(body[skey] or "").strip()
    if isinstance(body.get("serviceSwitches"), dict):
        cur["serviceSwitches"] = {**(cur.get("serviceSwitches") or {}), **{k: bool(v) for k, v in body["serviceSwitches"].items()}}

    DB.set_doc("ops_maintenance", cur)
    record_audit("MAINTENANCE_UPDATE", "ops_maintenance", "ok", {
        "globalMaintenance": cur["globalMaintenance"],
        "readOnlyLock": cur["readOnlyLock"],
    })
    return jsonify({"ok": True, "maintenance": cur})


@bp.route("/api/ops/global-search", methods=["GET"])
@require_owner
def ops_global_search():
    """Owner Super Search across ALL MongoDB collections."""
    q = str(request.args.get("q") or "").strip().lower()
    if not q:
        return jsonify({"ok": True, "hits": []})

    hits = []
    search_map = [
        ("coachings", "🏫 Coaching"),
        ("infra_servers", "🖥️ Server"),
        ("infra_workers", "☁️ Worker"),
        ("infra_mongodbs", "🍃 MongoDB"),
        ("infra_termux", "📱 Termux"),
        ("infra_bots", "🤖 Bot"),
        ("custom_platforms", "🧩 Platform"),
        ("finance_utrs", "💳 UTR"),
        ("rbac_staff", "👮 Staff"),
        ("support_tickets", "🆘 Ticket"),
    ]
    for col, tag in search_map:
        for doc in DB.col_list(col, limit=200):
            blob = json.dumps(doc, ensure_ascii=False).lower()
            if q in blob:
                hits.append({
                    "tag": tag,
                    "collection": col,
                    "id": doc.get("id"),
                    "title": doc.get("name") or doc.get("subject") or doc.get("utr") or doc.get("id"),
                    "sub": doc.get("url") or doc.get("portalUrl") or doc.get("baseUrl") or doc.get("itemTitle") or doc.get("status") or "",
                })
                if len(hits) >= 30:
                    return jsonify({"ok": True, "hits": hits})
    return jsonify({"ok": True, "hits": hits})
