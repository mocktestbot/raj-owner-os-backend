# =========================================================================
# INFRASTRUCTURE & DATABASE SUITE (backend_modules/bp_infra_suite.py)
# Covers: 1. Servers, 2. Cloudflare Workers, 3. MongoDBs, 4. Termux,
#         5. Telegram Bots, 8. Database Management (Live Collection Explorer)
# Auto-loaded by server.py | Persists 100% in MongoDB
# =========================================================================
import time
import uuid

import requests
from flask import Blueprint, jsonify, request

from core.auth_audit import now_ist_str, record_audit, require_owner
from core.database import DB
from core.ssrf_guard import validate_safe_https_url

BP_META = {
    "id": "infra_suite",
    "name": "Infra Suite (Servers, CF, MongoDB, Termux, Bots, DB Manager)",
    "version": "1.0.0",
    "phase": 2,
}

bp = Blueprint("infra_suite", __name__)

INFRA_COLS = {
    "servers": "infra_servers",
    "workers": "infra_workers",
    "mongodbs": "infra_mongodbs",
    "termux": "infra_termux",
    "bots": "infra_bots",
}


def _opt_https(val, label):
    v = str(val or "").strip()
    if not v:
        return True, ""
    ok, res = validate_safe_https_url(v, resolve_dns=False)
    if not ok:
        return False, f"{label}: {res}"
    return True, v.rstrip("/")


@bp.route("/api/infra/summary", methods=["GET"])
def infra_public_summary():
    """Lightweight counts for Dashboard 3D Folder badges (zero sensitive data)."""
    counts = {k: len(DB.col_list(col, limit=500)) for k, col in INFRA_COLS.items()}
    m = DB.get_mongo_stats()
    counts["db_collections"] = int(m.get("collections_count") or 0)
    counts["db_docs"] = int(m.get("total_docs") or 0)
    return jsonify({"ok": True, "counts": counts})


@bp.route("/api/infra/<kind>", methods=["GET", "POST"])
@require_owner
def infra_collection(kind):
    col = INFRA_COLS.get(kind)
    if not col:
        return jsonify({"ok": False, "message": f"Unknown infra type: {kind}"}), 404

    if request.method == "GET":
        items = DB.col_list(col, limit=500)
        return jsonify({"ok": True, "kind": kind, "items": items, "total": len(items), "mongo": DB.get_mongo_stats()})

    body = request.get_json(silent=True) or {}
    name = str(body.get("name") or "").strip()
    if not name:
        return jsonify({"ok": False, "message": "Name required hai"}), 400

    for ukey in ("url", "healthUrl", "dashboardUrl", "webhookUrl"):
        if ukey in body and str(body.get(ukey) or "").strip():
            ok_u, res = _opt_https(body.get(ukey), ukey)
            if not ok_u:
                return jsonify({"ok": False, "message": f"SSRF Guard: {res}"}), 400
            body[ukey] = res

    doc_id = str(body.get("id") or f"{kind}_{uuid.uuid4().hex[:6]}").strip()
    existing = next((x for x in DB.col_list(col, limit=500) if str(x.get("id")) == doc_id), None)
    doc = {
        **(existing or {}),
        **body,
        "id": doc_id,
        "name": name,
        "status": str(body.get("status") or (existing or {}).get("status") or "online").strip().lower(),
        "updated_at": now_ist_str(),
    }
    if "created_at" not in doc:
        doc["created_at"] = now_ist_str()

    saved = DB.col_upsert(col, doc)
    record_audit(f"INFRA_{kind.upper()}_SAVE", saved["id"], "ok", {"name": saved["name"]})
    return jsonify({"ok": True, "item": saved, "mongo": DB.get_mongo_stats()}), 201


@bp.route("/api/infra/<kind>/<item_id>", methods=["PATCH", "DELETE"])
@require_owner
def infra_item(kind, item_id):
    col = INFRA_COLS.get(kind)
    if not col:
        return jsonify({"ok": False, "message": f"Unknown infra type: {kind}"}), 404

    existing = next((x for x in DB.col_list(col, limit=500) if str(x.get("id")) == str(item_id)), None)
    if not existing:
        return jsonify({"ok": False, "message": "Record nahi mila"}), 404

    if request.method == "DELETE":
        DB.col_delete(col, existing["id"])
        record_audit(f"INFRA_{kind.upper()}_DELETE", existing["id"], "ok", {"name": existing.get("name")})
        return jsonify({"ok": True, "deleted": True, "mongo": DB.get_mongo_stats()})

    body = request.get_json(silent=True) or {}
    for ukey in ("url", "healthUrl", "dashboardUrl", "webhookUrl"):
        if ukey in body and str(body.get(ukey) or "").strip():
            ok_u, res = _opt_https(body.get(ukey), ukey)
            if not ok_u:
                return jsonify({"ok": False, "message": f"SSRF Guard: {res}"}), 400
            body[ukey] = res

    updated = {**existing, **body, "id": existing["id"], "updated_at": now_ist_str()}
    saved = DB.col_upsert(col, updated)
    record_audit(f"INFRA_{kind.upper()}_UPDATE", saved["id"], "ok", {"status": saved.get("status")})
    return jsonify({"ok": True, "item": saved, "mongo": DB.get_mongo_stats()})


@bp.route("/api/infra/<kind>/<item_id>/ping", methods=["POST"])
@require_owner
def infra_item_ping(kind, item_id):
    col = INFRA_COLS.get(kind)
    if not col:
        return jsonify({"ok": False, "message": "Invalid infra type"}), 404

    item = next((x for x in DB.col_list(col, limit=500) if str(x.get("id")) == str(item_id)), None)
    if not item:
        return jsonify({"ok": False, "message": "Record nahi mila"}), 404

    target = str(item.get("healthUrl") or item.get("url") or "").strip()
    if not target:
        return jsonify({"ok": False, "message": "Is item ka HTTPS URL set nahi hai"}), 400

    ok_u, reason = validate_safe_https_url(target, resolve_dns=True)
    if not ok_u:
        return jsonify({"ok": False, "message": f"SSRF Guard Blocked: {reason}"}), 400

    t0 = time.time()
    try:
        r = requests.get(target, timeout=8, allow_redirects=False)
        ms = int((time.time() - t0) * 1000)
        ping_info = {"ok": r.status_code < 500, "status": r.status_code, "ms": ms, "at": now_ist_str()}
        item["status"] = "online" if ping_info["ok"] else "degraded"
    except Exception as e:
        ms = int((time.time() - t0) * 1000)
        ping_info = {"ok": False, "status": 0, "ms": ms, "error": type(e).__name__, "at": now_ist_str()}
        item["status"] = "offline"

    item["lastPing"] = ping_info
    item["latencyMs"] = ping_info["ms"]
    saved = DB.col_upsert(col, item)
    record_audit(f"INFRA_{kind.upper()}_PING", saved["id"], "ok" if ping_info["ok"] else "error", ping_info)
    return jsonify({"ok": True, "ping": ping_info, "item": saved})


# =========================================================================
# 8. DATABASE MANAGEMENT — LIVE MONGODB COLLECTION & DOCUMENT EXPLORER
# =========================================================================
@bp.route("/api/db/overview", methods=["GET"])
@require_owner
def db_overview():
    return jsonify({"ok": True, "mongo": DB.get_mongo_stats(), "time_ist": now_ist_str()})


@bp.route("/api/db/collection/<col_name>", methods=["GET"])
@require_owner
def db_browse_collection(col_name):
    cname = str(col_name or "").strip()
    if cname == "os_vault":
        return jsonify({"ok": False, "message": "os_vault protected hai — secrets kabhi plaintext export nahi hote"}), 403
    if not cname or cname.startswith("system."):
        return jsonify({"ok": False, "message": "Invalid collection name"}), 400

    limit = min(100, max(1, int(request.args.get("limit", 40))))
    if DB.db is not None:
        docs = list(DB.db[cname].find({}, {"_id": 0}).sort("updated_ts", -1).limit(limit))
    else:
        if cname == "os_audit":
            docs = DB._mem.get("audit", [])[:limit]
        elif cname == "os_state":
            docs = [{"_key": k, "value": DB._mem.get(k)} for k in ("folders", "prefs", "nodes")]
        else:
            docs = DB.col_list(cname, limit=limit)
    return jsonify({"ok": True, "collection": cname, "count": len(docs), "docs": docs})


@bp.route("/api/db/collection/<col_name>/<doc_id>", methods=["DELETE"])
@require_owner
def db_delete_doc(col_name, doc_id):
    if not DB.is_valid_collection(col_name):
        return jsonify({"ok": False, "message": f"Collection '{col_name}' protected ya invalid hai"}), 403
    deleted = DB.col_delete(col_name, doc_id)
    record_audit("DB_DOC_DELETE", f"{col_name}/{doc_id}", "ok" if deleted else "not_found")
    return jsonify({"ok": True, "deleted": deleted, "mongo": DB.get_mongo_stats()})
