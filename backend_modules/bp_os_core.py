# =========================================================================
# PHASE 1 CORE BLUEPRINT (backend_modules/bp_os_core.py)
# - Live MongoDB Stats (/api/os/live-stats) for Direct Dashboard Display
# - Auto-Folders, Nodes, Vault, Audit Sync
# - Universal MongoDB Collection Store (/api/os/store/<collection>)
#   so EVERY future module permanently saves data in MongoDB!
# =========================================================================
import time
import uuid

import requests
from flask import Blueprint, current_app, jsonify, request

from core.auth_audit import now_ist_str, recent_audit, record_audit, require_owner
from core.database import DB
from core.ssrf_guard import validate_safe_https_url
from core.vault_crypto import VAULT

BP_META = {
    "id": "os_core",
    "name": "Owner OS Core Kernel + MongoDB Live Stats",
    "version": "1.2.0",
    "phase": 1,
}

bp = Blueprint("os_core", __name__)


@bp.route("/api/os/live-stats", methods=["GET"])
def os_live_stats():
    """Lightweight read-only telemetry (zero secrets/PII) so Dashboard connects directly on load."""
    stats = DB.get_mongo_stats()
    return jsonify({
        "ok": True,
        "service": "raj-owner-os-backend",
        "time_ist": now_ist_str(),
        "modules_loaded": len(current_app.config.get("LOADED_MODULES", [])),
        "module_errors": len(current_app.config.get("MODULE_ERRORS", [])),
        "loaded_modules": current_app.config.get("LOADED_MODULES", []),
        "mongo": stats,
    })


@bp.route("/api/os/bootstrap", methods=["GET"])
@require_owner
def os_bootstrap():
    """Full authenticated state restore + live MongoDB stats across PC & Mobile."""
    return jsonify({
        "ok": True,
        "time_ist": now_ist_str(),
        "storage": DB.mode,
        "folders": DB.get_doc("folders", []),
        "prefs": DB.get_doc("prefs", {"disabled": [], "order": []}),
        "nodes": DB.get_doc("nodes", {}),
        "mongo": DB.get_mongo_stats(),
        "loaded_modules": current_app.config.get("LOADED_MODULES", []),
        "module_errors": current_app.config.get("MODULE_ERRORS", []),
    })


@bp.route("/api/os/folders", methods=["GET", "POST"])
@require_owner
def os_folders():
    folders = list(DB.get_doc("folders", []) or [])
    if request.method == "GET":
        return jsonify({"ok": True, "folders": folders})

    body = request.get_json(silent=True) or {}
    name = str(body.get("name") or "").strip()
    if not name:
        return jsonify({"ok": False, "message": "Folder name is required"}), 400

    target_url = str(body.get("targetUrl") or "").strip()
    if target_url:
        ok_u, reason = validate_safe_https_url(target_url, resolve_dns=False)
        if not ok_u:
            return jsonify({"ok": False, "message": f"SSRF Guard: {reason}"}), 400

    item = {
        "id": str(body.get("id") or f"cf_{uuid.uuid4().hex[:6]}"),
        "name": name,
        "subtitle": str(body.get("subtitle") or "Module Folder").strip(),
        "icon": str(body.get("icon") or "📁").strip() or "📁",
        "color": str(body.get("color") or "blue").strip(),
        "targetUrl": target_url,
        "notes": str(body.get("notes") or "").strip(),
        "source": "custom",
        "created_at": now_ist_str(),
    }
    folders = [f for f in folders if f.get("id") != item["id"]]
    folders.append(item)
    DB.set_doc("folders", folders)
    record_audit("FOLDER_SAVE", item["id"], "ok", {"name": item["name"]})
    return jsonify({"ok": True, "folder": item, "folders": folders, "mongo": DB.get_mongo_stats()}), 201


@bp.route("/api/os/folders/<folder_id>", methods=["DELETE"])
@require_owner
def os_folder_delete(folder_id):
    folders = list(DB.get_doc("folders", []) or [])
    new_list = [f for f in folders if f.get("id") != folder_id]
    DB.set_doc("folders", new_list)
    record_audit("FOLDER_DELETE", folder_id, "ok")
    return jsonify({"ok": True, "folders": new_list, "mongo": DB.get_mongo_stats()})


@bp.route("/api/os/folders/prefs", methods=["POST"])
@require_owner
def os_folder_prefs():
    body = request.get_json(silent=True) or {}
    prefs = {
        "disabled": [str(x) for x in (body.get("disabled") or [])],
        "order": [str(x) for x in (body.get("order") or [])],
    }
    DB.set_doc("prefs", prefs)
    record_audit("FOLDER_PREFS_UPDATE", "desktop_layout", "ok", {"hidden_count": len(prefs["disabled"])})
    return jsonify({"ok": True, "prefs": prefs})


# =========================================================================
# UNIVERSAL MONGODB DATA STORE FOR ALL FUTURE MODULES
# Any future module (coachings, utrs, users, platforms, tests, bots, termux)
# saves permanently into MongoDB via /api/os/store/<collection>
# =========================================================================
@bp.route("/api/os/store/<col_name>", methods=["GET", "POST"])
@require_owner
def os_universal_store(col_name):
    if not DB.is_valid_collection(col_name):
        return jsonify({"ok": False, "message": f"Invalid or protected collection '{col_name}'"}), 400
    if request.method == "GET":
        limit = min(500, max(1, int(request.args.get("limit", 300))))
        return jsonify({"ok": True, "collection": col_name, "items": DB.col_list(col_name, limit=limit)})

    body = request.get_json(silent=True) or {}
    if not isinstance(body, dict):
        return jsonify({"ok": False, "message": "JSON object required"}), 400
    saved = DB.col_upsert(col_name, body)
    record_audit("STORE_SAVE", f"{col_name}/{saved['id']}", "ok")
    return jsonify({"ok": True, "collection": col_name, "item": saved, "mongo": DB.get_mongo_stats()}), 201


@bp.route("/api/os/store/<col_name>/<item_id>", methods=["DELETE"])
@require_owner
def os_universal_store_delete(col_name, item_id):
    if not DB.is_valid_collection(col_name):
        return jsonify({"ok": False, "message": f"Invalid or protected collection '{col_name}'"}), 400
    deleted = DB.col_delete(col_name, item_id)
    record_audit("STORE_DELETE", f"{col_name}/{item_id}", "ok" if deleted else "not_found")
    return jsonify({"ok": True, "deleted": deleted, "mongo": DB.get_mongo_stats()})


@bp.route("/api/os/nodes", methods=["GET", "POST"])
@require_owner
def os_nodes():
    if request.method == "GET":
        return jsonify({"ok": True, "nodes": DB.get_doc("nodes", {})})

    body = request.get_json(silent=True) or {}
    cur = dict(DB.get_doc("nodes", {}) or {})
    for key in ("skyEdge", "hp11", "courseVault", "testVault", "ownerCore"):
        if key in body:
            val = str(body.get(key) or "").strip().rstrip("/")
            if val:
                ok_u, reason = validate_safe_https_url(val, resolve_dns=False)
                if not ok_u:
                    return jsonify({"ok": False, "message": f"{key}: {reason}"}), 400
            cur[key] = val
    if "skySlug" in body:
        cur["skySlug"] = str(body.get("skySlug") or "rwa").strip()
    DB.set_doc("nodes", cur)
    record_audit("NODES_UPDATE", "distributed_nodes", "ok", {"keys": list(cur.keys())})
    return jsonify({"ok": True, "nodes": cur})


@bp.route("/api/os/nodes/ping", methods=["POST"])
@require_owner
def os_nodes_ping():
    nodes = DB.get_doc("nodes", {}) or {}
    targets = {
        "courseVault": f"{nodes.get('courseVault', '').rstrip('/')}/health" if nodes.get("courseVault") else "",
        "skyEdge": f"{nodes.get('skyEdge', '').rstrip('/')}/api/v1/sky/health" if nodes.get("skyEdge") else "",
        "hp11": f"{nodes.get('hp11', '').rstrip('/')}/api/get_tokens" if nodes.get("hp11") else "",
        "testVault": f"{nodes.get('testVault', '').rstrip('/')}/api/vault/series" if nodes.get("testVault") else "",
    }
    results = {}
    for name, url in targets.items():
        if not url:
            results[name] = {"ok": False, "status": 0, "ms": 0, "detail": "Not configured"}
            continue
        ok_u, reason = validate_safe_https_url(url, resolve_dns=True)
        if not ok_u:
            results[name] = {"ok": False, "status": 400, "ms": 0, "detail": f"SSRF Blocked: {reason}"}
            continue
        t0 = time.time()
        try:
            r = requests.get(url, timeout=6, allow_redirects=False)
            results[name] = {"ok": r.status_code < 500, "status": r.status_code, "ms": int((time.time() - t0) * 1000)}
        except Exception as e:
            results[name] = {"ok": False, "status": 0, "ms": int((time.time() - t0) * 1000), "detail": type(e).__name__}

    record_audit("NODES_PING", "all_nodes", "ok", {"online": sum(1 for v in results.values() if v.get("ok"))})
    return jsonify({"ok": True, "results": results, "time_ist": now_ist_str()})


@bp.route("/api/os/vault", methods=["GET", "POST", "DELETE"])
@require_owner
def os_vault():
    if request.method == "GET":
        return jsonify({"ok": True, "refs": VAULT.list_refs()})

    body = request.get_json(silent=True) or {}
    ref = str(body.get("secret_ref") or "").strip()
    if request.method == "DELETE":
        removed = VAULT.revoke(ref)
        record_audit("VAULT_REVOKE", ref or "unknown", "ok" if removed else "not_found")
        return jsonify({"ok": True, "revoked": removed, "mongo": DB.get_mongo_stats()})

    secret = str(body.get("secret") or "").strip()
    if not ref or not secret:
        return jsonify({"ok": False, "message": "secret_ref and secret are required"}), 400
    meta = VAULT.put(ref, secret)
    record_audit("VAULT_ROTATE", ref, "ok")
    return jsonify({"ok": True, **meta, "mongo": DB.get_mongo_stats()})


@bp.route("/api/os/audit", methods=["GET"])
@require_owner
def os_audit():
    limit = min(200, max(1, int(request.args.get("limit", 80))))
    return jsonify({"ok": True, "events": recent_audit(limit=limit)})


@bp.route("/api/os/modules", methods=["GET"])
@require_owner
def os_modules():
    return jsonify({
        "ok": True,
        "loaded_modules": current_app.config.get("LOADED_MODULES", []),
        "module_errors": current_app.config.get("MODULE_ERRORS", []),
    })
