# =========================================================================
# PHASE 1 CORE BLUEPRINT (backend_modules/bp_os_core.py)
# Syncs Auto-Folders, Preferences, Connected Nodes, Vault & Audit Logs!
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
    "name": "Owner OS Core Kernel",
    "version": "1.0.0",
    "phase": 1,
}

bp = Blueprint("os_core", __name__)


@bp.route("/api/os/bootstrap", methods=["GET"])
@require_owner
def os_bootstrap():
    """Single lightweight call to restore all Owner OS folders, order & nodes on any device."""
    return jsonify({
        "ok": True,
        "time_ist": now_ist_str(),
        "storage": DB.mode,
        "folders": DB.get_doc("folders", []),
        "prefs": DB.get_doc("prefs", {"disabled": [], "order": []}),
        "nodes": DB.get_doc("nodes", {}),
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
    return jsonify({"ok": True, "folder": item, "folders": folders}), 201


@bp.route("/api/os/folders/<folder_id>", methods=["DELETE"])
@require_owner
def os_folder_delete(folder_id):
    folders = list(DB.get_doc("folders", []) or [])
    new_list = [f for f in folders if f.get("id") != folder_id]
    DB.set_doc("folders", new_list)
    record_audit("FOLDER_DELETE", folder_id, "ok")
    return jsonify({"ok": True, "folders": new_list})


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
    """Server-side SSRF-safe health check of all connected Render & Cloudflare nodes."""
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
    """Write-only encrypted secrets manager (NEVER returns plaintext secrets)."""
    if request.method == "GET":
        return jsonify({"ok": True, "refs": VAULT.list_refs()})

    body = request.get_json(silent=True) or {}
    ref = str(body.get("secret_ref") or "").strip()
    if request.method == "DELETE":
        removed = VAULT.revoke(ref)
        record_audit("VAULT_REVOKE", ref or "unknown", "ok" if removed else "not_found")
        return jsonify({"ok": True, "revoked": removed})

    secret = str(body.get("secret") or "").strip()
    if not ref or not secret:
        return jsonify({"ok": False, "message": "secret_ref and secret are required"}), 400
    meta = VAULT.put(ref, secret)
    record_audit("VAULT_ROTATE", ref, "ok")
    return jsonify({"ok": True, **meta})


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
