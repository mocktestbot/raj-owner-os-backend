# =========================================================================
# PLATFORMS CREATOR (M41) + FINANCIAL MANAGEMENT (bp_platforms_finance.py)
# Covers: 6. Create Platform (Endpoints, SSRF Live Test, Vault, Clone)
#         7. Financial Management (UTR Approvals, Dual UPI, Coupons, Codes, Ledger)
# =========================================================================
import copy
import re
import time
import uuid
from urllib.parse import urlparse

import requests
from flask import Blueprint, jsonify, request

from core.auth_audit import now_ist_str, record_audit, require_owner
from core.database import DB
from core.ssrf_guard import BREAKERS, validate_safe_https_url
from core.vault_crypto import VAULT

BP_META = {
    "id": "platforms_finance",
    "name": "Module 41 Platform Creator + Financial Management",
    "version": "1.0.0",
    "phase": 2,
}

bp = Blueprint("platforms_finance", __name__)

PLAT_COL = "custom_platforms"
UTR_COL = "finance_utrs"
COUPON_COL = "finance_coupons"
CODE_COL = "finance_codes"


def _extract_json_path(obj, path_expr: str):
    if not isinstance(obj, (dict, list)):
        return None
    clean = str(path_expr or "").strip().lstrip("$").lstrip(".")
    if not clean:
        return obj
    cur = obj
    for part in clean.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return None
    return cur


@bp.route("/api/pf/summary", methods=["GET"])
def pf_public_summary():
    plats = DB.col_list(PLAT_COL, limit=300)
    utrs = DB.col_list(UTR_COL, limit=500)
    pending_utrs = sum(1 for u in utrs if str(u.get("status", "")).lower() == "pending")
    return jsonify({
        "ok": True,
        "platforms_total": len(plats),
        "platforms_spawned": [
            {
                "id": p.get("id"),
                "name": p.get("name"),
                "category": p.get("category") or "Platform",
                "icon": p.get("icon") or "🧩",
                "color": p.get("color") or "purple",
                "status": p.get("status") or "active",
            }
            for p in plats
            if p.get("spawnFolder") and p.get("status") != "archived"
        ],
        "utrs_pending": pending_utrs,
        "utrs_total": len(utrs),
    })


# =========================================================================
# 6. CREATE PLATFORM (MODULE 41 — UNIVERSAL API & DASHBOARD BUILDER)
# =========================================================================
@bp.route("/api/platforms", methods=["GET", "POST"])
@require_owner
def platforms_collection():
    if request.method == "GET":
        items = DB.col_list(PLAT_COL, limit=300)
        return jsonify({"ok": True, "platforms": items, "total": len(items), "mongo": DB.get_mongo_stats()})

    body = request.get_json(silent=True) or {}
    name = str(body.get("name") or "").strip()
    if not name:
        return jsonify({"ok": False, "message": "Platform Name required hai"}), 400

    base_url = str(body.get("baseUrl") or "").strip().rstrip("/")
    if base_url:
        ok_u, reason = validate_safe_https_url(base_url, resolve_dns=False)
        if not ok_u:
            return jsonify({"ok": False, "message": f"SSRF Guard: {reason}"}), 400

    pid = str(body.get("id") or re.sub(r"[^a-z0-9_-]+", "_", name.lower()).strip("_-")[:28] or f"plat_{uuid.uuid4().hex[:5]}").strip()
    existing = next((x for x in DB.col_list(PLAT_COL, limit=300) if str(x.get("id")) == pid), None)

    doc = {
        **(existing or {}),
        "id": pid,
        "name": name,
        "category": str(body.get("category") or (existing or {}).get("category") or "API").strip(),
        "env": str(body.get("env") or (existing or {}).get("env") or "Production").strip(),
        "icon": str(body.get("icon") or (existing or {}).get("icon") or "🧩").strip() or "🧩",
        "color": str(body.get("color") or (existing or {}).get("color") or "purple").strip(),
        "description": str(body.get("description") if "description" in body else (existing or {}).get("description", "")).strip(),
        "baseUrl": base_url or (existing or {}).get("baseUrl", ""),
        "apiPrefix": str(body.get("apiPrefix") if "apiPrefix" in body else (existing or {}).get("apiPrefix", "")).strip(),
        "timeoutMs": max(1000, min(25000, int(body.get("timeoutMs") or (existing or {}).get("timeoutMs") or 10000))),
        "authType": str(body.get("authType") or (existing or {}).get("authType") or "bearer").strip(),
        "authHeader": str(body.get("authHeader") or (existing or {}).get("authHeader") or "Authorization").strip(),
        "secretRef": (existing or {}).get("secretRef") or f"vault://platform/{pid}/primary",
        "secretConfigured": bool((existing or {}).get("secretConfigured", False)),
        "spawnFolder": bool(body.get("spawnFolder") if "spawnFolder" in body else (existing or {}).get("spawnFolder", True)),
        "status": str(body.get("status") or (existing or {}).get("status") or "active").strip().lower(),
        "endpoints": list(body.get("endpoints") if isinstance(body.get("endpoints"), list) else (existing or {}).get("endpoints", [])),
        "headers": list(body.get("headers") if isinstance(body.get("headers"), list) else (existing or {}).get("headers", [])),
        "updated_at": now_ist_str(),
    }
    if "created_at" not in doc:
        doc["created_at"] = now_ist_str()

    # Optional write-only secret save right inside create/update
    raw_sec = str(body.get("secretValue") or "").strip()
    if raw_sec:
        VAULT.put(doc["secretRef"], raw_sec)
        doc["secretConfigured"] = True

    saved = DB.col_upsert(PLAT_COL, doc)
    record_audit("PLATFORM_SAVE", saved["id"], "ok", {"name": saved["name"], "status": saved["status"]})
    return jsonify({"ok": True, "platform": saved, "mongo": DB.get_mongo_stats()}), 201


@bp.route("/api/platforms/<pid>", methods=["DELETE"])
@require_owner
def platform_delete(pid):
    existing = next((x for x in DB.col_list(PLAT_COL, limit=300) if str(x.get("id")) == str(pid)), None)
    if not existing:
        return jsonify({"ok": False, "message": "Platform nahi mila"}), 404
    DB.col_delete(PLAT_COL, existing["id"])
    record_audit("PLATFORM_DELETE", existing["id"], "ok", {"name": existing.get("name")})
    return jsonify({"ok": True, "deleted": True, "mongo": DB.get_mongo_stats()})


@bp.route("/api/platforms/<pid>/clone", methods=["POST"])
@require_owner
def platform_clone(pid):
    orig = next((x for x in DB.col_list(PLAT_COL, limit=300) if str(x.get("id")) == str(pid)), None)
    if not orig:
        return jsonify({"ok": False, "message": "Platform nahi mila"}), 404
    cloned = copy.deepcopy(orig)
    new_id = f"{orig['id']}_copy_{uuid.uuid4().hex[:4]}"
    cloned["id"] = new_id
    cloned["name"] = f"{orig['name']} (Clone)"
    cloned["status"] = "draft"
    cloned["secretRef"] = f"vault://platform/{new_id}/primary"
    cloned["secretConfigured"] = False
    cloned["updated_at"] = now_ist_str()
    saved = DB.col_upsert(PLAT_COL, cloned)
    record_audit("PLATFORM_CLONE", new_id, "ok", {"from": pid})
    return jsonify({"ok": True, "platform": saved}), 201


@bp.route("/api/platforms/<pid>/endpoints", methods=["POST"])
@require_owner
def platform_add_endpoint(pid):
    p = next((x for x in DB.col_list(PLAT_COL, limit=300) if str(x.get("id")) == str(pid)), None)
    if not p:
        return jsonify({"ok": False, "message": "Platform nahi mila"}), 404
    body = request.get_json(silent=True) or {}
    ep_name = str(body.get("name") or "").strip()
    ep_path = str(body.get("path") or "").strip()
    if not ep_name or not ep_path.startswith("/"):
        return jsonify({"ok": False, "message": "Endpoint Name aur '/' se shuru hone wala Path required hai"}), 400

    ep = {
        "id": str(body.get("id") or f"ep_{uuid.uuid4().hex[:5]}"),
        "name": ep_name,
        "method": str(body.get("method") or "GET").upper(),
        "path": ep_path,
        "responsePath": str(body.get("responsePath") or "$.ok").strip(),
    }
    eps = [x for x in (p.get("endpoints") or []) if x.get("id") != ep["id"]]
    eps.append(ep)
    p["endpoints"] = eps
    p["updated_at"] = now_ist_str()
    saved = DB.col_upsert(PLAT_COL, p)
    record_audit("PLATFORM_ENDPOINT_SAVE", f"{pid}/{ep['id']}", "ok", ep)
    return jsonify({"ok": True, "platform": saved, "endpoint": ep}), 201


@bp.route("/api/platforms/<pid>/endpoints/<ep_id>/test", methods=["POST"])
@require_owner
def platform_test_endpoint(pid, ep_id):
    p = next((x for x in DB.col_list(PLAT_COL, limit=300) if str(x.get("id")) == str(pid)), None)
    if not p:
        return jsonify({"ok": False, "message": "Platform nahi mila"}), 404
    ep = next((e for e in (p.get("endpoints") or []) if e.get("id") == ep_id), None)
    if not ep:
        return jsonify({"ok": False, "message": "Endpoint nahi mila"}), 404

    if not BREAKERS.allow(pid):
        return jsonify({"ok": False, "message": "Circuit Breaker OPEN (60s cooldown active)"}), 503

    base_url = str(p.get("baseUrl") or "").strip().rstrip("/")
    prefix = str(p.get("apiPrefix") or "").strip()
    target_url = f"{base_url}{prefix}{ep['path']}"
    ok_u, reason = validate_safe_https_url(target_url, resolve_dns=True)
    if not ok_u:
        return jsonify({"ok": False, "message": f"SSRF Guard Blocked: {reason}"}), 400

    headers = {"Accept": "application/json"}
    sec_val = VAULT.resolve_server_only(p.get("secretRef") or "")
    if sec_val:
        hname = str(p.get("authHeader") or "Authorization").strip()
        if str(p.get("authType") or "bearer").lower() == "bearer":
            headers[hname] = sec_val if sec_val.lower().startswith("bearer ") else f"Bearer {sec_val}"
        else:
            headers[hname] = sec_val

    method = str(ep.get("method") or "GET").upper()
    body = request.get_json(silent=True) or {}
    if method != "GET" and not body.get("confirmed"):
        return jsonify({"ok": False, "message": "Write methods require confirmed=true"}), 400

    t0 = time.time()
    try:
        r = requests.request(
            method=method,
            url=target_url,
            headers=headers,
            json=body.get("payload") if method != "GET" else None,
            timeout=max(2.0, min(20.0, float(p.get("timeoutMs") or 10000) / 1000.0)),
            allow_redirects=False,
        )
        ms = int((time.time() - t0) * 1000)
        try:
            parsed = r.json()
        except Exception:
            parsed = {"raw_text": (r.text or "")[:1200]}
        if r.status_code >= 500:
            BREAKERS.fail(pid)
        else:
            BREAKERS.ok(pid)
        mapped = _extract_json_path(parsed, ep.get("responsePath") or "")
        record_audit("PLATFORM_EP_TEST", f"{pid}/{ep_id}", "ok" if r.status_code < 400 else "error", {"status": r.status_code, "ms": ms})
        return jsonify({
            "ok": r.status_code < 400,
            "status": r.status_code,
            "ms": ms,
            "url": target_url,
            "mapped_path": ep.get("responsePath"),
            "mapped_value": mapped,
            "preview": parsed,
        })
    except Exception as e:
        BREAKERS.fail(pid)
        return jsonify({"ok": False, "status": 502, "message": f"Connector error: {type(e).__name__}: {str(e)[:150]}"}), 502


# =========================================================================
# 7. FINANCIAL MANAGEMENT (UTRs, DUAL UPI, COUPONS, CODES & REVENUE LEDGER)
# =========================================================================
DEFAULT_FIN_CFG = {
    "upi1": "",
    "upi2": "",
    "mode": "rotate",
    "qrLink": "",
    "merchantName": "RWA Sky Portal",
    "instructions": "Pay via UPI / QR Code and submit 12-Digit UTR below.",
    "manualDeduction": 0,
    "ledgerNotes": [],
}


def _compute_revenue(utrs, fin_cfg):
    approved_sum = sum(int(u.get("amount") or 0) for u in utrs if str(u.get("status", "")).lower() == "approved")
    pending_sum = sum(int(u.get("amount") or 0) for u in utrs if str(u.get("status", "")).lower() == "pending")
    deduct = int((fin_cfg or {}).get("manualDeduction") or 0)
    return {
        "gross": approved_sum,
        "deducted": deduct,
        "net": max(0, approved_sum - deduct),
        "pending_amount": pending_sum,
        "pending_count": sum(1 for u in utrs if str(u.get("status", "")).lower() == "pending"),
        "approved_count": sum(1 for u in utrs if str(u.get("status", "")).lower() == "approved"),
    }


@bp.route("/api/finance/overview", methods=["GET"])
@require_owner
def finance_overview():
    utrs = DB.col_list(UTR_COL, limit=500)
    coupons = DB.col_list(COUPON_COL, limit=300)
    codes = DB.col_list(CODE_COL, limit=300)
    fin_cfg = {**DEFAULT_FIN_CFG, **(DB.get_doc("finance_config", {}) or {})}
    return jsonify({
        "ok": True,
        "revenue": _compute_revenue(utrs, fin_cfg),
        "config": fin_cfg,
        "utrs": utrs,
        "coupons": coupons,
        "codes": codes,
        "mongo": DB.get_mongo_stats(),
    })


@bp.route("/api/finance/utrs", methods=["POST"])
@require_owner
def finance_add_utr():
    body = request.get_json(silent=True) or {}
    utr_no = str(body.get("utr") or "").strip()
    if not utr_no:
        return jsonify({"ok": False, "message": "UTR number required hai"}), 400
    doc = {
        "id": utr_no,
        "utr": utr_no,
        "amount": max(0, int(body.get("amount") or 0)),
        "userName": str(body.get("userName") or "Student").strip(),
        "phone": str(body.get("phone") or "").strip(),
        "userId": str(body.get("userId") or "").strip(),
        "itemTitle": str(body.get("itemTitle") or "Batch / Course").strip(),
        "coachingName": str(body.get("coachingName") or "RWA Sky Portal").strip(),
        "upiNode": str(body.get("upiNode") or "UPI_1").strip(),
        "coupon": str(body.get("coupon") or "").strip(),
        "status": str(body.get("status") or "Pending").strip(),
        "created_at": now_ist_str(),
    }
    saved = DB.col_upsert(UTR_COL, doc)
    record_audit("FINANCE_UTR_ADD", utr_no, "ok", {"amount": doc["amount"]})
    return jsonify({"ok": True, "utr": saved, "mongo": DB.get_mongo_stats()}), 201


@bp.route("/api/finance/utrs/<utr_id>/decide", methods=["POST"])
@require_owner
def finance_decide_utr(utr_id):
    utrs = DB.col_list(UTR_COL, limit=500)
    rec = next((x for x in utrs if str(x.get("id")) == str(utr_id) or str(x.get("utr")) == str(utr_id)), None)
    if not rec:
        return jsonify({"ok": False, "message": "UTR record nahi mila"}), 404
    body = request.get_json(silent=True) or {}
    action = str(body.get("action") or "").lower()
    if action not in ("approve", "reject"):
        return jsonify({"ok": False, "message": "action must be approve or reject"}), 400
    rec["status"] = "Approved" if action == "approve" else "Rejected"
    rec["decided_at"] = now_ist_str()
    saved = DB.col_upsert(UTR_COL, rec)
    record_audit("FINANCE_UTR_DECIDE", rec["utr"], "ok", {"status": rec["status"], "amount": rec.get("amount")})
    return jsonify({"ok": True, "utr": saved, "mongo": DB.get_mongo_stats()})


@bp.route("/api/finance/config", methods=["POST"])
@require_owner
def finance_save_config():
    body = request.get_json(silent=True) or {}
    cur = {**DEFAULT_FIN_CFG, **(DB.get_doc("finance_config", {}) or {})}
    for k in ("upi1", "upi2", "mode", "qrLink", "merchantName", "instructions"):
        if k in body:
            cur[k] = str(body.get(k) or "").strip()
    if "deductAmount" in body:
        amt = max(0, int(body.get("deductAmount") or 0))
        if amt > 0:
            cur["manualDeduction"] = int(cur.get("manualDeduction") or 0) + amt
            cur.setdefault("ledgerNotes", []).insert(0, {
                "amount": amt,
                "note": str(body.get("deductNote") or "Manual Adjustment / Refund").strip(),
                "at": now_ist_str(),
            })
            cur["ledgerNotes"] = cur["ledgerNotes"][:50]
    DB.set_doc("finance_config", cur)
    record_audit("FINANCE_CONFIG_SAVE", "finance_config", "ok", {"mode": cur["mode"]})
    return jsonify({"ok": True, "config": cur, "mongo": DB.get_mongo_stats()})


@bp.route("/api/finance/coupons", methods=["POST"])
@require_owner
def finance_add_coupon():
    body = request.get_json(silent=True) or {}
    code = str(body.get("code") or "").strip().upper()
    discount = str(body.get("discount") or "").strip()
    if not code or not discount:
        return jsonify({"ok": False, "message": "Coupon Code aur Discount required hai"}), 400
    doc = {
        "id": code,
        "code": code,
        "discount": discount,
        "target": str(body.get("target") or "ALL").strip(),
        "status": "Active",
        "created_at": now_ist_str(),
    }
    saved = DB.col_upsert(COUPON_COL, doc)
    record_audit("FINANCE_COUPON_ADD", code, "ok", {"discount": discount})
    return jsonify({"ok": True, "coupon": saved}), 201


@bp.route("/api/finance/coupons/<code_id>", methods=["DELETE"])
@require_owner
def finance_del_coupon(code_id):
    DB.col_delete(COUPON_COL, str(code_id).upper())
    record_audit("FINANCE_COUPON_DEL", code_id, "ok")
    return jsonify({"ok": True, "deleted": True})


@bp.route("/api/finance/codes", methods=["POST"])
@require_owner
def finance_add_code():
    body = request.get_json(silent=True) or {}
    code = str(body.get("code") or "").strip().upper()
    if not code:
        return jsonify({"ok": False, "message": "Activation Code required hai"}), 400
    doc = {
        "id": code,
        "code": code,
        "itemTitle": str(body.get("itemTitle") or "Batch Access").strip(),
        "paidAmt": max(0, int(body.get("paidAmt") or 0)),
        "status": "Unused",
        "created_at": now_ist_str(),
    }
    saved = DB.col_upsert(CODE_COL, doc)
    record_audit("FINANCE_CODE_ADD", code, "ok", {"item": doc["itemTitle"]})
    return jsonify({"ok": True, "code": saved}), 201


@bp.route("/api/finance/codes/<code_id>", methods=["DELETE"])
@require_owner
def finance_del_code(code_id):
    DB.col_delete(CODE_COL, str(code_id).upper())
    record_audit("FINANCE_CODE_DEL", code_id, "ok")
    return jsonify({"ok": True, "deleted": True})
