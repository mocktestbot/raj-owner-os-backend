# =========================================================================
# MODULE 01: ALL COACHINGS BACKEND BLUEPRINT (backend_modules/bp_coachings.py)
# Auto-discovered by server.py | Persists 100% in MongoDB (`coachings` col)
# =========================================================================
import re
import time
import uuid

import requests
from flask import Blueprint, jsonify, request

from core.auth_audit import now_ist_str, record_audit, require_owner
from core.database import DB
from core.ssrf_guard import validate_safe_https_url

BP_META = {
    "id": "coachings",
    "name": "All Coachings Manager",
    "version": "1.0.0",
    "phase": 2,
}

bp = Blueprint("coachings", __name__)

COL = "coachings"
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,38}$")

DEFAULT_SWITCHES = {
    "maintenance": False,
    "allowSignups": True,
    "demoEnabled": True,
    "utrCheckout": True,
    "pdfDownload": True,
    "screenshotGuard": True,
    "vpnBlocker": False,
    "noticeBanner": False,
}


def _clean_slug(raw: str, fallback_name: str = "") -> str:
    base = (raw or fallback_name or "").strip().lower()
    base = re.sub(r"[^a-z0-9_-]+", "_", base).strip("_-")
    if len(base) < 2:
        base = f"coach_{uuid.uuid4().hex[:5]}"
    return base[:38]


def _get_coaching(cid: str):
    items = DB.col_list(COL, limit=500)
    return next((c for c in items if str(c.get("id")) == str(cid) or str(c.get("slug")) == str(cid)), None)


def _validate_optional_url(val: str, label: str):
    v = str(val or "").strip()
    if not v:
        return True, ""
    ok, reason = validate_safe_https_url(v, resolve_dns=False)
    if not ok:
        return False, f"{label}: {reason}"
    return True, v.rstrip("/")


@bp.route("/api/coachings/summary", methods=["GET"])
def coachings_public_summary():
    """Lightweight count for Dashboard 3D Folder live badge (zero sensitive data)."""
    items = DB.col_list(COL, limit=500)
    live_cnt = sum(1 for c in items if c.get("status") == "live")
    return jsonify({
        "ok": True,
        "total": len(items),
        "live": live_cnt,
        "maintenance": sum(1 for c in items if c.get("status") == "maintenance"),
    })


@bp.route("/api/coachings", methods=["GET", "POST"])
@require_owner
def coachings_collection():
    if request.method == "GET":
        items = DB.col_list(COL, limit=500)
        return jsonify({
            "ok": True,
            "coachings": items,
            "total": len(items),
            "mongo": DB.get_mongo_stats(),
        })

    body = request.get_json(silent=True) or {}
    name = str(body.get("name") or "").strip()
    if not name:
        return jsonify({"ok": False, "message": "Coaching Name required hai"}), 400

    slug = _clean_slug(body.get("slug") or "", name)
    if not SLUG_RE.match(slug):
        return jsonify({"ok": False, "message": "Invalid slug format (use lowercase letters/numbers/_/-)"}), 400

    cid = str(body.get("id") or slug).strip()
    existing = _get_coaching(cid)

    urls = {}
    for field, lbl in (
        ("portalUrl", "Portal URL"),
        ("apiUrl", "API URL"),
        ("vaultUrl", "Vault URL"),
        ("shareUrl", "Share URL"),
        ("telegramUrl", "Telegram URL"),
        ("whatsappUrl", "WhatsApp URL"),
    ):
        ok_u, val_or_err = _validate_optional_url(body.get(field, (existing or {}).get(field, "")), lbl)
        if not ok_u:
            return jsonify({"ok": False, "message": f"SSRF Guard: {val_or_err}"}), 400
        urls[field] = val_or_err

    switches = {**DEFAULT_SWITCHES, **((existing or {}).get("switches") or {}), **(body.get("switches") or {})}
    status = "maintenance" if switches.get("maintenance") else str(body.get("status") or (existing or {}).get("status") or "live").strip().lower()
    if status not in ("live", "maintenance", "draft"):
        status = "live"

    doc = {
        **(existing or {}),
        "id": cid,
        "slug": slug,
        "name": name,
        "category": str(body.get("category") or (existing or {}).get("category") or "Competitive Exams").strip(),
        "color": str(body.get("color") or (existing or {}).get("color") or "blue").strip(),
        "icon": str(body.get("icon") or (existing or {}).get("icon") or "🏫").strip() or "🏫",
        "status": status,
        "notes": str(body.get("notes") if "notes" in body else (existing or {}).get("notes", "")).strip(),
        "studentsCount": int(body.get("studentsCount") if "studentsCount" in body else (existing or {}).get("studentsCount", 0)),
        "revenue": int(body.get("revenue") if "revenue" in body else (existing or {}).get("revenue", 0)),
        "courses": list(body.get("courses") if isinstance(body.get("courses"), list) else (existing or {}).get("courses", [])),
        "switches": switches,
        **urls,
        "updated_at": now_ist_str(),
    }
    if "created_at" not in doc:
        doc["created_at"] = now_ist_str()

    saved = DB.col_upsert(COL, doc)
    record_audit("COACHING_SAVE", saved["id"], "ok", {"name": saved["name"], "status": saved["status"]})
    return jsonify({"ok": True, "coaching": saved, "mongo": DB.get_mongo_stats()}), 201


@bp.route("/api/coachings/<cid>", methods=["GET", "PATCH", "DELETE"])
@require_owner
def coaching_item(cid):
    c = _get_coaching(cid)
    if not c:
        return jsonify({"ok": False, "message": "Coaching nahi mili"}), 404

    if request.method == "GET":
        return jsonify({"ok": True, "coaching": c})

    if request.method == "DELETE":
        DB.col_delete(COL, c["id"])
        record_audit("COACHING_DELETE", c["id"], "ok", {"name": c.get("name")})
        return jsonify({"ok": True, "deleted": True, "mongo": DB.get_mongo_stats()})

    body = request.get_json(silent=True) or {}
    for field, lbl in (
        ("portalUrl", "Portal URL"),
        ("apiUrl", "API URL"),
        ("vaultUrl", "Vault URL"),
        ("shareUrl", "Share URL"),
        ("telegramUrl", "Telegram URL"),
        ("whatsappUrl", "WhatsApp URL"),
    ):
        if field in body:
            ok_u, val_or_err = _validate_optional_url(body.get(field), lbl)
            if not ok_u:
                return jsonify({"ok": False, "message": f"SSRF Guard: {val_or_err}"}), 400
            c[field] = val_or_err

    for field in ("name", "category", "color", "icon", "notes"):
        if field in body:
            c[field] = str(body.get(field) or "").strip()

    for num_field in ("studentsCount", "revenue"):
        if num_field in body:
            try:
                c[num_field] = max(0, int(body.get(num_field) or 0))
            except Exception:
                pass

    if isinstance(body.get("switches"), dict):
        c["switches"] = {**DEFAULT_SWITCHES, **(c.get("switches") or {}), **body["switches"]}
        c["status"] = "maintenance" if c["switches"].get("maintenance") else "live"
    elif "status" in body:
        st = str(body.get("status") or "live").lower()
        if st in ("live", "maintenance", "draft"):
            c["status"] = st
            c.setdefault("switches", dict(DEFAULT_SWITCHES))["maintenance"] = (st == "maintenance")

    c["updated_at"] = now_ist_str()
    saved = DB.col_upsert(COL, c)
    record_audit("COACHING_UPDATE", saved["id"], "ok", {"name": saved.get("name"), "status": saved.get("status")})
    return jsonify({"ok": True, "coaching": saved, "mongo": DB.get_mongo_stats()})


@bp.route("/api/coachings/<cid>/courses", methods=["POST"])
@require_owner
def coaching_upsert_course(cid):
    c = _get_coaching(cid)
    if not c:
        return jsonify({"ok": False, "message": "Coaching nahi mili"}), 404

    body = request.get_json(silent=True) or {}
    title = str(body.get("title") or "").strip()
    if not title:
        return jsonify({"ok": False, "message": "Course Title required hai"}), 400

    course_id = str(body.get("id") or f"crs_{uuid.uuid4().hex[:6]}").strip()
    mode = str(body.get("mode") or "free").strip().lower()
    if mode not in ("free", "demo", "paid"):
        mode = "free"

    price = 0 if mode == "free" else max(0, int(body.get("price") or 0))
    demo_scope = str(body.get("demoScope") or "specific_subjects").strip()
    if demo_scope not in ("all_subjects", "specific_subjects"):
        demo_scope = "specific_subjects"

    raw_subjects = body.get("subjects") if isinstance(body.get("subjects"), list) else []
    clean_subjects = []
    for s in raw_subjects:
        if not isinstance(s, dict):
            continue
        sname = str(s.get("name") or "").strip()
        if not sname:
            continue
        clean_subjects.append({
            "id": str(s.get("id") or f"sub_{uuid.uuid4().hex[:5]}"),
            "name": sname,
            "videos": max(0, int(s.get("videos") or 0)),
            "pdfs": max(0, int(s.get("pdfs") or 0)),
            "demo": bool(s.get("demo", False)),
            "demoCount": max(0, int(s.get("demoCount") or 0)),
        })

    course_doc = {
        "id": course_id,
        "title": title,
        "server": str(body.get("server") or c.get("name") or "Main").strip(),
        "mode": mode,
        "price": price,
        "validityDays": max(1, int(body.get("validityDays") or 365)),
        "demoCount": max(0, int(body.get("demoCount") or 3)),
        "demoScope": demo_scope,
        "subjects": clean_subjects,
        "updated_at": now_ist_str(),
    }

    courses = list(c.get("courses") or [])
    idx = next((i for i, x in enumerate(courses) if str(x.get("id")) == course_id), -1)
    if idx >= 0:
        courses[idx] = course_doc
    else:
        courses.insert(0, course_doc)

    c["courses"] = courses
    c["updated_at"] = now_ist_str()
    saved = DB.col_upsert(COL, c)
    record_audit("COURSE_SAVE", f"{saved['id']}/{course_id}", "ok", {"title": title, "mode": mode})
    return jsonify({"ok": True, "course": course_doc, "coaching": saved, "mongo": DB.get_mongo_stats()}), 201


@bp.route("/api/coachings/<cid>/courses/<course_id>", methods=["DELETE"])
@require_owner
def coaching_delete_course(cid, course_id):
    c = _get_coaching(cid)
    if not c:
        return jsonify({"ok": False, "message": "Coaching nahi mili"}), 404

    c["courses"] = [x for x in (c.get("courses") or []) if str(x.get("id")) != str(course_id)]
    c["updated_at"] = now_ist_str()
    saved = DB.col_upsert(COL, c)
    record_audit("COURSE_DELETE", f"{saved['id']}/{course_id}", "ok")
    return jsonify({"ok": True, "coaching": saved, "mongo": DB.get_mongo_stats()})


@bp.route("/api/coachings/<cid>/ping", methods=["POST"])
@require_owner
def coaching_live_ping(cid):
    c = _get_coaching(cid)
    if not c:
        return jsonify({"ok": False, "message": "Coaching nahi mili"}), 404

    target = str(c.get("apiUrl") or c.get("portalUrl") or "").strip()
    if not target:
        return jsonify({"ok": False, "message": "Is coaching ka Portal ya API URL set nahi hai"}), 400

    ok_u, reason = validate_safe_https_url(target, resolve_dns=True)
    if not ok_u:
        return jsonify({"ok": False, "message": f"SSRF Guard Blocked: {reason}"}), 400

    t0 = time.time()
    try:
        r = requests.get(target, timeout=7, allow_redirects=False)
        ms = int((time.time() - t0) * 1000)
        c["lastPing"] = {"ok": r.status_code < 500, "status": r.status_code, "ms": ms, "at": now_ist_str()}
    except Exception as e:
        ms = int((time.time() - t0) * 1000)
        c["lastPing"] = {"ok": False, "status": 0, "ms": ms, "error": type(e).__name__, "at": now_ist_str()}

    saved = DB.col_upsert(COL, c)
    record_audit("COACHING_PING", saved["id"], "ok" if c["lastPing"]["ok"] else "error", c["lastPing"])
    return jsonify({"ok": True, "ping": c["lastPing"], "coaching": saved})
