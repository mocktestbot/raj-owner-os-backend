# =========================================================================
# OWNER AUTH GUARD & IMMUTABLE AUDIT TRAIL (core/auth_audit.py)
# =========================================================================
import os
import time
import uuid
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import jsonify, request

from core.database import DB
from core.vault_crypto import redact_secrets

IST = timezone(timedelta(hours=5, minutes=30))


def now_ist_str() -> str:
    return datetime.now(IST).strftime("%d-%m-%Y • %I:%M:%S %p IST")


def record_audit(action: str, resource: str, outcome: str = "ok", details=None, actor: str = "owner"):
    ev = {
        "event_id": f"aud_{uuid.uuid4().hex[:10]}",
        "actor": actor,
        "action": str(action),
        "resource": str(resource),
        "outcome": str(outcome),
        "details": redact_secrets(details or {}),
        "ip": (request.headers.get("X-Forwarded-For") or request.remote_addr or "").split(",")[0].strip(),
        "ts": int(time.time()),
        "at": now_ist_str(),
    }
    if DB.db is not None:
        DB.db.os_audit.insert_one(dict(ev))
    else:
        DB._mem["audit"].insert(0, ev)
        if len(DB._mem["audit"]) > 400:
            DB._mem["audit"].pop()
    return ev


def recent_audit(limit: int = 80):
    if DB.db is not None:
        return list(DB.db.os_audit.find({}, {"_id": 0}).sort("ts", -1).limit(limit))
    return DB._mem["audit"][:limit]


def require_owner(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        valid_keys = {
            k.strip()
            for k in (
                os.environ.get("OWNER_MASTER_KEY") or "",
                os.environ.get("ADMIN_MASTER_KEY") or "",
            )
            if k.strip()
        }
        got = (request.headers.get("X-Raj-Admin-Key") or request.headers.get("X-Owner-Key") or "").strip()
        if not got:
            auth = (request.headers.get("Authorization") or "").strip()
            got = auth[7:].strip() if auth.lower().startswith("bearer ") else auth

        if not valid_keys:
            if os.environ.get("OWNER_DEV_OPEN") == "1":
                return fn(*args, **kwargs)
            return jsonify({"ok": False, "message": "Set OWNER_MASTER_KEY in Render Environment Variables"}), 503

        if got not in valid_keys:
            return jsonify({"ok": False, "message": "Unauthorized: Invalid Owner Master Key"}), 401
        return fn(*args, **kwargs)

    return wrapper
