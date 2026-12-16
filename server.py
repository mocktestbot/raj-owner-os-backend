# =========================================================================
# RAJ OWNER OS — PHASE 1 MODULAR BACKEND KERNEL (server.py)
# Auto-discovers & mounts any drop-in Blueprint inside backend_modules/bp_*.py
# Fault-Isolated: 1 broken module will NEVER crash the core Owner OS server!
# =========================================================================
import glob
import importlib
import json
import os

from flask import Flask, Response, jsonify, request
from waitress import serve

from core.auth_audit import now_ist_str
from core.database import DB
from core.vault_crypto import decrypt_transport, encrypt_transport

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False
app.config["MAX_CONTENT_LENGTH"] = 4 * 1024 * 1024  # 4 MB request safety cap
app.config["LOADED_MODULES"] = []
app.config["MODULE_ERRORS"] = []


def autoload_backend_modules(flask_app: Flask):
    """Automatically discovers and registers all backend_modules/bp_*.py files."""
    mod_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "backend_modules")
    for path in sorted(glob.glob(os.path.join(mod_dir, "bp_*.py"))):
        mod_name = os.path.splitext(os.path.basename(path))[0]
        full_import = f"backend_modules.{mod_name}"
        try:
            mod = importlib.import_module(full_import)
            bp = getattr(mod, "bp", None)
            if bp is None:
                raise RuntimeError("Missing 'bp' Flask Blueprint object")
            flask_app.register_blueprint(bp)
            meta = getattr(mod, "BP_META", {"id": mod_name, "name": mod_name, "version": "1.0.0"})
            flask_app.config["LOADED_MODULES"].append({**meta, "file": f"backend_modules/{mod_name}.py"})
        except Exception as exc:
            flask_app.config["MODULE_ERRORS"].append({
                "file": f"backend_modules/{mod_name}.py",
                "error": f"{type(exc).__name__}: {str(exc)[:180]}",
            })


@app.before_request
def _handle_cors_and_decrypt():
    if request.method == "OPTIONS":
        r = Response("", status=204)
        r.headers["Access-Control-Allow-Origin"] = "*"
        r.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
        r.headers["Access-Control-Allow-Headers"] = (
            "Content-Type, Authorization, X-Raj-Admin-Key, X-Owner-Key, "
            "X-RWA-Enc, X-RWA-Ts, X-RWA-Sign, X-RWA-Device"
        )
        return r
    if request.method in ("POST", "PUT", "PATCH"):
        raw = request.get_json(silent=True)
        if isinstance(raw, dict) and isinstance(raw.get("enc"), str):
            dec = decrypt_transport(raw)
            request._cached_json = (dec, dec)
    return None


@app.after_request
def _handle_cors_and_encrypt(resp):
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Expose-Headers"] = "X-RWA-Encrypted"
    resp.headers["Cache-Control"] = "no-store"
    want_enc = request.args.get("_e") == "1" or request.headers.get("X-RWA-Enc") == "1"
    if want_enc and resp.mimetype == "application/json" and request.path not in ("/health", "/ping"):
        try:
            data = json.loads(resp.get_data(as_text=True))
            if isinstance(data, dict) and "enc" not in data:
                resp.set_data(json.dumps(encrypt_transport(data), separators=(",", ":")))
                resp.headers["X-RWA-Encrypted"] = "1"
        except Exception:
            pass
    return resp


@app.route("/", methods=["GET"])
@app.route("/health", methods=["GET"])
@app.route("/ping", methods=["GET"])
def health():
    return jsonify({
        "ok": True,
        "service": "raj-owner-os-backend",
        "phase": 1,
        "storage": DB.mode,
        "storage_note": DB.error or "connected",
        "modules_loaded": len(app.config["LOADED_MODULES"]),
        "module_errors": len(app.config["MODULE_ERRORS"]),
        "time_ist": now_ist_str(),
    })


autoload_backend_modules(app)

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8080))
    print(f"👑 RAJ OWNER OS Phase 1 Backend running on 0.0.0.0:{port} | Storage: {DB.mode} | Modules: {len(app.config['LOADED_MODULES'])}")
    serve(app, host="0.0.0.0", port=port, threads=6)
