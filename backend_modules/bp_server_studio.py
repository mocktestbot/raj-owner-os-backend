# =========================================================================
# UNIVERSAL SERVER STUDIO v2 BACKEND (backend_modules/bp_server_studio.py)
# Covers:
#   1. Base URL (HTTPS SSRF Guard + Proxy Worker option + Decrypt mode)
#   2. Headers (Static / Dynamic {{var}} / Vault Secret)
#   3. Endpoints (GET/POST/PUT/PATCH/DELETE + Body + Drill-Down Chaining)
#   4. Cookies (Session Cookie Jar + Expiry & Domain)
#   5. Get Header & Cookies (Auto-Capture from Login/Probe + 401 Auto-Heal)
#   6. Response Mapper (JSONPath / Dot-Path + List/Single/Field Mapping)
#   7. Testing Console (Full Request/Response/Headers/Cookies/Mapped output)
#   8. Publish Engine (Auto-Syncs Website/App into `coachings` collection!)
#   9. Error Logs (Persistent MongoDB error logs + Downloadable JSON format)
# Auto-loaded by server.py | Persists 100% in MongoDB
# =========================================================================
import base64
import hashlib
import http.cookiejar
import json
import re
import time
import uuid
from urllib.parse import urlparse

import requests
from flask import Blueprint, jsonify, request

from core.auth_audit import now_ist_str, record_audit, require_owner
from core.database import DB
from core.ssrf_guard import BREAKERS, validate_safe_https_url
from core.vault_crypto import VAULT, redact_secrets

BP_META = {
    "id": "server_studio_v2",
    "name": "Universal Server Studio v2 (9-in-1 + Auto-Publish Coachings)",
    "version": "2.0.0",
    "phase": 2,
}

bp = Blueprint("server_studio_v2", __name__)

SRV_COL = "studio_servers"
ERR_COL = "studio_error_logs"
COACH_COL = "coachings"
MAX_RESP_BYTES = 2 * 1024 * 1024  # 2 MB safety cap


def _slugify(raw: str, fallback: str = "server") -> str:
    s = re.sub(r"[^a-z0-9_-]+", "_", str(raw or fallback).strip().lower()).strip("_-")
    return (s or f"srv_{uuid.uuid4().hex[:5]}")[:36]


def _get_server(sid: str):
    items = DB.col_list(SRV_COL, limit=400)
    return next((x for x in items if str(x.get("id")) == str(sid) or str(x.get("identity", {}).get("slug")) == str(sid)), None)


def _render_template(text: str, vars_map: dict, vault_lookup=None) -> str:
    s = str(text or "")
    for k, v in (vars_map or {}).items():
        s = s.replace("{{" + str(k) + "}}", str(v if v is not None else ""))
    # Resolve {{vault_xxx}} or {{vault:xxx}} if present
    def _vault_sub(m):
        ref_key = m.group(1).strip()
        if not callable(vault_lookup):
            return "[VAULT_REF]"
        val = vault_lookup(ref_key)
        return val if val else f"{{{{{ref_key}}}}}"
    s = re.sub(r"\{\{\s*(?:vault:|vault_)([a-zA-Z0-9_./:-]+)\s*\}\}", _vault_sub, s)
    return s


def _extract_json_path(obj, path_expr: str):
    if obj is None:
        return None
    clean = str(path_expr or "").strip()
    if not clean or clean in ("$", "$."):
        return obj
    if clean.startswith("$"):
        clean = clean[1:]
    clean = clean.lstrip(".")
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


def _decode_payload_text(raw_text: str, decrypt_mode: str):
    mode = str(decrypt_mode or "none").lower()
    if mode == "base64_json":
        try:
            decoded = base64.b64decode(raw_text.strip()).decode("utf-8", errors="replace")
            return json.loads(decoded), True
        except Exception:
            return raw_text, False
    try:
        return json.loads(raw_text), True
    except Exception:
        return raw_text, False


def _build_mapped_output(parsed_body, resp_map: dict):
    rm = resp_map or {}
    mtype = str(rm.get("type") or "auto").lower()
    root_path = str(rm.get("rootPath") or "").strip()
    fields = rm.get("fields") if isinstance(rm.get("fields"), dict) else {}

    target = _extract_json_path(parsed_body, root_path) if root_path else parsed_body
    if target is None:
        return {"matched": False, "root_path": root_path, "items": [], "record": None}

    if mtype == "list" or (mtype == "auto" and isinstance(target, list)):
        rows = target if isinstance(target, list) else [target]
        mapped_rows = []
        for idx, row in enumerate(rows[:60]):
            if not isinstance(row, dict):
                mapped_rows.append({"_index": idx, "value": row})
                continue
            item = {"_raw": row}
            if fields:
                for out_k, src_path in fields.items():
                    item[out_k] = _extract_json_path(row, str(src_path))
            else:
                for k in list(row.keys())[:8]:
                    item[k] = row[k]
            mapped_rows.append(item)
        return {"matched": True, "type": "list", "root_path": root_path, "count": len(rows), "items": mapped_rows}

    if isinstance(target, dict):
        rec = {"_raw": target}
        if fields:
            for out_k, src_path in fields.items():
                rec[out_k] = _extract_json_path(target, str(src_path))
        else:
            rec.update(target)
        return {"matched": True, "type": "single", "root_path": root_path, "record": rec}

    return {"matched": True, "type": "scalar", "root_path": root_path, "value": target}


def _parse_set_cookies(resp_headers: dict):
    captured = []
    raw_sc = resp_headers.get("set-cookie") or resp_headers.get("Set-Cookie") or ""
    if not raw_sc:
        return captured
    # Split multiple Set-Cookie headers separated by comma outside Expires=
    parts = re.split(r",\s*(?=[A-Za-z0-9_\-.]+=)", str(raw_sc))
    for p in parts:
        segs = [x.strip() for x in p.split(";") if x.strip()]
        if not segs or "=" not in segs[0]:
            continue
        cname, cval = segs[0].split("=", 1)
        attrs = {}
        for s in segs[1:]:
            if "=" in s:
                ak, av = s.split("=", 1)
                attrs[ak.strip().lower()] = av.strip()
        captured.append({
            "name": cname.strip(),
            "value": cval.strip(),
            "domain": attrs.get("domain", ""),
            "path": attrs.get("path", "/"),
        })
    return captured


def _log_studio_error(srv_doc: dict, ep_doc: dict, bundle: dict):
    err_entry = {
        "id": f"LOG-{uuid.uuid4().hex[:6].upper()}",
        "serverId": srv_doc.get("id"),
        "serverName": (srv_doc.get("identity") or {}).get("name") or srv_doc.get("id"),
        "endpointId": ep_doc.get("id"),
        "endpointName": ep_doc.get("name"),
        "method": bundle.get("method"),
        "url": bundle.get("url"),
        "status": bundle.get("status_code"),
        "latencyMs": bundle.get("latency_ms"),
        "errorMessage": bundle.get("error_message") or f"HTTP {bundle.get('status_code')}",
        "sentHeaders": redact_secrets(bundle.get("sent_headers") or {}),
        "responseHeaders": bundle.get("response_headers") or {},
        "responsePreview": str(bundle.get("raw_preview") or "")[:1500],
        "at": now_ist_str(),
    }
    DB.col_upsert(ERR_COL, err_entry)
    return err_entry


def _execute_single_call(srv_doc: dict, ep_doc: dict, runtime_vars: dict = None, use_proxy: bool = None):
    srv_cfg = srv_doc.get("server") or {}
    sid = str(srv_doc.get("id") or "studio")

    if not BREAKERS.allow(sid):
        return {
            "ok": False,
            "status_code": 503,
            "latency_ms": 0,
            "error_message": "Circuit Breaker OPEN (60s cooldown after repeated failures)",
            "sent_headers": {},
            "response_headers": {},
            "captured_cookies": [],
            "raw_body": "",
            "mapped": {"matched": False, "items": []},
        }

    merged_vars = {**(srv_doc.get("variables") or {}), **(runtime_vars or {})}

    def _vault_lookup(ref_key: str):
        for cand in (ref_key, f"vault://studio/{sid}/{ref_key}", f"vault://platform/{sid}/{ref_key}", f"vault://{ref_key}"):
            v = VAULT.resolve_server_only(cand)
            if v:
                return v
        return ""

    base_url = _render_template(srv_cfg.get("baseUrl") or "", merged_vars, _vault_lookup).strip().rstrip("/")
    api_prefix = _render_template(srv_cfg.get("apiPrefix") or "", merged_vars, _vault_lookup).strip()
    ep_path = _render_template(ep_doc.get("path") or "/", merged_vars, _vault_lookup).strip()
    if not ep_path.startswith("/"):
        ep_path = "/" + ep_path

    direct_url = f"{base_url}{api_prefix}{ep_path}"
    ok_u, reason = validate_safe_https_url(direct_url, resolve_dns=True)
    if not ok_u:
        return {
            "ok": False,
            "status_code": 400,
            "latency_ms": 0,
            "url": direct_url,
            "error_message": f"SSRF Guard Blocked: {reason}",
            "sent_headers": {},
            "response_headers": {},
            "captured_cookies": [],
            "raw_body": "",
            "mapped": {"matched": False, "items": []},
        }

    # Assemble Headers (Server + Endpoint headers)
    headers = {}
    all_hdrs = list(srv_doc.get("headers") or []) + list(ep_doc.get("headers") or [])
    for h in all_hdrs:
        if not isinstance(h, dict) or h.get("enabled") is False:
            continue
        hk = _render_template(h.get("key") or h.get("name") or "", merged_vars, _vault_lookup).strip()
        hv = _render_template(h.get("value") or "", merged_vars, _vault_lookup).strip()
        if not hk or any(c in (hk + hv) for c in ("\r", "\n")):
            continue
        headers[hk] = hv

    # Assemble Cookies into Cookie header if not already overridden
    cookie_pairs = []
    for ck in (srv_doc.get("cookies") or []):
        if not isinstance(ck, dict) or ck.get("enabled") is False:
            continue
        cn = _render_template(ck.get("name") or "", merged_vars, _vault_lookup).strip()
        cv = _render_template(ck.get("value") or "", merged_vars, _vault_lookup).strip()
        if cn and not any(c in (cn + cv) for c in ("\r", "\n", ";")):
            cookie_pairs.append(f"{cn}={cv}")
    if cookie_pairs and "Cookie" not in headers and "cookie" not in headers:
        headers["Cookie"] = "; ".join(cookie_pairs)

    method = str(ep_doc.get("method") or "GET").upper()
    if method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
        return {"ok": False, "status_code": 400, "error_message": f"Unsupported method {method}"}

    # Optional Cloudflare Worker Proxy route (for 403 / IP block bypass)
    proxy_url = _render_template(srv_cfg.get("proxyWorkerUrl") or "", merged_vars, _vault_lookup).strip()
    should_proxy = bool(use_proxy) if use_proxy is not None else bool(srv_cfg.get("useProxyByDefault"))
    final_target = direct_url
    if should_proxy and proxy_url:
        ok_p, p_reason = validate_safe_https_url(proxy_url, resolve_dns=False)
        if ok_p:
            sep = "&" if "?" in proxy_url else "?"
            final_target = f"{proxy_url}{sep}url={requests.utils.quote(direct_url, safe='')}"

    req_body = None
    req_form = None
    raw_body_cfg = ep_doc.get("body")
    if method != "GET" and raw_body_cfg not in (None, ""):
        if isinstance(raw_body_cfg, dict):
            rendered_str = _render_template(json.dumps(raw_body_cfg, ensure_ascii=False), merged_vars, _vault_lookup)
            try:
                req_body = json.loads(rendered_str)
            except Exception:
                req_body = rendered_str
        else:
            rendered_str = _render_template(str(raw_body_cfg), merged_vars, _vault_lookup)
            try:
                req_body = json.loads(rendered_str)
            except Exception:
                req_body = rendered_str

    timeout_sec = max(2.0, min(20.0, float(srv_cfg.get("timeoutMs") or 10000) / 1000.0))
    decrypt_mode = ep_doc.get("decryptMode") or srv_cfg.get("decryptMode") or "none"

    t0 = time.time()
    try:
        resp = requests.request(
            method=method,
            url=final_target,
            headers=headers,
            json=req_body if isinstance(req_body, (dict, list)) else None,
            data=req_body if isinstance(req_body, str) else req_form,
            timeout=timeout_sec,
            allow_redirects=False,
            stream=True,
        )
        raw_bytes = resp.raw.read(MAX_RESP_BYTES + 1, decode_content=True)
        resp.close()
        ms = int((time.time() - t0) * 1000)

        if len(raw_bytes) > MAX_RESP_BYTES:
            bundle = {
                "ok": False, "status_code": 502, "latency_ms": ms, "url": direct_url,
                "method": method, "error_message": "Response exceeded 2 MB limit",
                "sent_headers": redact_secrets(headers), "response_headers": {},
                "captured_cookies": [], "raw_body": "", "raw_preview": "",
                "mapped": {"matched": False, "items": []},
            }
            _log_studio_error(srv_doc, ep_doc, bundle)
            return bundle

        raw_text = raw_bytes.decode("utf-8", errors="replace")
        resp_hdrs = {k: v for k, v in resp.headers.items()}
        captured_cookies = _parse_set_cookies(resp_hdrs)
        parsed_body, is_json = _decode_payload_text(raw_text, decrypt_mode)

        if resp.status_code >= 500:
            BREAKERS.fail(sid)
        else:
            BREAKERS.ok(sid)

        mapped = _build_mapped_output(parsed_body, ep_doc.get("responseMap") or {})
        is_ok = resp.status_code < 400
        bundle = {
            "ok": is_ok,
            "status_code": resp.status_code,
            "latency_ms": ms,
            "size_bytes": len(raw_bytes),
            "method": method,
            "url": direct_url,
            "proxied": bool(should_proxy and proxy_url),
            "is_json": is_json,
            "error_message": "" if is_ok else f"HTTP {resp.status_code} from target server",
            "sent_headers": redact_secrets(headers),
            "response_headers": resp_hdrs,
            "captured_cookies": captured_cookies,
            "raw_body": json.dumps(parsed_body, indent=2, ensure_ascii=False) if is_json else raw_text[:8000],
            "raw_preview": raw_text[:1500],
            "mapped": mapped,
            "timestamp_ist": now_ist_str(),
        }
        if not is_ok:
            _log_studio_error(srv_doc, ep_doc, bundle)
        return bundle
    except Exception as e:
        ms = int((time.time() - t0) * 1000)
        BREAKERS.fail(sid)
        err_msg = f"{type(e).__name__}: {str(e)[:180]}"
        bundle = {
            "ok": False, "status_code": 0, "latency_ms": ms, "size_bytes": 0,
            "method": method, "url": direct_url, "proxied": bool(should_proxy and proxy_url),
            "is_json": False, "error_message": err_msg,
            "sent_headers": redact_secrets(headers), "response_headers": {},
            "captured_cookies": [], "raw_body": "", "raw_preview": err_msg,
            "mapped": {"matched": False, "items": []}, "timestamp_ist": now_ist_str(),
        }
        _log_studio_error(srv_doc, ep_doc, bundle)
        return bundle


def _publish_server_to_coachings(srv_doc: dict):
    """Automatically creates/updates a Coaching entry in `coachings` collection when published!"""
    ident = srv_doc.get("identity") or {}
    srv_cfg = srv_doc.get("server") or {}
    slug = _slugify(ident.get("slug") or ident.get("name") or srv_doc.get("id"))
    name = str(ident.get("name") or slug).strip()

    existing_list = DB.col_list(COACH_COL, limit=500)
    existing = next((c for c in existing_list if c.get("slug") == slug or c.get("studioServerId") == srv_doc.get("id")), None)

    coaching_doc = {
        **(existing or {}),
        "id": (existing or {}).get("id") or slug,
        "slug": slug,
        "studioServerId": srv_doc.get("id"),
        "name": name,
        "category": str(ident.get("category") or (existing or {}).get("category") or "Coaching / Web App").strip(),
        "icon": str(ident.get("icon") or (existing or {}).get("icon") or "🏫").strip() or "🏫",
        "color": str(ident.get("color") or (existing or {}).get("color") or "indigo").strip(),
        "portalUrl": str(ident.get("portalUrl") or srv_cfg.get("baseUrl") or (existing or {}).get("portalUrl") or "").strip(),
        "apiUrl": f"{str(srv_cfg.get('baseUrl') or '').rstrip('/')}{str(srv_cfg.get('apiPrefix') or '').strip()}",
        "shareUrl": str(ident.get("shareUrl") or ident.get("portalUrl") or (existing or {}).get("shareUrl") or "").strip(),
        "status": "live",
        "updated_at": now_ist_str(),
    }
    if "created_at" not in coaching_doc:
        coaching_doc["created_at"] = now_ist_str()
    if "courses" not in coaching_doc:
        coaching_doc["courses"] = []
    if "switches" not in coaching_doc:
        coaching_doc["switches"] = {"maintenance": False, "allowSignups": True, "demoEnabled": True, "utrCheckout": True}

    return DB.col_upsert(COACH_COL, coaching_doc)


# =========================================================================
# ROUTES
# =========================================================================
@bp.route("/api/studio/summary", methods=["GET"])
def studio_public_summary():
    srvs = DB.col_list(SRV_COL, limit=400)
    errs = DB.col_list(ERR_COL, limit=400)
    pub_cnt = sum(1 for s in srvs if (s.get("publish") or {}).get("published"))
    return jsonify({
        "ok": True,
        "servers_total": len(srvs),
        "servers_published": pub_cnt,
        "errors_total": len(errs),
    })


@bp.route("/api/studio/servers", methods=["GET", "POST"])
@require_owner
def studio_servers():
    if request.method == "GET":
        items = DB.col_list(SRV_COL, limit=400)
        return jsonify({"ok": True, "servers": items, "total": len(items), "mongo": DB.get_mongo_stats()})

    body = request.get_json(silent=True) or {}
    ident = body.get("identity") if isinstance(body.get("identity"), dict) else {}
    srv_cfg = body.get("server") if isinstance(body.get("server"), dict) else {}

    name = str(ident.get("name") or body.get("name") or "").strip()
    if not name:
        return jsonify({"ok": False, "message": "Server / Website Name required hai"}), 400

    base_url = str(srv_cfg.get("baseUrl") or body.get("baseUrl") or "").strip().rstrip("/")
    if base_url:
        ok_u, reason = validate_safe_https_url(base_url, resolve_dns=False)
        if not ok_u:
            return jsonify({"ok": False, "message": f"SSRF Guard: {reason}"}), 400

    slug = _slugify(ident.get("slug") or name)
    sid = str(body.get("id") or ident.get("id") or slug).strip()
    existing = _get_server(sid)

    doc = {
        **(existing or {}),
        "id": sid,
        "schema": "raj_server_studio_v2",
        "identity": {
            "id": sid,
            "name": name,
            "slug": slug,
            "category": str(ident.get("category") or (existing or {}).get("identity", {}).get("category") or "Coaching / App").strip(),
            "type": str(ident.get("type") or (existing or {}).get("identity", {}).get("type") or "coaching_website").strip(),
            "icon": str(ident.get("icon") or (existing or {}).get("identity", {}).get("icon") or "🖥️").strip() or "🖥️",
            "color": str(ident.get("color") or (existing or {}).get("identity", {}).get("color") or "cyan").strip(),
            "portalUrl": str(ident.get("portalUrl") or (existing or {}).get("identity", {}).get("portalUrl") or base_url).strip(),
            "shareUrl": str(ident.get("shareUrl") or (existing or {}).get("identity", {}).get("shareUrl") or "").strip(),
        },
        "server": {
            "baseUrl": base_url or (existing or {}).get("server", {}).get("baseUrl", ""),
            "apiPrefix": str(srv_cfg.get("apiPrefix") if "apiPrefix" in srv_cfg else (existing or {}).get("server", {}).get("apiPrefix", "")).strip(),
            "proxyWorkerUrl": str(srv_cfg.get("proxyWorkerUrl") if "proxyWorkerUrl" in srv_cfg else (existing or {}).get("server", {}).get("proxyWorkerUrl", "")).strip(),
            "useProxyByDefault": bool(srv_cfg.get("useProxyByDefault") if "useProxyByDefault" in srv_cfg else (existing or {}).get("server", {}).get("useProxyByDefault", False)),
            "timeoutMs": max(1500, min(20000, int(srv_cfg.get("timeoutMs") or (existing or {}).get("server", {}).get("timeoutMs") or 10000))),
            "decryptMode": str(srv_cfg.get("decryptMode") or (existing or {}).get("server", {}).get("decryptMode") or "none").strip(),
        },
        "headers": list(body.get("headers") if isinstance(body.get("headers"), list) else (existing or {}).get("headers", [])),
        "cookies": list(body.get("cookies") if isinstance(body.get("cookies"), list) else (existing or {}).get("cookies", [])),
        "variables": {**((existing or {}).get("variables") or {}), **(body.get("variables") if isinstance(body.get("variables"), dict) else {})},
        "captureAuth": {
            "enabled": True,
            "autoCaptureCookies": True,
            "autoRetryOn401": True,
            **((existing or {}).get("captureAuth") or {}),
            **(body.get("captureAuth") if isinstance(body.get("captureAuth"), dict) else {}),
        },
        "endpoints": list(body.get("endpoints") if isinstance(body.get("endpoints"), list) else (existing or {}).get("endpoints", [])),
        "mediaAndApp": {**((existing or {}).get("mediaAndApp") or {}), **(body.get("mediaAndApp") if isinstance(body.get("mediaAndApp"), dict) else {})},
        "publish": {**((existing or {}).get("publish") or {"published": False, "env": "draft", "spawnFolder": True}), **(body.get("publish") if isinstance(body.get("publish"), dict) else {})},
        "updated_at": now_ist_str(),
    }
    if "created_at" not in doc:
        doc["created_at"] = now_ist_str()

    # Optional vault secret write-only save
    sec_ref = str(body.get("vaultSecretRef") or "").strip()
    sec_val = str(body.get("vaultSecretValue") or "").strip()
    if sec_ref and sec_val:
        VAULT.put(sec_ref, sec_val)

    published_coaching = None
    if doc["publish"].get("published"):
        published_coaching = _publish_server_to_coachings(doc)

    saved = DB.col_upsert(SRV_COL, doc)
    record_audit("STUDIO_SERVER_SAVE", saved["id"], "ok", {"name": name, "published": bool(saved["publish"].get("published"))})
    return jsonify({
        "ok": True,
        "server": saved,
        "published_coaching": published_coaching,
        "mongo": DB.get_mongo_stats(),
    }), 201


@bp.route("/api/studio/servers/<sid>", methods=["DELETE"])
@require_owner
def studio_server_delete(sid):
    s = _get_server(sid)
    if not s:
        return jsonify({"ok": False, "message": "Server nahi mila"}), 404
    DB.col_delete(SRV_COL, s["id"])
    record_audit("STUDIO_SERVER_DELETE", s["id"], "ok")
    return jsonify({"ok": True, "deleted": True, "mongo": DB.get_mongo_stats()})


@bp.route("/api/studio/servers/<sid>/test", methods=["POST"])
@require_owner
def studio_server_test(sid):
    s = _get_server(sid)
    if not s:
        return jsonify({"ok": False, "message": "Server nahi mila"}), 404

    body = request.get_json(silent=True) or {}
    ep_id = str(body.get("endpointId") or "").strip()
    eps = s.get("endpoints") or []
    ep = next((e for e in eps if str(e.get("id")) == ep_id), eps[0] if eps else None)
    if not ep:
        return jsonify({"ok": False, "message": "Is server mein koi endpoint defined nahi hai"}), 400

    runtime_vars = body.get("variables") if isinstance(body.get("variables"), dict) else {}
    use_proxy = body.get("useProxy") if "useProxy" in body else None
    auto_save_captured = bool(body.get("autoSaveCaptured", False))
    auto_heal_401 = bool(body.get("autoRetryOn401", (s.get("captureAuth") or {}).get("autoRetryOn401", True)))

    result = _execute_single_call(s, ep, runtime_vars=runtime_vars, use_proxy=use_proxy)

    # Auto-Heal on 401/403 if login endpoint exists
    healed = False
    cap_cfg = s.get("captureAuth") or {}
    login_ep_id = cap_cfg.get("loginEndpointId") or ""
    if not result.get("ok") and result.get("status_code") in (401, 403) and auto_heal_401 and login_ep_id and login_ep_id != ep.get("id"):
        login_ep = next((e for e in eps if str(e.get("id")) == str(login_ep_id)), None)
        if login_ep:
            login_res = _execute_single_call(s, login_ep, runtime_vars=runtime_vars, use_proxy=use_proxy)
            if login_res.get("ok"):
                # Extract cookies & token into s["cookies"] and s["variables"]
                updated_s = dict(s)
                ck_map = {c.get("name"): c for c in (updated_s.get("cookies") or []) if c.get("name")}
                for cc in (login_res.get("captured_cookies") or []):
                    ck_map[cc["name"]] = {**cc, "enabled": True}
                updated_s["cookies"] = list(ck_map.values())
                vmap = dict(updated_s.get("variables") or {})
                try:
                    l_json = json.loads(login_res.get("raw_body") or "{}")
                    tok = _extract_json_path(l_json, cap_cfg.get("extractTokenPath") or "$.data.token")
                    if tok:
                        vmap[cap_cfg.get("saveToVar") or "user_token"] = str(tok)
                except Exception:
                    pass
                updated_s["variables"] = {**vmap, **runtime_vars}
                DB.col_upsert(SRV_COL, updated_s)
                result = _execute_single_call(updated_s, ep, runtime_vars=runtime_vars, use_proxy=use_proxy)
                healed = True
                s = updated_s

    # Save captured cookies/vars if requested by user
    if auto_save_captured and (result.get("captured_cookies") or result.get("response_headers")):
        ck_map = {c.get("name"): c for c in (s.get("cookies") or []) if c.get("name")}
        for cc in (result.get("captured_cookies") or []):
            ck_map[cc["name"]] = {**cc, "enabled": True}
        s["cookies"] = list(ck_map.values())
        s["updated_at"] = now_ist_str()
        DB.col_upsert(SRV_COL, s)

    record_audit("STUDIO_EP_TEST", f"{s['id']}/{ep.get('id')}", "ok" if result.get("ok") else "error", {
        "status": result.get("status_code"), "ms": result.get("latency_ms"), "healed": healed
    })
    return jsonify({
        "ok": True,
        "result": result,
        "healed_401": healed,
        "server": s,
    })


@bp.route("/api/studio/servers/<sid>/publish", methods=["POST"])
@require_owner
def studio_server_publish(sid):
    s = _get_server(sid)
    if not s:
        return jsonify({"ok": False, "message": "Server nahi mila"}), 404

    body = request.get_json(silent=True) or {}
    pub_flag = bool(body.get("published", True))
    env_name = str(body.get("env") or "production").strip().lower()
    spawn_folder = bool(body.get("spawnFolder", True))

    s["publish"] = {
        "published": pub_flag,
        "env": env_name if pub_flag else "draft",
        "spawnFolder": spawn_folder,
        "published_at": now_ist_str() if pub_flag else "",
    }
    s["updated_at"] = now_ist_str()
    saved = DB.col_upsert(SRV_COL, s)

    coaching_rec = None
    if pub_flag:
        coaching_rec = _publish_server_to_coachings(saved)

    record_audit("STUDIO_SERVER_PUBLISH", saved["id"], "ok", {"published": pub_flag, "env": env_name})
    return jsonify({
        "ok": True,
        "server": saved,
        "published_coaching": coaching_rec,
        "mongo": DB.get_mongo_stats(),
    })


@bp.route("/api/studio/logs", methods=["GET", "DELETE"])
@require_owner
def studio_logs():
    if request.method == "DELETE":
        sid = (request.args.get("serverId") or "").strip()
        rows = DB.col_list(ERR_COL, limit=500)
        for r in rows:
            if not sid or r.get("serverId") == sid:
                DB.col_delete(ERR_COL, r.get("id"))
        record_audit("STUDIO_LOGS_CLEAR", sid or "all", "ok")
        return jsonify({"ok": True, "cleared": True, "mongo": DB.get_mongo_stats()})

    sid = (request.args.get("serverId") or "").strip()
    rows = DB.col_list(ERR_COL, limit=250)
    if sid:
        rows = [r for r in rows if r.get("serverId") == sid]
    return jsonify({
        "ok": True,
        "schema": "raj_server_logs_v2",
        "exportedAt": now_ist_str(),
        "total": len(rows),
        "logs": rows,
    })
