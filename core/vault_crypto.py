# =========================================================================
# ENCRYPTED SECRETS VAULT & E2E AES-256 TRANSPORT (core/vault_crypto.py)
# 100% compatible with frontend core/crypto-api.js
# =========================================================================
import base64
import hashlib
import json
import os
import time

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import padding as aes_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from core.database import DB

TRANSPORT_SECRET = (os.environ.get("RWA_TRANSPORT_AES_KEY") or "RWA_E2E_AES256_TUNNEL_2026_KEY_22").strip()
TRANSPORT_KEY = hashlib.sha256(TRANSPORT_SECRET.encode("utf-8")).digest()

VAULT_SEED = (
    os.environ.get("OWNER_VAULT_KEY")
    or os.environ.get("OWNER_MASTER_KEY")
    or os.environ.get("ADMIN_MASTER_KEY")
    or "RAJ_OWNER_DEFAULT_VAULT_2026"
).strip()
_FERNET = Fernet(base64.urlsafe_b64encode(hashlib.sha256(VAULT_SEED.encode("utf-8")).digest()))

REDACT_TOKENS = (
    "secret", "token", "password", "passwd", "api_key", "apikey",
    "authorization", "cookie", "private_key", "client_secret", "master_key",
)


def encrypt_transport(obj: dict) -> dict:
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    iv = os.urandom(16)
    padder = aes_padding.PKCS7(128).padder()
    padded = padder.update(raw) + padder.finalize()
    enc = Cipher(algorithms.AES(TRANSPORT_KEY), modes.CBC(iv)).encryptor()
    ct = enc.update(padded) + enc.finalize()
    return {"enc": f"{base64.b64encode(iv).decode('ascii')}:{base64.b64encode(ct).decode('ascii')}", "v": 1}


def decrypt_transport(data):
    if not isinstance(data, dict) or not isinstance(data.get("enc"), str):
        return data
    try:
        iv_b64, ct_b64 = data["enc"].split(":", 1)
        iv = base64.b64decode(iv_b64)
        ct = base64.b64decode(ct_b64)
        dec = Cipher(algorithms.AES(TRANSPORT_KEY), modes.CBC(iv)).decryptor()
        padded = dec.update(ct) + dec.finalize()
        unpadder = aes_padding.PKCS7(128).unpadder()
        plain = unpadder.update(padded) + unpadder.finalize()
        return json.loads(plain.decode("utf-8"))
    except Exception:
        return data


def redact_secrets(obj):
    if isinstance(obj, dict):
        return {
            k: ("[REDACTED]" if any(t in str(k).lower() for t in REDACT_TOKENS) else redact_secrets(v))
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [redact_secrets(x) for x in obj]
    return obj


class SecretVault:
    """Write-Only Encrypted Secret Store — never returns raw secret to browser."""

    def put(self, ref: str, value: str, actor: str = "owner") -> dict:
        ref = str(ref or "").strip()
        val = str(value or "").strip()
        if not ref or not val:
            raise ValueError("secret_ref and secret value are required")
        ct = _FERNET.encrypt(val.encode("utf-8")).decode("ascii")
        meta = {"secret_ref": ref, "ciphertext": ct, "rotated_ts": int(time.time()), "rotated_by": actor}
        if DB.db is not None:
            DB.db.os_vault.update_one({"secret_ref": ref}, {"$set": meta}, upsert=True)
        else:
            DB._mem["secrets"][ref] = meta
        return {"secret_ref": ref, "secretConfigured": True, "rotated_ts": meta["rotated_ts"]}

    def resolve_server_only(self, ref: str) -> str:
        ref = str(ref or "").strip()
        doc = DB.db.os_vault.find_one({"secret_ref": ref}) if DB.db is not None else DB._mem["secrets"].get(ref)
        if not doc or not doc.get("ciphertext"):
            return ""
        try:
            return _FERNET.decrypt(doc["ciphertext"].encode("ascii")).decode("utf-8")
        except Exception:
            return ""

    def revoke(self, ref: str) -> bool:
        ref = str(ref or "").strip()
        if DB.db is not None:
            return DB.db.os_vault.delete_one({"secret_ref": ref}).deleted_count > 0
        return DB._mem["secrets"].pop(ref, None) is not None

    def list_refs(self):
        if DB.db is not None:
            return list(DB.db.os_vault.find({}, {"_id": 0, "ciphertext": 0}))
        return [
            {"secret_ref": k, "rotated_ts": v.get("rotated_ts"), "rotated_by": v.get("rotated_by")}
            for k, v in DB._mem["secrets"].items()
        ]


VAULT = SecretVault()
