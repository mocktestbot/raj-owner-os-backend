# =========================================================================
# CORE DATABASE CONNECTOR & UNIVERSAL MODULE STORE (core/database.py)
# - Connects to MongoDB Atlas (raj_owner_os) with safe memory fallback
# - Live dbStats (Used MB / 512 MB, Collections, Total Docs, Ping ms)
# - Generic Collection CRUD so EVERY future module saves directly to MongoDB!
# =========================================================================
import os
import re
import time
import uuid

try:
    import certifi
    from pymongo import MongoClient
except Exception:
    certifi = None
    MongoClient = None

SAFE_COL_RE = re.compile(r"^[a-z][a-z0-9_]{1,40}$")
PROTECTED_COLS = {"os_vault", "os_audit", "system"}


class OwnerDatabase:
    def __init__(self):
        self.db = None
        self.cli = None
        self.db_name = (os.environ.get("OWNER_DB_NAME") or "raj_owner_os").strip()
        self.limit_mb = int(os.environ.get("OWNER_MONGO_LIMIT_MB") or 512)
        self.mode = "memory"
        self.error = ""
        self._mem = {
            "folders": [],
            "prefs": {"disabled": [], "order": []},
            "nodes": {
                "skyEdge": "https://rwa.godarark224.workers.dev/edge",
                "skySlug": "rwa",
                "hp11": "https://rwaweb-hp11.onrender.com",
                "courseVault": "https://rwa-vault-api.uploder122.workers.dev",
                "testVault": "https://pdfsownlaoder.onrender.com",
            },
            "secrets": {},
            "audit": [],
            "collections": {},
        }
        self._connect()

    def _connect(self):
        uri = (os.environ.get("OWNER_MONGO_URI") or os.environ.get("MONGO_URI") or "").strip()
        if not uri or MongoClient is None:
            self.mode = "memory"
            return
        try:
            kw = {"tls": True, "retryWrites": True, "serverSelectionTimeoutMS": 6000}
            if certifi:
                kw["tlsCAFile"] = certifi.where()
            cli = MongoClient(uri, **kw)
            cli.admin.command("ping")
            self.cli = cli
            self.db = cli[self.db_name]
            self.mode = "mongodb"
            self.error = ""
        except Exception as e:
            self.db = None
            self.cli = None
            self.mode = "memory"
            self.error = f"{type(e).__name__}: {str(e)[:140]}"

    def get_doc(self, key: str, default=None):
        if self.db is not None:
            doc = self.db.os_state.find_one({"_key": key}, {"_id": 0})
            return doc["value"] if doc and "value" in doc else default
        return self._mem.get(key, default)

    def set_doc(self, key: str, value):
        if self.db is not None:
            self.db.os_state.update_one({"_key": key}, {"$set": {"_key": key, "value": value}}, upsert=True)
        else:
            self._mem[key] = value

    # -------- UNIVERSAL MODULE COLLECTION CRUD (FOR ALL FUTURE MODULES) --------
    def is_valid_collection(self, name: str) -> bool:
        n = str(name or "").strip()
        return bool(SAFE_COL_RE.match(n)) and n not in PROTECTED_COLS and not n.startswith("system.")

    def col_list(self, col_name: str, limit: int = 300):
        if self.db is not None:
            return list(self.db[col_name].find({}, {"_id": 0}).sort("updated_ts", -1).limit(limit))
        items = list((self._mem["collections"].get(col_name) or {}).values())
        items.sort(key=lambda x: int(x.get("updated_ts") or 0), reverse=True)
        return items[:limit]

    def col_upsert(self, col_name: str, item: dict):
        doc = dict(item or {})
        doc_id = str(doc.get("id") or f"{col_name}_{uuid.uuid4().hex[:8]}").strip()
        doc["id"] = doc_id
        doc["updated_ts"] = int(time.time())
        if "created_ts" not in doc:
            doc["created_ts"] = doc["updated_ts"]
        if self.db is not None:
            self.db[col_name].update_one({"id": doc_id}, {"$set": doc}, upsert=True)
        else:
            self._mem["collections"].setdefault(col_name, {})[doc_id] = doc
        return doc

    def col_delete(self, col_name: str, doc_id: str) -> bool:
        if self.db is not None:
            return self.db[col_name].delete_one({"id": str(doc_id)}).deleted_count > 0
        bucket = self._mem["collections"].get(col_name) or {}
        return bucket.pop(str(doc_id), None) is not None

    # -------- LIVE MONGODB TELEMETRY & STORAGE STATS FOR DASHBOARD --------
    def get_mongo_stats(self) -> dict:
        folders_cnt = len(self.get_doc("folders", []) or [])
        if self.db is not None:
            t0 = time.time()
            try:
                self.cli.admin.command("ping")
                ping_ms = int((time.time() - t0) * 1000)
                st = self.db.command("dbStats")
                data_mb = round(float(st.get("dataSize") or 0) / (1024 * 1024), 3)
                storage_mb = round(float(st.get("storageSize") or 0) / (1024 * 1024), 3)
                index_mb = round(float(st.get("indexSize") or 0) / (1024 * 1024), 3)
                used_mb = round(max(data_mb, storage_mb + index_mb), 2)
                used_pct = min(100.0, round((used_mb / max(1, self.limit_mb)) * 100, 1))

                col_names = sorted([c for c in self.db.list_collection_names() if not c.startswith("system.")])
                cols_detail = []
                total_docs = 0
                for cname in col_names:
                    try:
                        cnt = int(self.db[cname].count_documents({}))
                    except Exception:
                        cnt = 0
                    total_docs += cnt
                    cols_detail.append({"name": cname, "count": cnt})

                vault_cnt = next((c["count"] for c in cols_detail if c["name"] == "os_vault"), 0)
                audit_cnt = next((c["count"] for c in cols_detail if c["name"] == "os_audit"), 0)

                return {
                    "connected": True,
                    "storage": "mongodb",
                    "db_name": self.db_name,
                    "ping_ms": ping_ms,
                    "data_mb": data_mb,
                    "storage_mb": storage_mb,
                    "index_mb": index_mb,
                    "used_mb": used_mb,
                    "limit_mb": self.limit_mb,
                    "used_pct": used_pct,
                    "collections_count": len(cols_detail),
                    "collections": cols_detail,
                    "total_docs": total_docs,
                    "folders_count": folders_cnt,
                    "vault_refs_count": vault_cnt,
                    "audit_count": audit_cnt,
                }
            except Exception as e:
                return {
                    "connected": False,
                    "storage": "mongodb_error",
                    "db_name": self.db_name,
                    "error": f"{type(e).__name__}: {str(e)[:120]}",
                    "used_mb": 0,
                    "limit_mb": self.limit_mb,
                    "used_pct": 0,
                    "collections_count": 0,
                    "collections": [],
                    "total_docs": 0,
                    "folders_count": folders_cnt,
                    "vault_refs_count": 0,
                    "audit_count": 0,
                }

        # Safe fallback when running in memory mode
        cols_detail = [
            {"name": "os_state", "count": 3},
            {"name": "os_vault", "count": len(self._mem["secrets"])},
            {"name": "os_audit", "count": len(self._mem["audit"])},
        ]
        for k, v in self._mem["collections"].items():
            cols_detail.append({"name": k, "count": len(v)})
        total_docs = sum(c["count"] for c in cols_detail)
        return {
            "connected": False,
            "storage": "memory",
            "db_name": "in_memory_fallback",
            "ping_ms": 1,
            "data_mb": 0.01,
            "storage_mb": 0.01,
            "index_mb": 0.0,
            "used_mb": 0.01,
            "limit_mb": self.limit_mb,
            "used_pct": 0.0,
            "collections_count": len(cols_detail),
            "collections": cols_detail,
            "total_docs": total_docs,
            "folders_count": folders_cnt,
            "vault_refs_count": len(self._mem["secrets"]),
            "audit_count": len(self._mem["audit"]),
        }


DB = OwnerDatabase()
