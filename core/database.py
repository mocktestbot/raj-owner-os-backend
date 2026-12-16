# =========================================================================
# CORE DATABASE CONNECTOR (core/database.py)
# Connects to MongoDB Atlas with safe in-memory fallback (never crashes boot!)
# =========================================================================
import os

try:
    import certifi
    from pymongo import MongoClient
except Exception:
    certifi = None
    MongoClient = None


class OwnerDatabase:
    def __init__(self):
        self.db = None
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
            db_name = (os.environ.get("OWNER_DB_NAME") or "raj_owner_os").strip()
            self.db = cli[db_name]
            self.mode = "mongodb"
        except Exception as e:
            self.db = None
            self.mode = "memory"
            self.error = f"{type(e).__name__}: {str(e)[:120]}"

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


DB = OwnerDatabase()
