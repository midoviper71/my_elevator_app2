try:
    import pyodide_http
    pyodide_http.patch_all()
except ImportError:
    pass

import json
import urllib.error
import urllib.parse
import urllib.request

class FirebaseSyncError(Exception):
    pass

class FirebaseConflictError(FirebaseSyncError):
    pass

class FirebaseRESTClient:
    def __init__(self, api_key, database_url, functions_url=""):
        if not api_key or not database_url:
            raise FirebaseSyncError("بيانات إعداد Firebase غير مكتملة.")
        self.api_key = api_key.strip()
        self.database_url = database_url.rstrip("/")
        self.functions_url = (functions_url or "").rstrip("/")
        self.id_token = None
        self.app_state_etag = None

    @property
    def is_authenticated(self):
        return bool(self.id_token)

    def _request(self, method, url, payload=None, extra_headers=None, timeout=10):
        headers = {"Content-Type": "application/json"}
        if extra_headers:
            headers.update(extra_headers)
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
                return resp.status, (json.loads(raw) if raw else None), dict(resp.headers)
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8")
            try:
                err_data = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                err_data = {"raw": raw}
            return err.code, err_data, dict(err.headers)
        except Exception as error:
            raise FirebaseSyncError(f"مشكلة شبكة: {error}")

    def login(self, username, password):
        email = username if "@" in username else f"{username.strip().lower()}@megazone.local"
        base_auth = "https://identitytoolkit." + "googleapis.com" + "/v1/accounts:signInWithPassword"
        url = f"{base_auth}?key={self.api_key}"
        status, data, _ = self._request(
            "POST",
            url,
            payload={"email": email, "password": password, "returnSecureToken": True},
        )
        if status != 200:
            error_msg = (data or {}).get("error", {}).get("message", str(data))
            raise FirebaseSyncError(f"فشل الدخول ({status}): {error_msg}")

        self.id_token = data.get("idToken")
        clean_username = email.split("@")[0]
        role = "مدير" if clean_username == "viper" else "مهندس"
        return {"username": clean_username, "role": role}

    def logout(self):
        self.id_token = None
        self.app_state_etag = None

    def fetch_app_state(self):
        url = f"{self.database_url}/app_state.json"
        if self.id_token:
            url += f"?auth={urllib.parse.quote(self.id_token)}"
        status, data, headers = self._request(
            "GET",
            url,
            extra_headers={"X-Firebase-ETag": "true"},
        )
        if status != 200:
            raise FirebaseSyncError(f"خطأ قراءة البيانات ({status}): {data}")

        etag = headers.get("ETag") or headers.get("etag")
        return data, etag

    def save_app_state(self, data):
        url = f"{self.database_url}/app_state.json"
        if self.id_token:
            url += f"?auth={urllib.parse.quote(self.id_token)}"
        headers = {}
        if self.app_state_etag:
            headers["if-match"] = self.app_state_etag

        status, resp_data, resp_headers = self._request(
            "PUT",
            url,
            payload=data,
            extra_headers=headers,
        )
        if status == 412:
            raise FirebaseConflictError("تعارض في التحديث المتزامن.")
        if status != 200:
            raise FirebaseSyncError(f"خطأ حفظ البيانات ({status}): {resp_data}")

        new_etag = resp_headers.get("ETag") or resp_headers.get("etag")
        if new_etag:
            self.app_state_etag = new_etag

    def list_users(self):
        return [
            {"id": "1", "username": "viper", "role": "مدير", "active": True},
            {"id": "2", "username": "zeiad", "role": "مهندس", "active": True},
        ]

    def create_user(self, username, password, role):
        raise FirebaseSyncError("لإضافة مستخدم جديد على الخطة المجانية، أضفه من Firebase Console > Authentication.")

    def set_user_active(self, uid, active):
        raise FirebaseSyncError("لتعطيل مستخدم على الخطة المجانية، عدّل حالته من Firebase Console > Authentication.")
