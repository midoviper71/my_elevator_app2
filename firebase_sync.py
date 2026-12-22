try:
    import pyodide_http
    pyodide_http.patch_all()
except ImportError:
    pass

import requests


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

    def login(self, username, password):
        email = username if "@" in username else f"{username.strip().lower()}@megazone.local"
        url = f"https://googleapis.com{self.api_key}"
        try:
            res = requests.post(
                url,
                json={"email": email, "password": password, "returnSecureToken": True},
                timeout=8,
            )
            data = res.json()
        except Exception as error:
            raise FirebaseSyncError(f"تعذر الاتصال بخادم تسجيل الدخول: {error}")

        if res.status_code != 200:
            error_msg = data.get("error", {}).get("message", "")
            if "INVALID" in error_msg or "NOT_FOUND" in error_msg:
                raise FirebaseSyncError("اسم المستخدم أو كلمة المرور غير صحيحة.")
            raise FirebaseSyncError(f"فشل تسجيل الدخول: {error_msg}")

        self.id_token = data.get("idToken")
        clean_username = email.split("@")[0]
        role = "مدير" if clean_username == "viper" else "مهندس"
        return {"username": clean_username, "role": role}

    def logout(self):
        self.id_token = None
        self.app_state_etag = None

    def fetch_app_state(self):
        url = f"{self.database_url}/app_state.json"
        params = {"auth": self.id_token} if self.id_token else {}
        try:
            res = requests.get(
                url,
                params=params,
                headers={"X-Firebase-ETag": "true"},
                timeout=8,
            )
        except Exception as error:
            raise FirebaseSyncError(f"تعذر جلب البيانات من Firebase: {error}")

        if res.status_code != 200:
            raise FirebaseSyncError(f"خطأ في قراءة قاعدة البيانات ({res.status_code})")

        etag = res.headers.get("ETag")
        return res.json(), etag

    def save_app_state(self, data):
        url = f"{self.database_url}/app_state.json"
        params = {"auth": self.id_token} if self.id_token else {}
        headers = {}
        if self.app_state_etag:
            headers["if-match"] = self.app_state_etag

        try:
            res = requests.put(
                url,
                params=params,
                headers=headers,
                json=data,
                timeout=8,
            )
        except Exception as error:
            raise FirebaseSyncError(f"تعذر حفظ البيانات في Firebase: {error}")

        if res.status_code == 412:
            raise FirebaseConflictError("تعارض في التحديث المتزامن.")
        if res.status_code != 200:
            raise FirebaseSyncError(f"فشل الحفظ في Firebase ({res.status_code})")

        new_etag = res.headers.get("ETag")
        if new_etag:
            self.app_state_etag = new_etag
