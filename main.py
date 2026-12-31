import asyncio
import hashlib
import hmac
import json
import os
import secrets
import struct
try:
    import sqlite3
except ImportError:
    sqlite3 = None
from contextlib import closing
from copy import deepcopy

import flet as ft

from firebase_sync import FirebaseConflictError, FirebaseRESTClient, FirebaseSyncError

try:
    import firebase_config
except ImportError:
    firebase_config = None


BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Android packages cannot write database files inside the installed app directory.
storage_data_dir = os.environ.get("FLET_APP_STORAGE_DATA")
if storage_data_dir:
    os.makedirs(storage_data_dir, exist_ok=True)
    DB_PATH = os.path.join(storage_data_dir, "elevator_app.db")
else:
    DB_PATH = os.path.join(BASE_DIR, "elevator_app.db")

PBKDF2_ITERATIONS = 10000


def _pbkdf2_sha256(password_bytes, salt, iterations, dklen=32):
    pbkdf2_hmac = getattr(hashlib, "pbkdf2_hmac", None)
    if callable(pbkdf2_hmac):
        return pbkdf2_hmac("sha256", password_bytes, salt, iterations, dklen)

    blocks = (dklen + 31) // 32
    derived = b""
    for block_index in range(1, blocks + 1):
        u = hmac.new(
            password_bytes,
            salt + struct.pack(">I", block_index),
            hashlib.sha256,
        ).digest()
        block_val = bytearray(u)
        for _ in range(iterations - 1):
            u = hmac.new(password_bytes, u, hashlib.sha256).digest()
            for index in range(32):
                block_val[index] ^= u[index]
        derived += bytes(block_val)
    return derived[:dklen]


def hash_password(password):
    salt = secrets.token_bytes(16)
    password_hash = _pbkdf2_sha256(password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"{PBKDF2_ITERATIONS}${salt.hex()}${password_hash.hex()}"


def verify_password(password, stored_value):
    try:
        iterations_text, salt_text, hash_text = stored_value.split("$", 2)
        iterations = int(iterations_text)
        salt = bytes.fromhex(salt_text)
        expected_hash = bytes.fromhex(hash_text)
    except (ValueError, TypeError):
        return False

    if iterations < 1:
        return False

    actual_hash = _pbkdf2_sha256(password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(actual_hash, expected_hash)


def elevator_color(status):
    if status == "عطل طارئ":
        return ft.Colors.RED_400
    if status == "تحت الصيانة":
        return ft.Colors.AMBER_400
    return ft.Colors.GREEN_400


def is_repair_ticket_closed(ticket):
    return str(ticket.get("status") or "").strip() == "مغلق"


def update_elevator_repair_tickets(
    tickets,
    elevator,
    elevator_status,
    previous_id=None,
    previous_label=None,
):
    if elevator_status == "يعمل بكفاءة":
        ticket_status = "مغلق"
    elif elevator_status in ("تحت الصيانة", "عطل طارئ"):
        ticket_status = "مفتوح"
    else:
        return

    elevator_ids = {elevator["id"]}
    if previous_id is not None:
        elevator_ids.add(previous_id)
    current_label = f"{elevator['name']} ({elevator['id']})"
    elevator_labels = {current_label}
    if previous_label is not None:
        elevator_labels.add(previous_label)
    for ticket in tickets:
        if (
            ticket.get("elevator_id") in elevator_ids
            or ticket.get("elevator") in elevator_labels
        ):
            ticket["elevator_id"] = elevator["id"]
            ticket["elevator"] = current_label
            ticket["status"] = ticket_status


def load_app_data(default_data):
    if sqlite3 is None:
        return deepcopy(default_data)
    with closing(sqlite3.connect(DB_PATH)) as connection:
        with connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS app_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    data TEXT NOT NULL
                )
                """
            )
            row = connection.execute(
                "SELECT data FROM app_state WHERE id = 1"
            ).fetchone()
            if row is None:
                data = deepcopy(default_data)
                for elevator in data["elevators"]:
                    elevator.pop("color", None)
                serialized_data = json.dumps(data, ensure_ascii=False)
                connection.execute(
                    "INSERT INTO app_state (id, data) VALUES (1, ?)",
                    (serialized_data,),
                )
                return json.loads(serialized_data)

    data = json.loads(row[0])
    required_lists = ("sites", "elevators", "tickets", "technical_inspections")
    if not isinstance(data, dict) or any(
        not isinstance(data.get(key), list) for key in required_lists
    ):
        raise ValueError("Stored application data has an invalid format")
    return data


def save_app_data(data):
    if sqlite3 is None:
        return
    data_to_save = deepcopy(data)
    for elevator in data_to_save["elevators"]:
        elevator.pop("color", None)
    serialized_data = json.dumps(data_to_save, ensure_ascii=False)

    with closing(sqlite3.connect(DB_PATH)) as connection:
        with connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS app_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    data TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                INSERT OR REPLACE INTO app_state (id, data)
                VALUES (1, ?)
                """,
                (serialized_data,),
            )


USERS_FILE = os.path.join(
    storage_data_dir if storage_data_dir else BASE_DIR,
    "users.json",
)


def load_users():
    if not os.path.exists(USERS_FILE):
        users = [
            {"id": 1, "username": "viper", "password_hash": hash_password("Mm@12345678"), "role": "مدير", "active": True},
            {"id": 2, "username": "zeiad", "password_hash": hash_password("135790"), "role": "مهندس", "active": True},
        ]
        save_users(users)
        return users

    try:
        with open(USERS_FILE, "r", encoding="utf-8") as users_file:
            users = json.load(users_file)
        return users if isinstance(users, list) else []
    except (OSError, json.JSONDecodeError) as error:
        print(f"User-data read failed: {error}")
        return []


def save_users(users):
    try:
        os.makedirs(os.path.dirname(USERS_FILE), exist_ok=True)
        with open(USERS_FILE, "w", encoding="utf-8") as users_file:
            json.dump(users, users_file, ensure_ascii=False, indent=2)
        return True
    except (OSError, TypeError) as error:
        print(f"User-data save failed: {error}")
        return False


def authenticate_user(username, password):
    for user in load_users():
        if user.get("username") == username and user.get("active", True):
            if verify_password(password, user.get("password_hash", "")):
                return {"username": user["username"], "role": user["role"]}
    return None


def create_user(username, password, role):
    username = username.strip().lower()
    if len(username) < 3:
        return False, "اسم المستخدم يجب أن يكون 3 أحرف على الأقل"
    if len(password) < 5:
        return False, "كلمة المرور يجب أن تكون 5 أحرف على الأقل"

    users = load_users()
    if any(user.get("username") == username for user in users):
        return False, "اسم المستخدم موجود بالفعل"

    user_id = max((user.get("id", 0) for user in users), default=0) + 1
    users.append({
        "id": user_id,
        "username": username,
        "password_hash": hash_password(password),
        "role": role,
        "active": True,
    })
    if not save_users(users):
        return False, "تعذر حفظ بيانات المستخدم"
    return True, "تم إنشاء المستخدم بنجاح"


def list_users():
    return [
        (user["id"], user["username"], user["role"], user.get("active", True))
        for user in load_users()
    ]


def set_user_active(user_id, active):
    users = load_users()
    for user in users:
        if user.get("id") == user_id:
            user["active"] = bool(active)
            break
    save_users(users)


OFFLINE_AUTH_FILE = os.path.join(
    storage_data_dir if storage_data_dir else BASE_DIR,
    "offline_auth.json",
)


def cache_offline_user(username, password, role):
    data = {}
    if os.path.exists(OFFLINE_AUTH_FILE):
        try:
            with open(OFFLINE_AUTH_FILE, "r", encoding="utf-8") as file:
                data = json.load(file)
        except (OSError, json.JSONDecodeError):
            data = {}

    data[username.strip().lower()] = {
        "username": username.strip().lower(),
        "password_hash": hash_password(password),
        "role": role,
    }

    try:
        os.makedirs(os.path.dirname(OFFLINE_AUTH_FILE), exist_ok=True)
        with open(OFFLINE_AUTH_FILE, "w", encoding="utf-8") as file:
            json.dump(data, file, ensure_ascii=False, indent=2)
    except (OSError, TypeError) as error:
        print(f"Offline auth cache failed: {error}")


def authenticate_offline_user(username, password):
    key = username.strip().lower()
    if os.path.exists(OFFLINE_AUTH_FILE):
        try:
            with open(OFFLINE_AUTH_FILE, "r", encoding="utf-8") as file:
                data = json.load(file)
            record = data.get(key)
            if record and verify_password(password, record.get("password_hash", "")):
                return {"username": record["username"], "role": record["role"]}
        except (OSError, json.JSONDecodeError):
            pass
    return authenticate_user(key, password)

def main(page: ft.Page):
    # إعدادات الصفحة الأساسية لتبدو كشاشة موبايل احترافية
    page.title = "نظام إدارة وصيانة المصاعد"
    page.theme_mode = ft.ThemeMode.DARK
    page.rtl = True  # تفعيل الاتجاه من اليمين لليسار للغة العربية
    page.window_width = 420
    page.window_height = 800
    page.padding = 15

    firebase_values = (
        firebase_config.FIREBASE_API_KEY,
        firebase_config.FIREBASE_DATABASE_URL,
        firebase_config.FIREBASE_FUNCTIONS_URL,
    ) if firebase_config else ("", "", "")
    firebase_client = None
    firebase_setup_error = None
    if not any(firebase_values):
        firebase_setup_error = (
            "المزامنة السحابية غير مهيأة؛ بيانات هذا الجهاز لا تنتقل بين الأجهزة."
        )
    elif not all(firebase_values):
        firebase_setup_error = "إعداد Firebase غير مكتمل في firebase_config.py."
    else:
        try:
            firebase_client = FirebaseRESTClient(*firebase_values)
        except FirebaseSyncError as error:
            firebase_setup_error = str(error)

    default_app_data = {
        "sites": [
            {"name": "برج النيل - المنصورة", "address": "المنصورة", "client_phone": "", "engineer_phone": "", "contract": "عقد شامل", "inspection": "", "repair_data": "", "repair_request": ""},
            {"name": "مول الدلتا التجاري", "address": "المنصورة", "client_phone": "", "engineer_phone": "", "contract": "عقد شامل", "inspection": "", "repair_data": "", "repair_request": ""},
            {"name": "مستشفى الشفاء", "address": "المنصورة", "client_phone": "", "engineer_phone": "", "contract": "لا يوجد عقد", "inspection": "", "repair_data": "", "repair_request": ""},
        ],
        "elevators": [
            {"id": "ELV-01", "name": "مصعد الركاب الرئيسي", "site": "برج النيل - المنصورة", "status": "يعمل بكفاءة"},
            {"id": "ELV-02", "name": "مصعد البضائع", "site": "مول الدلتا التجاري", "status": "عطل طارئ"},
            {"id": "ELV-03", "name": "مصعد الطوارئ", "site": "مستشفى الشفاء", "status": "تحت الصيانة"},
        ],
        "tickets": [
            {"elevator": "مصعد البضائع (ELV-02)", "site": "مول الدلتا التجاري", "issue": "توقف مفاجئ في الدور الثالث", "priority": "طارئ جداً"},
        ],
        "technical_inspections": [],
    }
    app_data = load_app_data(default_app_data)
    sites = app_data["sites"]
    elevators = app_data["elevators"]
    for elevator in elevators:
        elevator["color"] = elevator_color(elevator["status"])
    tickets = app_data["tickets"]
    technical_inspections = app_data["technical_inspections"]

    last_saved_app_data = deepcopy({
        "sites": sites,
        "elevators": elevators,
        "tickets": tickets,
        "technical_inspections": technical_inspections,
    })

    def snapshot_app_data():
        return {
            "sites": sites,
            "elevators": elevators,
            "tickets": tickets,
            "technical_inspections": technical_inspections,
        }

    def replace_app_data(data, etag=None):
        nonlocal last_saved_app_data
        if not isinstance(data, dict):
            raise FirebaseSyncError("بيانات التطبيق المخزنة في Firebase غير صالحة.")

        required_lists = ("sites", "elevators", "tickets", "technical_inspections")
        for key in required_lists:
            val = data.get(key)
            if val is None:
                data[key] = []
            elif isinstance(val, dict):
                data[key] = list(val.values())
            elif not isinstance(val, list):
                raise FirebaseSyncError(f"تنسيق الحقل ({key}) في Firebase غير صالح.")

        sites[:] = deepcopy(data["sites"])
        elevators[:] = deepcopy(data["elevators"])
        for elevator in elevators:
            elevator["color"] = elevator_color(elevator["status"])
        tickets[:] = deepcopy(data["tickets"])
        technical_inspections[:] = deepcopy(data["technical_inspections"])
        last_saved_app_data = deepcopy(snapshot_app_data())
        if firebase_client and etag is not None:
            firebase_client.app_state_etag = etag
        try:
            save_app_data(snapshot_app_data())
        except (OSError, sqlite3.Error, TypeError, ValueError) as error:
            print(f"Local cache update failed: {error}")
            page.snack_bar = ft.SnackBar(
                ft.Text("تم تحديث البيانات السحابية، لكن تعذر تحديث النسخة المحلية."),
                bgcolor=ft.Colors.AMBER_700,
            )
            page.snack_bar.open = True
            page.update()

    def persist_app_data():
        nonlocal last_saved_app_data, pending_offline_sync
        current_data = snapshot_app_data()

        try:
            save_app_data(current_data)
        except (OSError, sqlite3.Error, TypeError, ValueError) as error:
            print(f"Local save failed: {error}")
            page.snack_bar = ft.SnackBar(
                ft.Text("تعذر الحفظ على ذاكرة الهاتف."),
                bgcolor=ft.Colors.RED_700,
            )
            page.snack_bar.open = True
            page.update()
            return False

        last_saved_app_data = deepcopy(current_data)

        if firebase_client and firebase_client.is_authenticated:
            try:
                firebase_client.save_app_state(current_data)
                pending_offline_sync = False
            except FirebaseConflictError:
                try:
                    remote_data, remote_etag = firebase_client.fetch_app_state()
                    if remote_data is not None:
                        replace_app_data(remote_data, remote_etag)
                except FirebaseSyncError:
                    pass
                page.snack_bar = ft.SnackBar(
                    ft.Text("تغيرت البيانات على جهاز آخر؛ تم تحديث النسخة."),
                    bgcolor=ft.Colors.AMBER_700,
                )
                page.snack_bar.open = True
                page.update()
                return False
            except FirebaseSyncError:
                pending_offline_sync = True
                page.snack_bar = ft.SnackBar(
                    ft.Text("تم الحفظ محلياً (بدون إنترنت) وسيتم الرفع عند عودة الشبكة."),
                    bgcolor=ft.Colors.BLUE_GREY_700,
                )
                page.snack_bar.open = True
                page.update()
                return True
        else:
            pending_offline_sync = True

        return True

    # عناصر الواجهة المتغيرة
    content_area = ft.Column(expand=True, scroll=ft.ScrollMode.AUTO)

    current_user = None
    active_screen = "login"
    pending_remote_data = None
    sync_generation = 0
    pending_offline_sync = False

    def apply_pending_remote_data():
        nonlocal pending_remote_data
        if pending_remote_data is None:
            return False
        remote_data, remote_etag = pending_remote_data
        pending_remote_data = None
        replace_app_data(remote_data, remote_etag)
        return True

    def mark_screen(screen):
        nonlocal active_screen
        active_screen = screen
        if screen != "login":
            apply_pending_remote_data()

    async def sync_cloud_changes(generation):
        nonlocal pending_remote_data, pending_offline_sync
        error_notified = False
        while (
            generation == sync_generation
            and current_user is not None
            and firebase_client
            and firebase_client.is_authenticated
        ):
            await asyncio.sleep(5)
            if (
                generation != sync_generation
                or current_user is None
                or not firebase_client.is_authenticated
            ):
                return

            if pending_offline_sync:
                try:
                    await asyncio.to_thread(
                        firebase_client.save_app_state, snapshot_app_data()
                    )
                    pending_offline_sync = False
                    page.snack_bar = ft.SnackBar(
                        ft.Text("تمت مزامنة التعديلات المحلية مع السحابة بنجاح."),
                        bgcolor=ft.Colors.GREEN_700,
                    )
                    page.snack_bar.open = True
                    page.update()
                except FirebaseSyncError:
                    continue

            try:
                remote_data, remote_etag = await asyncio.to_thread(
                    firebase_client.fetch_app_state
                )
                error_notified = False
            except FirebaseSyncError as error:
                if not error_notified:
                    page.snack_bar = ft.SnackBar(
                        ft.Text(f"تعذر تحديث البيانات المشتركة: {error}"),
                        bgcolor=ft.Colors.AMBER_700,
                    )
                    page.snack_bar.open = True
                    page.update()
                    error_notified = True
                continue

            if (
                generation != sync_generation
                or current_user is None
                or not firebase_client.is_authenticated
            ):
                return
            if remote_etag == firebase_client.app_state_etag or remote_data is None:
                continue
            has_new_update = (
                pending_remote_data is None
                or pending_remote_data[1] != remote_etag
            )
            if not has_new_update:
                continue
            pending_remote_data = (remote_data, remote_etag)

            if active_screen == "dashboard":
                apply_pending_remote_data()
                show_dashboard()
                page.snack_bar = ft.SnackBar(
                    ft.Text("تم تحديث البيانات من جهاز آخر."),
                    bgcolor=ft.Colors.BLUE_700,
                )
                page.snack_bar.open = True
                page.update()
            else:
                page.snack_bar = ft.SnackBar(
                    ft.Text("وصل تحديث من جهاز آخر؛ سيظهر عند الانتقال إلى شاشة أخرى."),
                    bgcolor=ft.Colors.BLUE_700,
                )
                page.snack_bar.open = True
                page.update()

    def start_cloud_sync():
        nonlocal sync_generation
        sync_generation += 1
        if firebase_client and firebase_client.is_authenticated:
            page.run_task(sync_cloud_changes, sync_generation)

    def build_navigation(role):
        if role == "مهندس":
            destinations = [
                ft.NavigationBarDestination(icon=ft.Icons.DASHBOARD, label="المراقبة"),
                ft.NavigationBarDestination(icon=ft.Icons.BUILD_CIRCLE, label="طلب إصلاح"),
            ]

            def engineer_nav_change(e):
                if e.control.selected_index == 0:
                    show_dashboard()
                else:
                    show_add_ticket()

            return ft.NavigationBar(on_change=engineer_nav_change, destinations=destinations)

        destinations = [
            ft.NavigationBarDestination(icon=ft.Icons.DASHBOARD, label="المراقبة"),
            ft.NavigationBarDestination(icon=ft.Icons.ENGINEERING, label="المعاينة الفنية"),
            ft.NavigationBarDestination(icon=ft.Icons.ADD_LOCATION, label="إضافة موقع"),
            ft.NavigationBarDestination(icon=ft.Icons.ELEVATOR, label="إضافة مصعد"),
            ft.NavigationBarDestination(icon=ft.Icons.BUILD_CIRCLE, label="طلب إصلاح"),
            ft.NavigationBarDestination(icon=ft.Icons.MANAGE_ACCOUNTS, label="المستخدمون"),
        ]

        def admin_nav_change(e):
            index = e.control.selected_index
            if index == 0:
                show_dashboard()
            elif index == 1:
                show_technical_inspection()
            elif index == 2:
                show_add_site()
            elif index == 3:
                show_add_elevator()
            elif index == 4:
                show_add_ticket()
            elif index == 5:
                show_user_management()

        return ft.NavigationBar(on_change=admin_nav_change, destinations=destinations)

    def show_login(e=None):
        nonlocal current_user, sync_generation
        mark_screen("login")
        sync_generation += 1
        if firebase_client:
            firebase_client.logout()
        current_user = None
        username_field = ft.TextField(
            label="اسم المستخدم",
            prefix_icon=ft.Icons.PERSON_OUTLINE,
            border=ft.OutlineInputBorder(
                border_radius=14,
                side=ft.BorderSide(color=ft.Colors.BLUE_GREY_700),
            ),
            filled=True,
            fill_color=ft.Colors.BLUE_GREY_800,
            content_padding=16,
            text_size=15,
        )
        password_field = ft.TextField(
            label="كلمة المرور",
            password=True,
            can_reveal_password=True,
            prefix_icon=ft.Icons.LOCK_OUTLINE,
            border=ft.OutlineInputBorder(
                border_radius=14,
                side=ft.BorderSide(color=ft.Colors.BLUE_GREY_700),
            ),
            filled=True,
            fill_color=ft.Colors.BLUE_GREY_800,
            content_padding=16,
            text_size=15,
            on_submit=lambda e: login(e),
        )

        login_button = ft.Button(
            "تسجيل الدخول",
            on_click=lambda e: login(e),
            icon=ft.Icons.LOGIN,
            height=52,
            bgcolor=ft.Colors.BLUE_600,
            color=ft.Colors.WHITE,
            style=ft.ButtonStyle(
                shape=ft.RoundedRectangleBorder(radius=14),
                padding=ft.Padding.symmetric(
                    horizontal=20,
                    vertical=12,
                ),
                text_style=ft.TextStyle(
                    size=16,
                    weight=ft.FontWeight.BOLD,
                ),
            ),
        )
        login_status = ft.Row(
            alignment=ft.MainAxisAlignment.CENTER,
            visible=False,
            controls=[
                ft.ProgressRing(width=18, height=18, stroke_width=2),
                ft.Text("جارٍ تسجيل الدخول...", size=12, color=ft.Colors.BLUE_200),
            ],
        )
        login_feedback = ft.Text(
            "",
            size=12,
            color=ft.Colors.RED_300,
            text_align=ft.TextAlign.CENTER,
            visible=False,
        )
        login_in_progress = False

        def login(e):
            nonlocal login_in_progress
            if login_in_progress:
                return

            password_field.error_text = None
            username_field.error_text = None
            login_feedback.value = ""
            login_feedback.visible = False
            username = (username_field.value or "").strip()
            password = password_field.value or ""

            if not username:
                username_field.error_text = "أدخل اسم المستخدم"
            if not password:
                password_field.error_text = "أدخل كلمة المرور"
            if not username or not password:
                login_feedback.value = "أدخل اسم المستخدم وكلمة المرور للمتابعة."
                login_feedback.visible = True
                page.update()
                return

            login_in_progress = True
            login_button.disabled = True
            login_status.visible = True
            page.update()
            page.run_task(process_login, username, password)

        def authenticate_firebase_user(username, password, initial_data):
            user = firebase_client.login(username, password)
            remote_data, remote_etag = firebase_client.fetch_app_state()
            if remote_data is None:
                firebase_client.app_state_etag = remote_etag
                try:
                    firebase_client.save_app_state(initial_data)
                except FirebaseConflictError:
                    remote_data, remote_etag = firebase_client.fetch_app_state()
                else:
                    remote_data = initial_data
                    remote_etag = firebase_client.app_state_etag
            if remote_data is None:
                raise FirebaseSyncError(
                    "لم يتم العثور على بيانات مشتركة في قاعدة Firebase."
                )
            return user, remote_data, remote_etag

        async def process_login(username, password):
            nonlocal current_user, login_in_progress

            try:
                if firebase_client:
                    try:
                        user, remote_data, remote_etag = await asyncio.to_thread(
                            authenticate_firebase_user,
                            username,
                            password,
                            snapshot_app_data(),
                        )
                        replace_app_data(remote_data, remote_etag)
                        cache_offline_user(username, password, user["role"])
                    except FirebaseSyncError as error:
                        firebase_client.logout()
                        user = await asyncio.to_thread(
                            authenticate_offline_user, username, password
                        )
                        if user:
                            page.snack_bar = ft.SnackBar(
                                ft.Text("تم الدخول في وضع عدم الاتصال (Offline)."),
                                bgcolor=ft.Colors.AMBER_800,
                            )
                            page.snack_bar.open = True
                        else:
                            password_field.error_text = str(error)
                            login_feedback.value = str(error)
                            login_feedback.visible = True
                            return
                else:
                    user = await asyncio.to_thread(
                        authenticate_user, username, password
                    )

                if not user:
                    password_field.error_text = (
                        "اسم المستخدم أو كلمة المرور غير صحيحة"
                    )
                    login_feedback.value = "اسم المستخدم أو كلمة المرور غير صحيحة."
                    login_feedback.visible = True
                    return

                current_user = user
                page.appbar = ft.AppBar(
                    title=ft.Text(
                        f"إدارة المصاعد - {user['username']}",
                        size=16,
                    ),
                    center_title=True,
                    bgcolor=ft.Colors.BLUE_GREY_900,
                    actions=[
                        ft.IconButton(
                            ft.Icons.LOGOUT,
                            tooltip="تسجيل الخروج",
                            on_click=show_login,
                        )
                    ],
                )
                page.navigation_bar = build_navigation(user["role"])
                page.controls.clear()
                page.add(content_area)
                show_dashboard()
                if firebase_client:
                    start_cloud_sync()
                elif firebase_setup_error:
                    page.snack_bar = ft.SnackBar(
                        ft.Text(firebase_setup_error),
                        bgcolor=ft.Colors.AMBER_700,
                    )
                    page.snack_bar.open = True
                    page.update()
            except Exception as error:
                print(f"Login failed unexpectedly: {error!r}")
                if firebase_client:
                    firebase_client.logout()
                password_field.error_text = f"السبب: {error}"
                login_feedback.value = f"فشل تسجيل الدخول. السبب: {error}"
                login_feedback.visible = True
                login_in_progress = False
                page.update()
                return
            finally:
                login_in_progress = False
                if current_user is None:
                    login_button.disabled = False
                    login_status.visible = False
                    page.update()

        page.appbar = None
        page.navigation_bar = None
        page.bgcolor = ft.Colors.BLACK
        page.controls.clear()
        page.add(
            ft.Container(
                expand=True,
                alignment=ft.Alignment.CENTER,
                padding=20,
                content=ft.Column(
                    width=400,
                    horizontal_alignment=ft.CrossAxisAlignment.CENTER,
                    alignment=ft.MainAxisAlignment.CENTER,
                    spacing=18,
                    controls=[
                        ft.Container(
                            width=400,
                            padding=24,
                            border_radius=24,
                            bgcolor=ft.Colors.BLUE_GREY_900,
                            border=ft.Border.all(1, ft.Colors.BLUE_GREY_800),
                            shadow=ft.BoxShadow(
                                blur_radius=28,
                                color=ft.Colors.BLACK_54,
                                offset=(0, 8),
                            ),
                            content=ft.Column(
                                horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
                                spacing=14,
                                controls=[
                                    ft.Text(
                                        "MEGAZONE ELEVATORS",
                                        size=18,
                                        weight=ft.FontWeight.BOLD,
                                        color=ft.Colors.BLUE_200,
                                        text_align=ft.TextAlign.CENTER,
                                    ),
                                    ft.Row(
                                        alignment=ft.MainAxisAlignment.CENTER,
                                        controls=[
                                            ft.Container(
                                                width=76,
                                                height=76,
                                                border_radius=24,
                                                bgcolor=ft.Colors.BLUE_700,
                                                alignment=ft.Alignment.CENTER,
                                                content=ft.Icon(
                                                    ft.Icons.ELEVATOR,
                                                    size=42,
                                                    color=ft.Colors.WHITE,
                                                ),
                                            )
                                        ],
                                    ),
                                    ft.Column(
                                        spacing=6,
                                        horizontal_alignment=ft.CrossAxisAlignment.CENTER,
                                        controls=[
                                            ft.Text(
                                                "نظام إدارة وصيانة المصاعد",
                                                size=14,
                                                color=ft.Colors.BLUE_200,
                                                text_align=ft.TextAlign.CENTER,
                                            ),
                                            ft.Text(
                                                "سجّل الدخول للمتابعة",
                                                size=12,
                                                color=ft.Colors.GREY_400,
                                                text_align=ft.TextAlign.CENTER,
                                            ),
                                        ],
                                    ),
                                    username_field,
                                    password_field,
                                    login_button,
                                    login_feedback,
                                    login_status,
                                ],
                            ),
                        ),
                        ft.Text(
                            "Developed by Eng. Mohamed Samir Ghazi",
                            size=12,
                            color=ft.Colors.BLUE_300,
                            text_align=ft.TextAlign.CENTER,
                        ),
                        ft.Text(
                            firebase_setup_error or "",
                            size=11,
                            color=ft.Colors.AMBER_300,
                            text_align=ft.TextAlign.CENTER,
                        ),
                    ],
                ),
            )
        )
        page.update()

    # --- دالة تحديث شاشة المراقبة الرئيسية ---
    def show_dashboard(e=None):
        mark_screen("dashboard")
        content_area.controls.clear()
        
        # إحصائيات سريعة في الأعلى
        working_count = sum(1 for el in elevators if el["status"] == "يعمل بكفاءة")
        broken_count = sum(1 for el in elevators if el["status"] != "يعمل بكفاءة")

        def stat_card(label, value, color, on_click):
            return ft.Container(
                content=ft.Column(
                    [
                        ft.Text(label, size=11, color=color, max_lines=1),
                        ft.Text(str(value), size=24, weight=ft.FontWeight.BOLD, color=color),
                    ],
                    alignment=ft.MainAxisAlignment.CENTER,
                    horizontal_alignment=ft.CrossAxisAlignment.CENTER,
                    spacing=4,
                ),
                bgcolor=ft.Colors.BLUE_GREY_900,
                padding=10,
                height=92,
                border_radius=12,
                col=6,
                on_click=on_click,
                ink=True,
            )

        stats_row = ft.ResponsiveRow(
            controls=[
                stat_card("عدد المواقع", len(sites), ft.Colors.BLUE_300, show_sites_data),
                stat_card("إجمالي المصاعد", len(elevators), ft.Colors.GREY_300, show_elevators_data),
                stat_card(
                    "تعمل بكفاءة",
                    working_count,
                    ft.Colors.GREEN_400,
                    lambda _: show_elevators_data(status="يعمل بكفاءة"),
                ),
                stat_card(
                    "أعطال / صيانة",
                    broken_count,
                    ft.Colors.RED_400,
                    lambda _: show_elevators_data(status="أعطال / صيانة"),
                ),
            ],
            spacing=8,
            run_spacing=8,
        )

        content_area.controls.append(ft.Text("لوحة مراقبة المصاعد", size=20, weight=ft.FontWeight.BOLD))
        content_area.controls.append(stats_row)
        content_area.controls.append(ft.Divider(height=20, color=ft.Colors.TRANSPARENT))

        # عرض بطاقات المصاعد
        for el in elevators:
            card = ft.Card(
                content=ft.Container(
                    padding=15,
                    content=ft.Column([
                        ft.Row([
                            ft.Icon(ft.Icons.ELEVATOR, color=el["color"], size=30),
                            ft.Column([
                                ft.Text(f"{el['name']} ({el['id']})", weight=ft.FontWeight.BOLD, size=16),
                                ft.Text(f"الموقع: {el['site']}", size=12, color=ft.Colors.GREY_400),
                            ], expand=True),
                            ft.Container(
                                content=ft.Text(el["status"], size=12, weight=ft.FontWeight.BOLD, color=ft.Colors.BLACK),
                                bgcolor=el["color"], padding=ft.Padding.symmetric(horizontal=10, vertical=5), border_radius=8
                            )
                        ]),
                    ])
                )
            )
            content_area.controls.append(card)
        
        page.update()

    # --- دالة عرض بيانات المواقع ---
    def show_sites_data(e=None):
        mark_screen("other")
        content_area.controls.clear()
        content_area.controls.extend([
            ft.Row([
                ft.IconButton(ft.Icons.ARROW_FORWARD, on_click=show_dashboard),
                ft.Text("بيانات المواقع", size=22, weight=ft.FontWeight.BOLD, expand=True),
                ft.Container(
                    content=ft.Text(str(len(sites)), weight=ft.FontWeight.BOLD),
                    bgcolor=ft.Colors.BLUE_700,
                    padding=ft.Padding.symmetric(horizontal=12, vertical=6),
                    border_radius=20,
                ),
            ]),
            ft.Text("جميع المواقع المسجلة في النظام", color=ft.Colors.GREY_400, size=13),
        ])

        def edit_site(site):
            name_field = ft.TextField(label="اسم الموقع", value=site["name"], border_radius=10)
            address_field = ft.TextField(label="عنوان الموقع", value=site["address"], multiline=True, min_lines=2, border_radius=10)
            client_phone_field = ft.TextField(label="رقم العميل", value=site["client_phone"], keyboard_type=ft.KeyboardType.PHONE, border_radius=10)
            engineer_phone_field = ft.TextField(label="رقم مهندس الموقع", value=site["engineer_phone"], keyboard_type=ft.KeyboardType.PHONE, border_radius=10)
            contract_field = ft.Dropdown(
                label="نوع العقد",
                value=site["contract"],
                options=[
                    ft.dropdown.Option("عقد شامل"),
                    ft.dropdown.Option("عقد غير شامل"),
                    ft.dropdown.Option("لا يوجد عقد"),
                ],
                border_radius=10,
            )

            def save_changes(e):
                if not (name_field.value or "").strip() or not (address_field.value or "").strip():
                    page.snack_bar = ft.SnackBar(ft.Text("اسم الموقع والعنوان مطلوبان."), bgcolor=ft.Colors.RED_700)
                    page.snack_bar.open = True
                    page.update()
                    return
                site.update({
                    "name": name_field.value.strip(),
                    "address": address_field.value.strip(),
                    "client_phone": (client_phone_field.value or "").strip(),
                    "engineer_phone": (engineer_phone_field.value or "").strip(),
                    "contract": contract_field.value,
                })
                if not persist_app_data():
                    return
                page.snack_bar = ft.SnackBar(ft.Text("تم تعديل الموقع بنجاح!"), bgcolor=ft.Colors.GREEN_700)
                page.snack_bar.open = True
                show_sites_data()

            content_area.controls.clear()
            content_area.controls.extend([
                ft.Row([
                    ft.IconButton(ft.Icons.ARROW_FORWARD, on_click=show_sites_data),
                    ft.Text("تعديل الموقع", size=22, weight=ft.FontWeight.BOLD, expand=True),
                ]),
                ft.Container(
                    padding=15,
                    border_radius=14,
                    bgcolor=ft.Colors.BLUE_GREY_900,
                    content=ft.Column([
                        name_field,
                        address_field,
                        client_phone_field,
                        engineer_phone_field,
                        contract_field,
                    ]),
                ),
                ft.Button(
                    "حفظ التعديلات",
                    icon=ft.Icons.SAVE,
                    on_click=save_changes,
                    width=400,
                    height=52,
                    bgcolor=ft.Colors.BLUE_700,
                    color=ft.Colors.WHITE,
                ),
            ])
            page.update()

        def delete_site(site):
            def cancel_delete(e):
                dialog.open = False
                page.update()

            def confirm_delete(e):
                sites.remove(site)
                if not persist_app_data():
                    return
                dialog.open = False
                page.update()
                page.snack_bar = ft.SnackBar(ft.Text("تم حذف الموقع بنجاح!"), bgcolor=ft.Colors.GREEN_700)
                page.snack_bar.open = True
                show_sites_data()

            dialog = ft.AlertDialog(
                modal=True,
                title=ft.Text("تأكيد حذف الموقع"),
                content=ft.Text(f"هل تريد حذف «{site['name']}»؟"),
                actions=[
                    ft.Button("إلغاء", on_click=cancel_delete),
                    ft.Button("حذف", bgcolor=ft.Colors.RED_700, color=ft.Colors.WHITE, on_click=confirm_delete),
                ],
            )
            page.show_dialog(dialog)

        for site in sites:
            content_area.controls.append(
                ft.Card(
                    content=ft.Container(
                        padding=15,
                        content=ft.Column([
                            ft.Row([
                                ft.Icon(ft.Icons.LOCATION_ON, color=ft.Colors.BLUE_300),
                                ft.Text(site["name"], weight=ft.FontWeight.BOLD, size=16, expand=True),
                            ]),
                            ft.Text(f"العنوان: {site['address']}", size=13),
                            ft.Text(f"رقم العميل: {site['client_phone'] or 'غير مسجل'}", size=13),
                            ft.Text(f"رقم مهندس الموقع: {site['engineer_phone'] or 'غير مسجل'}", size=13),
                            ft.Text(
                                f"عدد المصاعد: {sum(1 for elevator in elevators if elevator['site'] == site['name'])}",
                                size=13,
                            ),
                            ft.Text(f"نوع العقد: {site['contract']}", size=13),
                            ft.Row([
                                ft.Button(
                                    "تعديل",
                                    icon=ft.Icons.EDIT,
                                    on_click=lambda _, current_site=site: edit_site(current_site),
                                    expand=True,
                                ),
                                ft.Button(
                                    "حذف",
                                    icon=ft.Icons.DELETE,
                                    bgcolor=ft.Colors.RED_700,
                                    color=ft.Colors.WHITE,
                                    on_click=lambda _, current_site=site: delete_site(current_site),
                                    expand=True,
                                ),
                            ]),
                        ]),
                    )
                )
            )
        page.update()

    # --- دالة عرض بيانات المصاعد ---
    def show_elevators_data(e=None, status=None):
        mark_screen("other")
        content_area.controls.clear()
        filtered_elevators = (
            elevators
            if status is None
            else [
                elevator
                for elevator in elevators
                if (
                    elevator["status"] == status
                    if status == "يعمل بكفاءة"
                    else elevator["status"] != "يعمل بكفاءة"
                )
            ]
        )
        page_title = "بيانات المصاعد"
        page_description = "جميع المصاعد المسجلة في النظام"
        if status == "يعمل بكفاءة":
            page_title = "المصاعد التي تعمل بكفاءة"
            page_description = "المصاعد العاملة بكفاءة الحالية"
        elif status == "أعطال / صيانة":
            page_title = "المصاعد المعطلة أو تحت الصيانة"
            page_description = "المصاعد التي تحتاج إلى متابعة أو إصلاح"

        content_area.controls.extend([
            ft.Row([
                ft.IconButton(ft.Icons.ARROW_FORWARD, on_click=show_dashboard),
                ft.Text(page_title, size=22, weight=ft.FontWeight.BOLD, expand=True),
                ft.Container(
                    content=ft.Text(str(len(filtered_elevators)), weight=ft.FontWeight.BOLD),
                    bgcolor=ft.Colors.BLUE_700,
                    padding=ft.Padding.symmetric(horizontal=12, vertical=6),
                    border_radius=20,
                ),
            ]),
            ft.Text(page_description, color=ft.Colors.GREY_400, size=13),
        ])

        def edit_elevator(elevator):
            id_field = ft.TextField(label="كود المصعد", value=elevator["id"], border_radius=10)
            name_field = ft.TextField(label="اسم المصعد", value=elevator["name"], border_radius=10)
            site_field = ft.Dropdown(
                label="الموقع",
                value=elevator["site"],
                options=[ft.dropdown.Option(site["name"]) for site in sites],
                border_radius=10,
            )
            status_field = ft.Dropdown(
                label="الحالة",
                value=elevator["status"],
                options=[
                    ft.dropdown.Option("يعمل بكفاءة"),
                    ft.dropdown.Option("تحت الصيانة"),
                    ft.dropdown.Option("عطل طارئ"),
                ],
                border_radius=10,
            )

            def save_changes(e, repaired=False):
                if not (id_field.value or "").strip() or not (name_field.value or "").strip() or not site_field.value:
                    page.snack_bar = ft.SnackBar(ft.Text("كود المصعد واسم المصعد والموقع مطلوبة."), bgcolor=ft.Colors.RED_700)
                    page.snack_bar.open = True
                    page.update()
                    return
                previous_id = elevator["id"]
                previous_label = f"{elevator['name']} ({elevator['id']})"
                elevator.update({
                    "id": id_field.value.strip(),
                    "name": name_field.value.strip(),
                    "site": site_field.value,
                    "status": status_field.value,
                    "color": elevator_color(status_field.value),
                })
                update_elevator_repair_tickets(
                    tickets,
                    elevator,
                    status_field.value,
                    previous_id=previous_id,
                    previous_label=previous_label,
                )
                if not persist_app_data():
                    return
                message = (
                    "تم الإصلاح وإغلاق طلبات الإصلاح المفتوحة."
                    if repaired
                    else "تم تعديل المصعد وإغلاق الطلبات المفتوحة إن وجدت."
                    if status_field.value == "يعمل بكفاءة"
                    else "تم تعديل المصعد بنجاح!"
                )
                page.snack_bar = ft.SnackBar(ft.Text(message), bgcolor=ft.Colors.GREEN_700)
                page.snack_bar.open = True
                show_elevators_data()

            def mark_repaired(e):
                status_field.value = "يعمل بكفاءة"
                save_changes(e, repaired=True)

            action_buttons = [
                ft.Button(
                    "حفظ التعديلات",
                    icon=ft.Icons.SAVE,
                    on_click=save_changes,
                    expand=True,
                    height=52,
                    bgcolor=ft.Colors.BLUE_700,
                    color=ft.Colors.WHITE,
                )
            ]
            if elevator["status"] != "يعمل بكفاءة":
                action_buttons.append(
                    ft.Button(
                        "تم الإصلاح",
                        icon=ft.Icons.CHECK_CIRCLE,
                        on_click=mark_repaired,
                        expand=True,
                        height=52,
                        bgcolor=ft.Colors.GREEN_700,
                        color=ft.Colors.WHITE,
                    )
                )

            content_area.controls.clear()
            content_area.controls.extend([
                ft.Row([
                    ft.IconButton(ft.Icons.ARROW_FORWARD, on_click=show_elevators_data),
                    ft.Text("تعديل المصعد", size=22, weight=ft.FontWeight.BOLD, expand=True),
                ]),
                ft.Container(
                    padding=15,
                    border_radius=14,
                    bgcolor=ft.Colors.BLUE_GREY_900,
                    content=ft.Column([
                        id_field,
                        name_field,
                        site_field,
                        status_field,
                    ]),
                ),
                ft.Row(action_buttons, spacing=8),
            ])
            page.update()

        def delete_elevator(elevator):
            def cancel_delete(e):
                dialog.open = False
                page.update()

            def confirm_delete(e):
                elevators.remove(elevator)
                if not persist_app_data():
                    return
                dialog.open = False
                page.update()
                page.snack_bar = ft.SnackBar(ft.Text("تم حذف المصعد بنجاح!"), bgcolor=ft.Colors.GREEN_700)
                page.snack_bar.open = True
                show_elevators_data()

            dialog = ft.AlertDialog(
                modal=True,
                title=ft.Text("تأكيد حذف المصعد"),
                content=ft.Text(f"هل تريد حذف «{elevator['name']}»؟"),
                actions=[
                    ft.Button("إلغاء", on_click=cancel_delete),
                    ft.Button("حذف", bgcolor=ft.Colors.RED_700, color=ft.Colors.WHITE, on_click=confirm_delete),
                ],
            )
            page.show_dialog(dialog)

        def view_elevator(elevator):
            details = [
                ("كود المصعد", elevator.get("id")),
                ("اسم المصعد", elevator.get("name")),
                ("الموقع", elevator.get("site")),
                ("الحالة الحالية", elevator.get("status")),
                ("نوع المصعد", elevator.get("elevator_type")),
                ("الشركة المصنعة", elevator.get("brand")),
                ("نوع الباب", elevator.get("door_type")),
                ("نوع الكنترول", elevator.get("control_type")),
                ("نوع الماكينة وعدد الأحبال", elevator.get("machine_and_rope")),
                ("نوع الزراير", elevator.get("buttons_type")),
                ("طول البئر", elevator.get("shaft_length")),
                ("عرض البئر", elevator.get("shaft_width")),
                ("عمق البئر", elevator.get("shaft_depth")),
                ("DBG الكابينة ومقاس الدليل", elevator.get("cabin_dbg")),
                ("DBG الثقل ومقاس الدليل", elevator.get("counterweight_dbg")),
                ("مقاس فتحة الباب", elevator.get("door_opening")),
                ("نظام التعليق", elevator.get("suspension_type")),
            ]
            content_area.controls.clear()
            content_area.controls.extend([
                ft.Row([
                    ft.IconButton(
                        ft.Icons.ARROW_FORWARD,
                        on_click=lambda _: show_elevators_data(status=status),
                    ),
                    ft.Text("بيانات المصعد", size=22, weight=ft.FontWeight.BOLD, expand=True),
                ]),
                ft.Container(
                    padding=15,
                    border_radius=14,
                    bgcolor=ft.Colors.BLUE_GREY_900,
                    content=ft.Column(
                        controls=[
                            ft.Row(
                                [
                                    ft.Text(label, weight=ft.FontWeight.BOLD, width=160),
                                    ft.Text(
                                        str(value) if value else "غير مسجل",
                                        expand=True,
                                        selectable=True,
                                    ),
                                ],
                                vertical_alignment=ft.CrossAxisAlignment.START,
                            )
                            for label, value in details
                        ],
                        spacing=12,
                    ),
                ),
            ])
            page.update()

        action_button_style = ft.ButtonStyle(
            padding=ft.Padding.symmetric(horizontal=3, vertical=3),
            icon_size=13,
        )
        for elevator in filtered_elevators:
            content_area.controls.append(
                ft.Card(
                    content=ft.Container(
                        padding=15,
                        content=ft.Column([
                            ft.Row([
                                ft.Icon(ft.Icons.ELEVATOR, color=elevator["color"], size=28),
                                ft.Text(
                                    f"{elevator['name']} ({elevator['id']})",
                                    weight=ft.FontWeight.BOLD,
                                    size=16,
                                    expand=True,
                                ),
                            ]),
                            ft.Text(f"الموقع: {elevator['site']}", size=13),
                            ft.Text(f"الحالة: {elevator['status']}", size=13, color=elevator["color"]),
                            ft.Row([
                                ft.Button(
                                    ft.Text("تعديل", size=11, max_lines=1, no_wrap=True),
                                    icon=ft.Icons.EDIT,
                                    on_click=lambda _, current_elevator=elevator: edit_elevator(current_elevator),
                                    expand=True,
                                    height=34,
                                    style=action_button_style,
                                ),
                                ft.Button(
                                    ft.Text("عرض", size=11, max_lines=1, no_wrap=True),
                                    icon=ft.Icons.VISIBILITY,
                                    on_click=lambda _, current_elevator=elevator: view_elevator(current_elevator),
                                    expand=True,
                                    height=34,
                                    style=action_button_style,
                                ),
                                ft.Button(
                                    ft.Text("حذف", size=11, max_lines=1, no_wrap=True),
                                    icon=ft.Icons.DELETE,
                                    bgcolor=ft.Colors.RED_700,
                                    color=ft.Colors.WHITE,
                                    on_click=lambda _, current_elevator=elevator: delete_elevator(current_elevator),
                                    expand=True,
                                    height=34,
                                    style=action_button_style,
                                ),
                            ], spacing=4),
                        ]),
                    )
                )
            )
        page.update()

    # --- دالة شاشة المعاينة الفنية ---
    def show_technical_inspection(e=None):
        mark_screen("other")
        content_area.controls.clear()

        site_name_field = ft.TextField(label="اسم الموقع", border_radius=10)
        site_address_field = ft.TextField(label="عنوان الموقع", border_radius=10)
        client_phone_field = ft.TextField(
            label="رقم العميل",
            keyboard_type=ft.KeyboardType.PHONE,
            border_radius=10,
        )
        site_details_field = ft.TextField(
            label="تفاصيل الموقع",
            multiline=True,
            min_lines=5,
            expand=True,
            border_radius=10,
        )
        def save_inspection(e):
            technical_inspections.append({
                "site_name": (site_name_field.value or "").strip(),
                "site_address": (site_address_field.value or "").strip(),
                "client_phone": (client_phone_field.value or "").strip(),
                "site_details": (site_details_field.value or "").strip(),
            })
            if not persist_app_data():
                return
            page.snack_bar = ft.SnackBar(
                ft.Text("تم حفظ المعاينة الفنية بنجاح!"),
                bgcolor=ft.Colors.GREEN_700,
            )
            page.snack_bar.open = True
            show_dashboard()

        content_area.controls.extend([
            ft.Text("المعاينة الفنية", size=22, weight=ft.FontWeight.BOLD),
            ft.Text("أدخل بيانات الموقع المطلوب معاينته", color=ft.Colors.GREY_400, size=13),
            ft.Container(
                padding=15,
                border_radius=14,
                bgcolor=ft.Colors.BLUE_GREY_900,
                content=ft.Column([
                    ft.Row([
                        ft.Icon(ft.Icons.LOCATION_ON, color=ft.Colors.BLUE_300),
                        ft.Text("بيانات الموقع", weight=ft.FontWeight.BOLD, size=16),
                    ]),
                    ft.Row(
                        vertical_alignment=ft.CrossAxisAlignment.START,
                        controls=[
                            ft.Column(
                                expand=True,
                                spacing=10,
                                controls=[
                                    site_name_field,
                                    client_phone_field,
                                ],
                            ),
                            ft.Column(
                                expand=True,
                                spacing=10,
                                controls=[
                                    site_address_field,
                                    site_details_field,
                                ],
                            ),
                        ],
                    ),
                ]),
            ),
            ft.Button(
                "حفظ المعاينة الفنية",
                icon=ft.Icons.SAVE,
                on_click=save_inspection,
                width=400,
                height=52,
                bgcolor=ft.Colors.BLUE_700,
                color=ft.Colors.WHITE,
            ),
        ])
        page.update()

    # --- دالة شاشة إضافة موقع جديد ---
    def show_add_site(e=None):
        mark_screen("other")
        content_area.controls.clear()
        site_name_field = ft.TextField(label="اسم الموقع", border_radius=10)
        site_address_field = ft.TextField(label="عنوان الموقع", multiline=True, min_lines=2, border_radius=10)
        client_phone_field = ft.TextField(label="رقم العميل", keyboard_type=ft.KeyboardType.PHONE, border_radius=10)
        engineer_phone_field = ft.TextField(label="رقم مهندس الموقع", keyboard_type=ft.KeyboardType.PHONE, border_radius=10)
        contract_dropdown = ft.Dropdown(
            label="نوع العقد",
            options=[
                ft.dropdown.Option("عقد شامل"),
                ft.dropdown.Option("عقد غير شامل"),
                ft.dropdown.Option("لا يوجد عقد"),
            ],
            border_radius=10,
        )
        inspection_field = ft.TextField(
            label="المعاينة الفنية وقطع الغيار المطلوبة (اختياري)",
            multiline=True,
            min_lines=3,
            border_radius=10,
        )
        repair_data_field = ft.TextField(
            label="بيانات إصلاح المصعد",
            multiline=True,
            min_lines=3,
            border_radius=10,
        )
        repair_request_field = ft.TextField(
            label="طلب إصلاح المصعد",
            multiline=True,
            min_lines=3,
            border_radius=10,
        )

        def save_site(e):
            required_fields = (
                site_name_field,
                site_address_field,
                client_phone_field,
                engineer_phone_field,
            )
            missing_field = next((field for field in required_fields if not (field.value or "").strip()), None)
            if missing_field or not contract_dropdown.value:
                if missing_field:
                    missing_field.error_text = "هذا الحقل مطلوب"
                    missing_field.update()
                if not contract_dropdown.value:
                    contract_dropdown.error_text = "اختر نوع العقد"
                    contract_dropdown.update()
                page.snack_bar = ft.SnackBar(ft.Text("يرجى إكمال الحقول المطلوبة."), bgcolor=ft.Colors.RED_700)
                page.snack_bar.open = True
                page.update()
                return

            if any(site["name"].strip() == (site_name_field.value or "").strip() for site in sites):
                site_name_field.error_text = "اسم الموقع موجود بالفعل"
                site_name_field.update()
                page.snack_bar = ft.SnackBar(ft.Text("اسم الموقع موجود بالفعل."), bgcolor=ft.Colors.RED_700)
                page.snack_bar.open = True
                page.update()
                return

            sites.append({
                "name": site_name_field.value.strip(),
                "address": (site_address_field.value or "").strip(),
                "client_phone": (client_phone_field.value or "").strip(),
                "engineer_phone": (engineer_phone_field.value or "").strip(),
                "contract": contract_dropdown.value,
                "inspection": (inspection_field.value or "").strip(),
                "repair_data": (repair_data_field.value or "").strip(),
                "repair_request": (repair_request_field.value or "").strip(),
            })
            if not persist_app_data():
                return
            page.snack_bar = ft.SnackBar(ft.Text("تم إضافة الموقع بنجاح!"), bgcolor=ft.Colors.GREEN_700)
            page.snack_bar.open = True
            show_dashboard()

        content_area.controls.extend([
            ft.Text("إضافة موقع جديد", size=22, weight=ft.FontWeight.BOLD),
            ft.Text(
                "أدخل بيانات الموقع والمصعد بطريقة منظمة",
                color=ft.Colors.GREY_400,
                size=13,
            ),
            ft.Container(
                padding=15,
                border_radius=14,
                bgcolor=ft.Colors.BLUE_GREY_900,
                content=ft.Column([
                    ft.Row([
                        ft.Icon(ft.Icons.LOCATION_ON, color=ft.Colors.BLUE_300),
                        ft.Text("البيانات الأساسية", weight=ft.FontWeight.BOLD, size=16),
                    ]),
                    ft.Row(
                        vertical_alignment=ft.CrossAxisAlignment.START,
                        controls=[
                            ft.Column(
                                expand=True,
                                spacing=10,
                                controls=[
                                    site_name_field,
                                    client_phone_field,
                                    contract_dropdown,
                                ],
                            ),
                            ft.Column(
                                expand=True,
                                spacing=10,
                                controls=[
                                    site_address_field,
                                    engineer_phone_field,
                                ],
                            ),
                        ],
                    ),
                ]),
            ),
            ft.Container(
                padding=15,
                border_radius=14,
                bgcolor=ft.Colors.BLUE_GREY_900,
                content=ft.Column([
                    ft.Row([
                        ft.Icon(ft.Icons.CONSTRUCTION, color=ft.Colors.AMBER_300),
                        ft.Text("بيانات الصيانة والمعاينة", weight=ft.FontWeight.BOLD, size=16),
                    ]),
                    ft.Row(
                        vertical_alignment=ft.CrossAxisAlignment.START,
                        controls=[
                            ft.Column(
                                expand=True,
                                spacing=10,
                                controls=[
                                    inspection_field,
                                    repair_request_field,
                                ],
                            ),
                            ft.Column(
                                expand=True,
                                spacing=10,
                                controls=[repair_data_field],
                            ),
                        ],
                    ),
                ]),
            ),
            ft.Button(
                "حفظ الموقع",
                icon=ft.Icons.ADD_LOCATION_ALT,
                on_click=save_site,
                width=400,
                height=52,
                bgcolor=ft.Colors.BLUE_700,
                color=ft.Colors.WHITE,
            ),
        ])
        page.update()

    # --- دالة شاشة إضافة مصعد جديد ---
    def show_add_elevator(e=None):
        mark_screen("other")
        content_area.controls.clear()
        el_id_field = ft.TextField(label="كود المصعد (مثال: ELV-04)", border_radius=10)
        el_name_field = ft.TextField(label="اسم المصعد (مثال: مصعد الواجهة)", border_radius=10)
        site_dropdown = ft.Dropdown(
            label="اختر الموقع التابع له",
            options=[ft.dropdown.Option(site["name"]) for site in sites],
            border_radius=10
        )
        status_dropdown = ft.Dropdown(
            label="الحالة الحالية",
            value="يعمل بكفاءة",
            options=[
                ft.dropdown.Option("يعمل بكفاءة"),
                ft.dropdown.Option("تحت الصيانة"),
                ft.dropdown.Option("عطل طارئ"),
            ],
            border_radius=10
        )
        elevator_type = ft.Dropdown(
            label="نوع المصعد",
            options=[
                ft.dropdown.Option("Gearbox"),
                ft.dropdown.Option("Gearless"),
                ft.dropdown.Option("رافعة"),
                ft.dropdown.Option("هيدروليك"),
            ],
            border_radius=10,
        )
        brand_field = ft.TextField(label="Brand", border_radius=10)
        door_type = ft.Dropdown(
            label="نوع الباب",
            options=[
                ft.dropdown.Option("داخلى"),
                ft.dropdown.Option("بدون باب داخلى"),
                ft.dropdown.Option("باب فولدنج"),
                ft.dropdown.Option("خارجى"),
                ft.dropdown.Option("أوتوماتك"),
            ],
            border_radius=10,
        )
        control_type = ft.Dropdown(
            label="نوع الكنترول",
            options=[
                ft.dropdown.Option("3VF (Inverter)"),
                ft.dropdown.Option("سرعتين"),
                ft.dropdown.Option("Complete Package"),
            ],
            border_radius=10,
        )
        machine_and_rope_field = ft.TextField(label="نوع الماكينة وعدد الأحبال", border_radius=10)
        buttons_type_field = ft.TextField(label="نوع الزراير", border_radius=10)
        shaft_length_field = ft.TextField(label="طول البئر", border_radius=10)
        shaft_width_field = ft.TextField(label="عرض البئر", border_radius=10)
        shaft_depth_field = ft.TextField(label="عمق البئر", border_radius=10)
        cabin_dbg_field = ft.TextField(label="DBG الكابينة + مقاس الدليل", border_radius=10)
        counterweight_dbg_field = ft.TextField(label="DBG الثقل + مقاس الدليل", border_radius=10)
        door_opening_field = ft.TextField(label="مقاس فتحة الباب", border_radius=10)
        suspension_type = ft.Dropdown(
            label="نظام التعليق",
            options=[
                ft.dropdown.Option("مباشر"),
                ft.dropdown.Option("غير مباشر 1×1"),
                ft.dropdown.Option("غير مباشر 2×2"),
            ],
            border_radius=10,
        )

        def save_elevator(e):
            if el_id_field.value and el_name_field.value and site_dropdown.value:
                elevators.append({
                    "id": el_id_field.value,
                    "name": el_name_field.value,
                    "site": site_dropdown.value,
                    "status": status_dropdown.value,
                    "color": elevator_color(status_dropdown.value),
                    "elevator_type": elevator_type.value or "",
                    "brand": (brand_field.value or "").strip(),
                    "door_type": door_type.value or "",
                    "control_type": control_type.value or "",
                    "machine_and_rope": (machine_and_rope_field.value or "").strip(),
                    "buttons_type": (buttons_type_field.value or "").strip(),
                    "shaft_length": (shaft_length_field.value or "").strip(),
                    "shaft_width": (shaft_width_field.value or "").strip(),
                    "shaft_depth": (shaft_depth_field.value or "").strip(),
                    "cabin_dbg": (cabin_dbg_field.value or "").strip(),
                    "counterweight_dbg": (counterweight_dbg_field.value or "").strip(),
                    "door_opening": (door_opening_field.value or "").strip(),
                    "suspension_type": suspension_type.value or "",
                })
                if not persist_app_data():
                    return
                page.snack_bar = ft.SnackBar(ft.Text("تم تسجيل المصعد بنجاح!"), bgcolor=ft.Colors.GREEN_700)
                page.snack_bar.open = True
                show_dashboard()

        content_area.controls.extend([
            ft.Text("إضافة مصعد جديد", size=22, weight=ft.FontWeight.BOLD),
            ft.Container(
                padding=15,
                border_radius=14,
                bgcolor=ft.Colors.BLUE_GREY_900,
                content=ft.Row(
                    vertical_alignment=ft.CrossAxisAlignment.START,
                    controls=[
                        ft.Column(
                            expand=True,
                            spacing=10,
                            controls=[
                                el_id_field,
                                site_dropdown,
                                elevator_type,
                                door_type,
                                machine_and_rope_field,
                                shaft_length_field,
                                shaft_depth_field,
                                counterweight_dbg_field,
                                suspension_type,
                            ],
                        ),
                        ft.Column(
                            expand=True,
                            spacing=10,
                            controls=[
                                el_name_field,
                                status_dropdown,
                                brand_field,
                                control_type,
                                buttons_type_field,
                                shaft_width_field,
                                cabin_dbg_field,
                                door_opening_field,
                            ],
                        ),
                    ],
                ),
            ),
            ft.Button("إضافة المصعد للنظام", icon=ft.Icons.ELEVATOR, on_click=save_elevator, width=400, height=50)
        ])
        page.update()

    # --- دالة شاشة إضافة طلب إصلاح جديد ---
    def show_add_ticket(e=None):
        mark_screen("other")
        content_area.controls.clear()
        elevator_dropdown = ft.Dropdown(
            label="اختر المصعد المعطل",
            options=[ft.dropdown.Option(f"{el['name']} ({el['id']})") for el in elevators],
            border_radius=10
        )
        issue_field = ft.TextField(label="وصف العطل", multiline=True, min_lines=3, border_radius=10)
        repair_cost_field = ft.TextField(
            label="تكلفة الإصلاح",
            keyboard_type=ft.KeyboardType.NUMBER,
            border_radius=10,
        )
        priority_dropdown = ft.Dropdown(
            label="درجة الأهمية",
            value="عادي",
            options=[
                ft.dropdown.Option("طارئ جداً (احتجاز / توقف تام)"),
                ft.dropdown.Option("عاجل"),
                ft.dropdown.Option("صيانة دورية / عادي"),
            ],
            border_radius=10
        )

        def save_ticket(e):
            if elevator_dropdown.value and issue_field.value:
                selected_elevator = next(
                    (
                        el
                        for el in elevators
                        if f"{el['name']} ({el['id']})" == elevator_dropdown.value
                    ),
                    None,
                )
                if selected_elevator is None:
                    return

                selected_elevator["status"] = (
                    "عطل طارئ"
                    if "طارئ" in priority_dropdown.value
                    else "تحت الصيانة"
                )
                selected_elevator["color"] = elevator_color(selected_elevator["status"])

                tickets.append({
                    "elevator": elevator_dropdown.value,
                    "elevator_id": selected_elevator["id"],
                    "site": selected_elevator["site"],
                    "issue": issue_field.value.strip(),
                    "priority": priority_dropdown.value,
                    "repair_cost": (repair_cost_field.value or "").strip(),
                    "status": "مفتوح",
                })
                if not persist_app_data():
                    return
                page.snack_bar = ft.SnackBar(ft.Text("تم إرسال بلاغ الإصلاح وتحديث حالة المصعد!"), bgcolor=ft.Colors.ORANGE_700)
                page.snack_bar.open = True
                show_dashboard()

        content_area.controls.extend([
            ft.Text("فتح طلب إصلاح جديد", size=20, weight=ft.FontWeight.BOLD),
            elevator_dropdown,
            priority_dropdown,
            issue_field,
            repair_cost_field,
            ft.Button("إرسال طلب الإصلاح", icon=ft.Icons.BUILD, on_click=save_ticket, bgcolor=ft.Colors.RED_700, color=ft.Colors.WHITE, width=400, height=50),
            ft.Divider(height=20),
        ])

        open_tickets = [
            ticket for ticket in tickets
            if not is_repair_ticket_closed(ticket)
        ]
        closed_tickets = [
            ticket for ticket in tickets
            if is_repair_ticket_closed(ticket)
        ]

        def confirm_delete_ticket(ticket):
            status = "المغلق" if is_repair_ticket_closed(ticket) else "المفتوح"
            dialog = ft.AlertDialog(
                title=ft.Text("تأكيد حذف البلاغ"),
                content=ft.Text(
                    f"هل تريد حذف البلاغ {status} الخاص بـ "
                    f"{ticket.get('elevator', 'مصعد غير معروف')}؟"
                ),
                actions=[
                    ft.TextButton(
                        "إلغاء",
                        on_click=lambda _: page.close(dialog),
                    ),
                    ft.TextButton(
                        "حذف",
                        icon=ft.Icons.DELETE_OUTLINE,
                        on_click=lambda _: delete_ticket(ticket, dialog),
                    ),
                ],
            )
            page.open(dialog)

        def delete_ticket(ticket, dialog):
            page.close(dialog)
            ticket_index = next(
                (
                    index
                    for index, existing_ticket in enumerate(tickets)
                    if existing_ticket is ticket
                ),
                None,
            )
            if ticket_index is None:
                page.snack_bar = ft.SnackBar(
                    ft.Text("تعذر العثور على البلاغ؛ حدّث الشاشة وحاول مرة أخرى."),
                    bgcolor=ft.Colors.AMBER_700,
                )
                page.snack_bar.open = True
                page.update()
                return

            tickets.pop(ticket_index)
            if not persist_app_data():
                show_add_ticket()
                return

            page.snack_bar = ft.SnackBar(
                ft.Text("تم حذف البلاغ بنجاح."),
                bgcolor=ft.Colors.GREEN_700,
            )
            page.snack_bar.open = True
            show_add_ticket()

        def ticket_card(ticket):
            is_closed = is_repair_ticket_closed(ticket)
            return ft.Container(
                content=ft.Column([
                    ft.Text(
                        f"{ticket.get('elevator', 'مصعد غير معروف')} - [{ticket.get('priority', 'عادي')}]",
                        weight=ft.FontWeight.BOLD,
                        color=ft.Colors.GREEN_300 if is_closed else ft.Colors.AMBER_300,
                    ),
                    ft.Text(f"الموقع: {ticket.get('site', 'غير مسجل')}", size=12),
                    ft.Text(f"العطل: {ticket.get('issue', 'غير مسجل')}", size=13),
                    ft.Text(
                        f"تكلفة الإصلاح: {ticket.get('repair_cost') or 'غير محددة'}",
                        size=13,
                    ),
                    ft.Text(
                        f"حالة البلاغ: {'مغلق' if is_closed else 'مفتوح'}",
                        size=12,
                    ),
                    ft.Row(
                        alignment=ft.MainAxisAlignment.END,
                        controls=[
                            ft.TextButton(
                                "حذف البلاغ",
                                icon=ft.Icons.DELETE_OUTLINE,
                                on_click=lambda _: confirm_delete_ticket(ticket),
                            )
                        ],
                    ),
                ]),
                bgcolor=ft.Colors.BLUE_GREY_900,
                padding=10,
                border_radius=8,
            )

        content_area.controls.append(
            ft.Text(
                f"البلاغات المفتوحة حالياً ({len(open_tickets)}):",
                size=16,
                weight=ft.FontWeight.BOLD,
            )
        )
        if not open_tickets:
            content_area.controls.append(ft.Text("لا توجد بلاغات مفتوحة."))
        for ticket in open_tickets:
            content_area.controls.append(ticket_card(ticket))

        if closed_tickets:
            content_area.controls.extend([
                ft.Divider(height=20),
                ft.Text("البلاغات المغلقة:", size=16, weight=ft.FontWeight.BOLD),
            ])
        for ticket in closed_tickets:
            content_area.controls.append(ticket_card(ticket))
        page.update()

    def show_user_management(e=None):
        mark_screen("other")
        if not current_user or current_user["role"] != "مدير":
            show_dashboard()
            return

        content_area.controls.clear()
        username_field = ft.TextField(label="اسم المستخدم", border_radius=10)
        password_field = ft.TextField(
            label="كلمة المرور",
            password=True,
            can_reveal_password=True,
            border_radius=10,
        )
        role_field = ft.Dropdown(
            label="الدور",
            value="مهندس",
            options=[
                ft.dropdown.Option("مدير"),
                ft.dropdown.Option("مهندس"),
            ],
            border_radius=10,
        )

        def refresh_users():
            if firebase_client and firebase_client.is_authenticated:
                try:
                    remote_users = firebase_client.list_users()
                    user_rows = [
                        (
                            user["id"],
                            user["username"],
                            user["role"],
                            user.get("active", True),
                        )
                        for user in remote_users
                    ]
                except (KeyError, FirebaseSyncError) as error:
                    user_rows = []
                    page.snack_bar = ft.SnackBar(
                        ft.Text(f"تعذر تحميل المستخدمين من Firebase: {error}"),
                        bgcolor=ft.Colors.RED_700,
                    )
                    page.snack_bar.open = True
            else:
                user_rows = list_users()

            content_area.controls.clear()
            content_area.controls.extend([
                ft.Text("إدارة المستخدمين", size=22, weight=ft.FontWeight.BOLD),
                ft.Container(
                    padding=15,
                    border_radius=14,
                    bgcolor=ft.Colors.BLUE_GREY_900,
                    content=ft.Column([
                        username_field,
                        password_field,
                        role_field,
                        ft.Button(
                            "إنشاء مستخدم",
                            icon=ft.Icons.PERSON_ADD,
                            bgcolor=ft.Colors.BLUE_700,
                            color=ft.Colors.WHITE,
                            on_click=create_account,
                            width=400,
                            height=50,
                        ),
                    ]),
                ),
                ft.Text("الحسابات المسجلة", size=16, weight=ft.FontWeight.BOLD),
            ])

            for user_id, username, role, active in user_rows:
                is_current_admin = username == current_user["username"]
                content_area.controls.append(
                    ft.Container(
                        padding=12,
                        border_radius=10,
                        bgcolor=ft.Colors.BLUE_GREY_900,
                        content=ft.Row([
                            ft.Column([
                                ft.Text(username, weight=ft.FontWeight.BOLD),
                                ft.Text(
                                    f"الدور: {role} - {'نشط' if active else 'معطل'}",
                                    size=12,
                                    color=ft.Colors.GREEN_300 if active else ft.Colors.RED_300,
                                ),
                            ], expand=True),
                            ft.IconButton(
                                ft.Icons.PERSON_OFF if active else ft.Icons.PERSON,
                                tooltip="تعطيل" if active else "تفعيل",
                                disabled=is_current_admin,
                                on_click=lambda _, uid=user_id, state=bool(active): toggle_user(uid, not state),
                            ),
                        ]),
                    )
                )
            page.update()

        def create_account(e):
            username = (username_field.value or "").strip().lower()
            password = password_field.value or ""
            if firebase_client and firebase_client.is_authenticated:
                try:
                    firebase_client.create_user(username, password, role_field.value)
                    success, message = True, "تم إنشاء المستخدم على Firebase بنجاح."
                except FirebaseSyncError as error:
                    success, message = False, str(error)
            else:
                success, message = create_user(username, password, role_field.value)
            username_field.error_text = None
            password_field.error_text = None

            if not success:
                if "اسم المستخدم" in message:
                    username_field.error_text = message
                else:
                    password_field.error_text = message

            page.snack_bar = ft.SnackBar(
                ft.Text(message),
                bgcolor=ft.Colors.GREEN_700 if success else ft.Colors.RED_700,
            )
            page.snack_bar.open = True
            if success:
                username_field.value = ""
                password_field.value = ""
                refresh_users()
            else:
                page.update()

        def toggle_user(user_id, active):
            if firebase_client and firebase_client.is_authenticated:
                try:
                    firebase_client.set_user_active(user_id, active)
                except FirebaseSyncError as error:
                    page.snack_bar = ft.SnackBar(
                        ft.Text(f"تعذر تعديل المستخدم على Firebase: {error}"),
                        bgcolor=ft.Colors.RED_700,
                    )
                    page.snack_bar.open = True
                    page.update()
                    return
            else:
                set_user_active(user_id, active)
            refresh_users()

        refresh_users()

    # شريط التنقل الافتراضي قبل تسجيل الدخول
    navigation_bar = build_navigation("مدير")

    appbar = ft.AppBar(
        title=ft.Text("إدارة المصاعد"),
        center_title=True,
        bgcolor=ft.Colors.BLUE_GREY_900,
        actions=[
            ft.IconButton(
                ft.Icons.LOGOUT,
                tooltip="تسجيل الخروج",
                on_click=show_login,
            )
        ],
    )

    show_login()


if __name__ == "__main__":
    ft.run(main)
