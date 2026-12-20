#!/usr/bin/env python3
"""Мастерская «Паяльник» — сервер учебного клиентского портала.

Только стандартная библиотека Python (http.server, sqlite3, hashlib), без зависимостей.

Запуск:
    «Запустить.cmd»                         обычный запуск, база в data/portal.db
    py server.py --selftest                 автопроверка сервера, база только в памяти
    py server.py --db :memory: --port 8001 --no-browser
                                            тестовый запуск без записи базы на диск
    py server.py --reset-operator-password  задать оператору новый пароль

В Docker Compose сервер слушает 0.0.0.0 (--host), а наружу порт открыт только на 127.0.0.1.
Для первого запуска без консоли пароль оператора задаёт переменная окружения
PORTAL_OPERATOR_PASSWORD.
"""

import argparse
import base64
import getpass
import hashlib
import hmac
import http.cookies
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
import traceback
import urllib.parse
import urllib.request
import webbrowser
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"
LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1")
DEFAULT_PORT = 8000
ROOT = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB = os.path.join(ROOT, "data", "portal.db")
MEMORY_DB = ":memory:"

SESSION_COOKIE = "portal_session"
SESSION_TTL = 7 * 24 * 60 * 60
PBKDF2_ITERATIONS = 600000
MAX_BODY = 8192
MAX_CONTACT = 200
MIN_PASSWORD = 6
MAX_PASSWORD = 200
LOGIN_PATTERN = re.compile(r"^[A-Za-z0-9_-]{3,20}$")
TOKEN_PATTERN = re.compile(r"^[A-Za-z0-9_-]{43}$")
INVISIBLE_CONTACT_CHARS = "\u200b\u200c\u200d\ufeff"

ROLE_USER = "user"
ROLE_OPERATOR = "operator"
OPERATOR_LOGIN = "operator"
# Без консоли (контейнер Docker) пароль оператора для первого запуска приходит этой переменной.
OPERATOR_PASSWORD_ENV = "PORTAL_OPERATOR_PASSWORD"
STATUS_NEW = "Новая"
OPERATOR_STATUSES = ("Принята", "Ожидает", "Выполнена")

# Дублирует SERVICES из script.js: сервер не верит цене, которую присылает страница.
SERVICES = {
    "diagnostics": {"name": "Диагностика", "price": 900},
    "laptop-cleanup": {"name": "Чистка ноутбука", "price": 1500},
    "software-reinstall": {"name": "Переустановка ПО", "price": 1000},
    "battery-replacement": {"name": "Замена батареи", "price": 2200},
}

# Сервер отдаёт только эти файлы. Остальное (server.py, база, документация) — 404.
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/script.js": ("script.js", "text/javascript; charset=utf-8"),
    "/__selftest.html": ("__selftest.html", "text/html; charset=utf-8"),
}
# Страница автотеста портала создаёт учебных пользователей, поэтому доступна
# только серверу с базой в памяти.
TEST_PAGE = "/__selftest_portal.html"

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    login TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    service_key TEXT NOT NULL,
    service_name TEXT NOT NULL,
    price INTEGER NOT NULL,
    contact TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""

ROUTES = (
    ("POST", re.compile(r"^/api/register$"), "register"),
    ("POST", re.compile(r"^/api/login$"), "login"),
    ("POST", re.compile(r"^/api/logout$"), "logout"),
    ("GET", re.compile(r"^/api/me$"), "me"),
    ("POST", re.compile(r"^/api/password$"), "password"),
    ("GET", re.compile(r"^/api/requests$"), "requests_list"),
    ("POST", re.compile(r"^/api/requests$"), "requests_create"),
    ("POST", re.compile(r"^/api/requests/(\d+)/status$"), "request_status"),
)


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def token_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def inline_script_digest(script):
    """Хэш для CSP 'sha256-…'. Браузер перед выполнением приводит концы строк скрипта
    к \\n, как требует HTML, поэтому хэш считаем от такого же текста: иначе страница
    из копии репозитория с концами строк CRLF будет заблокирована."""
    text = script.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    return base64.b64encode(hashlib.sha256(text).digest()).decode("ascii")


def hash_password(password, salt=None):
    """Соль + PBKDF2-HMAC-SHA256. В открытом виде пароль нигде не хранится."""
    if salt is None:
        salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    salt_b64 = base64.b64encode(salt).decode("ascii")
    digest_b64 = base64.b64encode(digest).decode("ascii")
    return "pbkdf2_sha256$" + str(PBKDF2_ITERATIONS) + "$" + salt_b64 + "$" + digest_b64


def verify_password(password, stored):
    try:
        algorithm, iterations, salt_b64, digest_b64 = stored.split("$")
        if algorithm != "pbkdf2_sha256":
            return False
        candidate = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), base64.b64decode(salt_b64), int(iterations))
        return hmac.compare_digest(candidate, base64.b64decode(digest_b64))
    except (ValueError, TypeError):
        return False


# Вычисляется и при неверном логине, чтобы время ответа не выдавало, есть ли такой пользователь.
DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


def login_problem(login):
    if not isinstance(login, str):
        return "Некорректный запрос."
    login = login.strip()
    if not LOGIN_PATTERN.match(login):
        return "Логин — 3–20 символов: латинские буквы, цифры, «_» и «-»."
    if login.lower() == OPERATOR_LOGIN:
        return "Логин operator зарезервирован для оператора."
    return None


def password_problem(password):
    if not isinstance(password, str):
        return "Некорректный запрос."
    if len(password) < MIN_PASSWORD:
        return "Пароль — не меньше " + str(MIN_PASSWORD) + " символов."
    if len(password) > MAX_PASSWORD:
        return "Пароль — не больше " + str(MAX_PASSWORD) + " символов."
    return None


def clean_contact(contact):
    return contact.strip().strip(INVISIBLE_CONTACT_CHARS).strip()


def public_user(row):
    return {"login": row["login"], "role": row["role"]}


def request_dict(row, with_login):
    item = {
        "id": row["id"],
        "service": row["service_key"],
        "serviceName": row["service_name"],
        "price": row["price"],
        "contact": row["contact"],
        "status": row["status"],
        "createdAt": row["created_at"],
    }
    if with_login:
        item["login"] = row["login"]
    return item


def session_cookie(token):
    return "{}={}; Path=/; Max-Age={}; HttpOnly; SameSite=Strict".format(SESSION_COOKIE, token, SESSION_TTL)


def cleared_cookie():
    return "{}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict".format(SESSION_COOKIE)


class Database:
    """Одно подключение к SQLite под общим замком — безопасно для множества потоков."""

    def __init__(self, path):
        if path != MEMORY_DB:
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.path = path
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.executescript(SCHEMA)
        self.cleanup_sessions()

    def user_by_login(self, login):
        with self.lock:
            return self.conn.execute("SELECT * FROM users WHERE login = ?", (login,)).fetchone()

    def create_user(self, login, password, role):
        password_hash = hash_password(password)
        with self.lock:
            cursor = self.conn.execute(
                "INSERT INTO users (login, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                (login, password_hash, role, now_iso()))
            return self.conn.execute("SELECT * FROM users WHERE id = ?", (cursor.lastrowid,)).fetchone()

    def ensure_operator(self, password):
        """Создаёт оператора, если его ещё нет. Возвращает True, если создал."""
        with self.lock:
            exists = self.conn.execute(
                "SELECT 1 FROM users WHERE login = ?", (OPERATOR_LOGIN,)).fetchone()
        if exists:
            return False
        self.create_user(OPERATOR_LOGIN, password, ROLE_OPERATOR)
        return True

    def set_password(self, user_id, password):
        password_hash = hash_password(password)
        with self.lock:
            self.conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (password_hash, user_id))

    def create_session(self, user_id):
        token = secrets.token_urlsafe(32)
        with self.lock:
            self.conn.execute(
                "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
                (token_hash(token), user_id, time.time() + SESSION_TTL))
        return token

    def user_for_token(self, token):
        with self.lock:
            return self.conn.execute(
                "SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id "
                "WHERE s.token_hash = ? AND s.expires_at > ?",
                (token_hash(token), time.time())).fetchone()

    def drop_session(self, token):
        with self.lock:
            self.conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash(token),))

    def drop_other_sessions(self, user_id, keep_token):
        with self.lock:
            self.conn.execute(
                "DELETE FROM sessions WHERE user_id = ? AND token_hash != ?",
                (user_id, token_hash(keep_token)))

    def drop_user_sessions(self, user_id):
        with self.lock:
            self.conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))

    def cleanup_sessions(self):
        with self.lock:
            self.conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (time.time(),))

    def request_by_id(self, request_id):
        with self.lock:
            return self.conn.execute(
                "SELECT r.*, u.login AS login FROM requests r JOIN users u ON u.id = r.user_id "
                "WHERE r.id = ?", (request_id,)).fetchone()

    def create_request(self, user_id, service_key, contact):
        service = SERVICES[service_key]
        with self.lock:
            cursor = self.conn.execute(
                "INSERT INTO requests (user_id, service_key, service_name, price, contact, status, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (user_id, service_key, service["name"], service["price"], contact, STATUS_NEW, now_iso()))
            return self.request_by_id(cursor.lastrowid)

    def list_requests(self, user_id=None):
        """Без user_id — все заявки (для оператора)."""
        with self.lock:
            rows = self.conn.execute(
                "SELECT r.*, u.login AS login FROM requests r JOIN users u ON u.id = r.user_id "
                + ("WHERE r.user_id = ? " if user_id is not None else "")
                + "ORDER BY r.id DESC",
                (user_id,) if user_id is not None else ()).fetchall()
        return rows

    def set_status(self, request_id, status):
        with self.lock:
            self.conn.execute("UPDATE requests SET status = ? WHERE id = ?", (status, request_id))
        return self.request_by_id(request_id)


class LoginLockout:
    """После пяти ошибок подряд блокирует вход по этому логину на 30 секунд."""

    LIMIT = 5
    BLOCK_SECONDS = 30

    def __init__(self):
        self.failures = {}
        self.lock = threading.Lock()

    def is_blocked(self, key):
        with self.lock:
            return self.failures.get(key, (0, 0.0))[1] > time.time()

    def record_failure(self, key):
        with self.lock:
            count, blocked_until = self.failures.get(key, (0, 0.0))
            count += 1
            if count >= self.LIMIT:
                count = 0
                blocked_until = time.time() + self.BLOCK_SECONDS
            self.failures[key] = (count, blocked_until)
            if len(self.failures) > 1000:
                moment = time.time()
                self.failures = {name: value for name, value in self.failures.items() if value[1] > moment}

    def reset(self, key):
        with self.lock:
            self.failures.pop(key, None)


LOGIN_LOCKOUT = LoginLockout()


class PortalServer(ThreadingHTTPServer):
    daemon_threads = True
    # На Windows SO_REUSEADDR позволяет занять чужой порт, поэтому там выключаем:
    # так второй запуск честно видит, что портал уже работает.
    allow_reuse_address = os.name != "nt"

    def __init__(self, address, handler):
        super().__init__(address, handler)
        self.port = self.server_address[1]
        self.origin = "http://{}:{}".format(HOST, self.port)
        self.db = None
        self.quiet = False
        self.csp = {}

    def static_paths(self):
        paths = dict(STATIC_FILES)
        if self.db is not None and self.db.path == MEMORY_DB:
            paths[TEST_PAGE] = (TEST_PAGE[1:], "text/html; charset=utf-8")
        return paths

    def is_local(self, value):
        try:
            parts = urllib.parse.urlsplit(value)
            port = parts.port
        except ValueError:
            return False
        return parts.scheme == "http" and port == self.port and parts.hostname in LOCAL_HOSTS

    def content_security_policy(self, html_name):
        """Скрипты и стили — только из файлов проекта; исключение — inline-скрипты
        служебных страниц автотеста (разрешаются по хэшу)."""
        if html_name not in self.csp:
            policy = ("default-src 'self'; script-src 'self'{inline}; style-src 'self'; "
                      "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
                      "base-uri 'none'; form-action 'self'; frame-ancestors 'self'")
            with open(os.path.join(ROOT, html_name), "rb") as handle:
                html = handle.read()
            inline = ""
            for match in re.finditer(rb"<script(?:\s[^>]*)?>(.*?)</script>", html, re.DOTALL):
                if match.group(1).strip():
                    inline += " 'sha256-" + inline_script_digest(match.group(1)) + "'"
            self.csp[html_name] = policy.replace("{inline}", inline)
        return self.csp[html_name]


class PortalHandler(BaseHTTPRequestHandler):
    server_version = "PayalnikPortal/2.0"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 30

    def do_GET(self):
        self.dispatch("GET")

    def do_POST(self):
        self.dispatch("POST")

    def dispatch(self, method):
        try:
            self.route(method)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True
        except Exception:
            traceback.print_exc()
            try:
                self.send_json({"error": "Внутренняя ошибка сервера."}, 500)
            except OSError:
                self.close_connection = True

    def route(self, method):
        path = urllib.parse.urlsplit(self.path).path

        if method == "GET" and path in self.server.static_paths():
            return self.send_static(path)
        if method == "GET" and path == "/favicon.ico":
            self.send_response(204)
            self.send_header("Cache-Control", "max-age=86400")
            self.end_headers()
            return
        if not path.startswith("/api/"):
            return self.send_json({"error": "Страница не найдена."}, 404)
        if not self.check_origin():
            return self.send_json({"error": "Запрос отклонён."}, 403)

        known_path = False
        for route_method, pattern, name in ROUTES:
            match = pattern.match(path)
            if not match:
                continue
            known_path = True
            if route_method != method:
                continue
            data = self.read_json(method)
            if data is None:
                return
            result = getattr(self, "api_" + name)(data, *match.groups())
            headers = result[2] if len(result) > 2 else ()
            return self.send_json(result[0], result[1], headers)

        if known_path:
            return self.send_json({"error": "Метод не поддерживается."}, 405)
        return self.send_json({"error": "Не найдено."}, 404)

    # --- служебное ---

    def check_origin(self):
        host = self.headers.get("Host", "")
        origin = self.headers.get("Origin")
        return self.server.is_local("http://" + host) and (origin is None or self.server.is_local(origin))

    def read_json(self, method):
        """Возвращает словарь с данными запроса или None, если ответ с ошибкой уже отправлен."""
        if method == "GET":
            return {}
        if not self.headers.get("Content-Type", "").lower().startswith("application/json"):
            self.close_connection = True
            self.send_json({"error": "Ожидается JSON-запрос."}, 415)
            return None
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.close_connection = True
            self.send_json({"error": "Некорректный запрос."}, 400)
            return None
        if length > MAX_BODY:
            self.close_connection = True
            self.send_json({"error": "Слишком большой запрос."}, 413)
            return None
        try:
            data = json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self.send_json({"error": "Некорректный JSON."}, 400)
            return None
        if not isinstance(data, dict):
            self.send_json({"error": "Некорректный запрос."}, 400)
            return None
        return data

    def session_token(self):
        raw = self.headers.get("Cookie", "")
        if not raw:
            return None
        try:
            morsel = http.cookies.SimpleCookie(raw).get(SESSION_COOKIE)
        except http.cookies.CookieError:
            return None
        if morsel is None or not TOKEN_PATTERN.match(morsel.value):
            return None
        return morsel.value

    def current_user(self):
        token = self.session_token()
        if token is None:
            return None
        return self.server.db.user_for_token(token)

    def send_security_headers(self, html_name=None):
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if html_name is not None:
            self.send_header("Content-Security-Policy", self.server.content_security_policy(html_name))

    def send_static(self, path):
        name, content_type = self.server.static_paths()[path]
        try:
            with open(os.path.join(ROOT, name), "rb") as handle:
                body = handle.read()
        except OSError:
            return self.send_json({"error": "Файл не найден."}, 404)
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_security_headers(name if name.endswith(".html") else None)
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, payload, status=200, headers=()):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_security_headers()
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def log_request(self, code="-", size="-"):
        if self.server.quiet:
            return
        path = urllib.parse.urlsplit(self.path).path
        print("[{}] {} {} -> {}".format(time.strftime("%H:%M:%S"), self.command, path, code), flush=True)

    def log_error(self, format, *args):
        pass

    # --- API ---

    def api_register(self, data):
        login = data.get("login")
        password = data.get("password")
        problem = login_problem(login) or password_problem(password)
        if problem:
            return {"error": problem}, 400
        try:
            user = self.server.db.create_user(login.strip(), password, ROLE_USER)
        except sqlite3.IntegrityError:
            return {"error": "Такой логин уже занят."}, 400
        token = self.server.db.create_session(user["id"])
        return {"user": public_user(user)}, 200, [("Set-Cookie", session_cookie(token))]

    def api_login(self, data):
        login = data.get("login")
        password = data.get("password")
        if not isinstance(login, str) or not isinstance(password, str):
            return {"error": "Некорректный запрос."}, 400
        key = login.strip().lower()
        if LOGIN_LOCKOUT.is_blocked(key):
            return {"error": "Слишком много попыток. Подождите 30 секунд и повторите вход."}, 429
        user = self.server.db.user_by_login(login.strip())
        stored_hash = user["password_hash"] if user else DUMMY_HASH
        if user is None or not verify_password(password, stored_hash):
            LOGIN_LOCKOUT.record_failure(key)
            return {"error": "Неверный логин или пароль."}, 401
        LOGIN_LOCKOUT.reset(key)
        token = self.server.db.create_session(user["id"])
        return {"user": public_user(user)}, 200, [("Set-Cookie", session_cookie(token))]

    def api_logout(self, data):
        token = self.session_token()
        if token is not None:
            self.server.db.drop_session(token)
        return {"ok": True}, 200, [("Set-Cookie", cleared_cookie())]

    def api_me(self, data):
        user = self.current_user()
        if user is None:
            return {"error": "Нужно войти."}, 401
        return {"user": public_user(user)}, 200

    def api_password(self, data):
        user = self.current_user()
        if user is None:
            return {"error": "Нужно войти."}, 401
        old_password = data.get("oldPassword")
        new_password = data.get("newPassword")
        if not isinstance(old_password, str) or not isinstance(new_password, str):
            return {"error": "Некорректный запрос."}, 400
        if not verify_password(old_password, user["password_hash"]):
            return {"error": "Неверный текущий пароль."}, 401
        problem = password_problem(new_password)
        if problem is None and new_password == old_password:
            problem = "Новый пароль совпадает с текущим."
        if problem:
            return {"error": problem}, 400
        self.server.db.set_password(user["id"], new_password)
        self.server.db.drop_other_sessions(user["id"], self.session_token())
        return {"ok": True}, 200

    def api_requests_list(self, data):
        user = self.current_user()
        if user is None:
            return {"error": "Нужно войти."}, 401
        is_operator = user["role"] == ROLE_OPERATOR
        rows = self.server.db.list_requests(None if is_operator else user["id"])
        return {"requests": [request_dict(row, is_operator) for row in rows]}, 200

    def api_requests_create(self, data):
        user = self.current_user()
        if user is None:
            return {"error": "Нужно войти."}, 401
        if user["role"] == ROLE_OPERATOR:
            return {"error": "Оператор не создаёт заявки."}, 403
        service = data.get("service")
        contact = data.get("contact")
        if not isinstance(service, str) or service not in SERVICES:
            return {"error": "Такой услуги нет."}, 400
        if not isinstance(contact, str):
            return {"error": "Некорректный запрос."}, 400
        contact = clean_contact(contact)
        if contact == "":
            return {"error": "Введите контакт."}, 400
        if len(contact) > MAX_CONTACT:
            return {"error": "Контакт — не больше " + str(MAX_CONTACT) + " символов."}, 400
        row = self.server.db.create_request(user["id"], service, contact)
        return {"request": request_dict(row, False)}, 201

    def api_request_status(self, data, request_id):
        user = self.current_user()
        if user is None:
            return {"error": "Нужно войти."}, 401
        if user["role"] != ROLE_OPERATOR:
            return {"error": "Менять статус заявки может только оператор."}, 403
        status = data.get("status")
        if not isinstance(status, str) or status not in OPERATOR_STATUSES:
            return {"error": "Статус — один из вариантов: " + ", ".join(OPERATOR_STATUSES) + "."}, 400
        row = self.server.db.set_status(int(request_id), status)
        if row is None:
            return {"error": "Заявка не найдена."}, 404
        return {"request": request_dict(row, True)}, 200


# --- автопроверка ---

class NoRaise(urllib.request.HTTPErrorProcessor):
    def http_response(self, request, response):
        return response

    https_response = http_response


class Client:
    """Учебный клиент автопроверки. Сессию держит только в памяти и не выводит."""

    def __init__(self, base):
        self.base = base
        self.cookie = None
        self.opener = urllib.request.build_opener(NoRaise())

    def call(self, method, path, body=None, raw=None, headers=None, cookie=None):
        data = raw
        sent_headers = {"Accept": "application/json"}
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            sent_headers["Content-Type"] = "application/json"
        if headers:
            sent_headers.update(headers)
        token = self.cookie if cookie is None else cookie
        if token:
            sent_headers["Cookie"] = token
        request = urllib.request.Request(
            self.base + path, data=data if method != "GET" else None, method=method, headers=sent_headers)
        with self.opener.open(request, timeout=15) as response:
            text = response.read().decode("utf-8", "replace")
            set_cookie = response.headers.get("Set-Cookie")
            if set_cookie:
                self.cookie = None if "Max-Age=0" in set_cookie else set_cookie.split(";", 1)[0]
            if "json" in response.headers.get("Content-Type", ""):
                payload = json.loads(text) if text else None
            else:
                payload = {"_raw": text}
            return response.status, payload, response.headers


def run_selftest():
    print("Автопроверка сервера «Паяльник» — база только в памяти")
    db = Database(MEMORY_DB)
    operator_password = secrets.token_urlsafe(16)
    db.ensure_operator(operator_password)
    server = PortalServer((HOST, 0), PortalHandler)
    server.db = db
    server.quiet = True
    threading.Thread(target=server.serve_forever, daemon=True).start()

    results = []

    def expect(name, ok, info=""):
        results.append(bool(ok))
        line = ("PASS" if ok else "FAIL") + " | " + name
        if info != "" and not ok:
            line += " | " + str(info)
        print(line, flush=True)

    def find(payload, request_id):
        return next((item for item in payload["requests"] if item["id"] == request_id), None)

    anon = Client(server.origin)
    ivan = Client(server.origin)
    maria = Client(server.origin)
    operator = Client(server.origin)
    other = Client(server.origin)

    status, payload, headers = anon.call("GET", "/")
    expect("static: index.html отдаётся", status == 200 and "text/html" in headers.get("Content-Type", ""), status)
    status, payload, headers = anon.call("GET", "/script.js")
    expect("static: script.js отдаётся", status == 200 and "javascript" in headers.get("Content-Type", ""), status)
    status, payload, headers = anon.call("GET", "/styles.css")
    expect("static: styles.css отдаётся", status == 200, status)
    status, payload, headers = anon.call("GET", "/__selftest.html")
    with open(os.path.join(ROOT, "__selftest.html"), "rb") as handle:
        test_script = re.search(rb"<script(?:\s[^>]*)?>(.*?)</script>", handle.read(), re.DOTALL).group(1)
    lf_script = test_script.replace(b"\r\n", b"\n")
    expect("static: __selftest.html отдаётся, inline-скрипт разрешён по хэшу (и с концами строк CRLF)",
           status == 200
           and "'sha256-" + inline_script_digest(test_script) + "'" in headers.get("Content-Security-Policy", "")
           and inline_script_digest(lf_script.replace(b"\n", b"\r\n")) == inline_script_digest(lf_script),
           status)
    status, payload, headers = anon.call("GET", "/index.html")
    expect("static: CSP index.html не разрешает inline-скрипты",
           status == 200 and "sha256-" not in headers.get("Content-Security-Policy", ""), headers.get("Content-Security-Policy"))
    for path in ("/server.py", "/API.txt", "/README.md", "/data/portal.db", "/data/"):
        status, payload, headers = anon.call("GET", path)
        expect("static: " + path + " не отдаётся", status == 404, status)

    status, payload, headers = anon.call("GET", "/api/me")
    expect("anon: /api/me -> 401", status == 401, status)
    status, payload, headers = anon.call("GET", "/api/requests")
    expect("anon: список заявок -> 401", status == 401, status)
    status, payload, headers = anon.call("POST", "/api/requests", {"service": "diagnostics", "contact": "a@example.ru"})
    expect("anon: создать заявку -> 401", status == 401, status)
    status, payload, headers = anon.call("POST", "/api/requests/1/status", {"status": "Принята"})
    expect("anon: сменить статус -> 401", status == 401, status)
    status, payload, headers = anon.call("POST", "/api/password", {"oldPassword": "a", "newPassword": "b"})
    expect("anon: сменить пароль -> 401", status == 401, status)

    status, payload, headers = ivan.call("POST", "/api/register", {"login": "ivan", "password": "secret-123"})
    expect("register: ivan -> 200, роль клиент, сеанс установлен",
           status == 200 and payload.get("user", {}).get("role") == ROLE_USER and ivan.cookie is not None, status)
    status, payload, headers = ivan.call("GET", "/api/me")
    expect("session: /api/me после регистрации -> ivan",
           status == 200 and payload["user"]["login"] == "ivan", payload)

    for name, body in (
            ("повтор логина без учёта регистра", {"login": "IVAN", "password": "secret-123"}),
            ("логин operator", {"login": "operator", "password": "secret-123"}),
            ("короткий логин", {"login": "ab", "password": "secret-123"}),
            ("недопустимые символы в логине", {"login": "bad login!", "password": "secret-123"}),
            ("короткий пароль", {"login": "ann", "password": "123"}),
            ("пароль не строка", {"login": "ann", "password": 123456})):
        status, payload, headers = anon.call("POST", "/api/register", body)
        expect("register: " + name + " -> 400", status == 400, status)
    status, payload, headers = anon.call("POST", "/api/login", {"login": "ann", "password": "123456"})
    expect("register: отклонённые пользователи не созданы", status == 401, status)

    status, payload, headers = maria.call("POST", "/api/login", {"login": "ivan", "password": "wrong-pass"})
    expect("login: неверный пароль -> 401, сеанса нет", status == 401 and maria.cookie is None, status)
    status, payload, headers = maria.call("POST", "/api/login", {"login": "ghost", "password": "whatever-1"})
    expect("login: нет такого логина -> 401", status == 401, status)
    status, payload, headers = maria.call("POST", "/api/register", {"login": "maria", "password": "secret-456"})
    expect("register: maria -> 200", status == 200, status)
    status, payload, headers = maria.call("POST", "/api/login", {"login": "Maria", "password": "secret-456"})
    expect("login: верный пароль -> 200, имя из базы", status == 200 and payload["user"]["login"] == "maria", payload)

    status, payload, headers = ivan.call(
        "POST", "/api/requests", {"service": "diagnostics", "contact": "  ivan@example.ru  ", "price": 1})
    expect("request: создаётся со статусом «Новая», цена из справочника 900, контакт обрезан",
           status == 201 and payload["request"]["status"] == STATUS_NEW
           and payload["request"]["price"] == 900 and payload["request"]["contact"] == "ivan@example.ru",
           (status, payload))
    first_id = payload["request"]["id"] if status == 201 else 0
    for name, body in (
            ("нет такой услуги", {"service": "no-such-service", "contact": "a"}),
            ("пустой контакт", {"service": "diagnostics", "contact": "   "}),
            ("контакт из невидимых символов", {"service": "diagnostics", "contact": "\u200b"}),
            ("слишком длинный контакт", {"service": "diagnostics", "contact": "x" * 201})):
        status, payload, headers = ivan.call("POST", "/api/requests", body)
        expect("request: " + name + " -> 400", status == 400, status)
    status, payload, headers = ivan.call("POST", "/api/requests", {"service": "laptop-cleanup", "contact": "+7 900 111-22-33"})
    expect("request: вторая заявка ivan -> 201", status == 201, status)

    status, payload, headers = ivan.call("GET", "/api/requests")
    expect("isolation: ivan видит ровно свои 2 заявки без чужих полей",
           status == 200 and len(payload["requests"]) == 2 and all("login" not in item for item in payload["requests"]),
           payload)
    status, payload, headers = maria.call("GET", "/api/requests")
    expect("isolation: maria не видит заявки ivan", status == 200 and payload["requests"] == [], payload)
    status, payload, headers = maria.call("POST", "/api/requests", {"service": "software-reinstall", "contact": "maria@example.ru"})
    expect("request: заявка maria -> 201", status == 201, status)
    status, payload, headers = maria.call("GET", "/api/requests")
    expect("isolation: maria видит только свою 1 заявку",
           status == 200 and len(payload["requests"]) == 1
           and payload["requests"][0]["contact"] == "maria@example.ru", payload)

    status, payload, headers = maria.call("POST", "/api/requests/%d/status" % first_id, {"status": "Принята"})
    expect("status: клиент не меняет статус -> 403", status == 403, status)
    status, payload, headers = ivan.call("POST", "/api/requests/%d/status" % first_id, {"status": "Принята"})
    expect("status: владелец заявки не меняет статус -> 403", status == 403, status)
    status, payload, headers = ivan.call("GET", "/api/requests")
    expect("status: заявка ivan осталась «Новая»", find(payload, first_id)["status"] == STATUS_NEW, find(payload, first_id))

    status, payload, headers = operator.call("POST", "/api/login", {"login": "operator", "password": operator_password})
    expect("operator: вход -> 200, роль оператор",
           status == 200 and payload["user"]["role"] == ROLE_OPERATOR, status)
    status, payload, headers = operator.call("GET", "/api/requests")
    expect("operator: видит все 3 заявки с логинами клиентов",
           status == 200 and len(payload["requests"]) == 3 and all("login" in item for item in payload["requests"]),
           payload)
    status, payload, headers = operator.call("POST", "/api/requests", {"service": "diagnostics", "contact": "op@example.ru"})
    expect("operator: не создаёт заявки -> 403", status == 403, status)
    for new_status in OPERATOR_STATUSES:
        status, payload, headers = operator.call("POST", "/api/requests/%d/status" % first_id, {"status": new_status})
        expect("operator: статус «%s» -> 200" % new_status,
               status == 200 and payload["request"]["status"] == new_status, status)
    status, payload, headers = ivan.call("GET", "/api/requests")
    expect("status: клиент видит новый статус «Выполнена»", find(payload, first_id)["status"] == "Выполнена", find(payload, first_id))
    for name, new_status in (("«Новая» вне вариантов оператора", STATUS_NEW), ("неизвестный статус", "Отменена"), ("статус не строка", 5)):
        status, payload, headers = operator.call("POST", "/api/requests/%d/status" % first_id, {"status": new_status})
        expect("operator: " + name + " -> 400", status == 400, status)
    status, payload, headers = operator.call("POST", "/api/requests/999999/status", {"status": "Принята"})
    expect("operator: нет такой заявки -> 404", status == 404, status)

    status, payload, headers = ivan.call("POST", "/api/password", {"oldPassword": "wrong-pass", "newPassword": "newpass-9"})
    expect("password: неверный текущий -> 401", status == 401, status)
    status, payload, headers = ivan.call("POST", "/api/password", {"oldPassword": "secret-123", "newPassword": "123"})
    expect("password: короткий новый -> 400", status == 400, status)
    status, payload, headers = ivan.call("POST", "/api/password", {"oldPassword": "secret-123", "newPassword": "secret-123"})
    expect("password: совпадает с текущим -> 400", status == 400, status)
    status, payload, headers = ivan.call("POST", "/api/password", {"oldPassword": "secret-123", "newPassword": "newpass-9"})
    expect("password: смена -> 200", status == 200, status)
    status, payload, headers = other.call("POST", "/api/login", {"login": "ivan", "password": "secret-123"})
    expect("password: старый пароль больше не работает -> 401", status == 401, status)
    status, payload, headers = other.call("POST", "/api/login", {"login": "ivan", "password": "newpass-9"})
    expect("password: новый пароль работает -> 200", status == 200, status)
    status, payload, headers = ivan.call("GET", "/api/me")
    expect("password: текущий сеанс продолжается", status == 200, status)

    for attempt in range(5):
        other.call("POST", "/api/login", {"login": "ivan", "password": "guess-%d" % attempt})
    status, payload, headers = other.call("POST", "/api/login", {"login": "ivan", "password": "newpass-9"})
    expect("lockout: после 5 ошибок даже верный пароль -> 429", status == 429, status)

    old_session = ivan.cookie
    status, payload, headers = ivan.call("POST", "/api/logout", {})
    expect("logout -> 200", status == 200, status)
    status, payload, headers = ivan.call("GET", "/api/me", cookie=old_session)
    expect("logout: сеанс аннулирован -> 401", status == 401, status)
    status, payload, headers = anon.call("POST", "/api/logout", {})
    expect("logout: без входа тоже -> 200", status == 200, status)

    status, payload, headers = anon.call(
        "POST", "/api/login", raw=b"login=ivan&password=x", headers={"Content-Type": "application/x-www-form-urlencoded"})
    expect("hardening: не-JSON -> 415", status == 415, status)
    status, payload, headers = anon.call("POST", "/api/login", {"login": "a" * 9000, "password": "x"})
    expect("hardening: слишком большой запрос -> 413", status == 413, status)
    status, payload, headers = anon.call("POST", "/api/login", {"login": "ivan", "password": "x"}, headers={"Origin": "http://evil.example"})
    expect("hardening: чужой Origin -> 403", status == 403, status)
    status, payload, headers = anon.call("GET", "/api/me", headers={"Host": "evil.example"})
    expect("hardening: чужой Host -> 403", status == 403, status)
    status, payload, headers = anon.call("GET", "/api/nothing")
    expect("hardening: неизвестный адрес API -> 404", status == 404, status)
    status, payload, headers = anon.call("GET", "/api/login")
    expect("hardening: неверный метод -> 405", status == 405, status)

    expect("operator: при повторном запуске пароль не меняется",
           db.ensure_operator("another-pass-1") is False
           and verify_password(operator_password, db.user_by_login(OPERATOR_LOGIN)["password_hash"]))

    server.shutdown()
    server.server_close()
    passed = sum(results)
    print("Итог: {}/{} PASS".format(passed, len(results)))
    return 0 if passed == len(results) else 1


# --- запуск ---

def setup_streams():
    # В настоящем окне консоли Python сам выводит кириллицу; в канал между процессами — UTF-8.
    for stream in (sys.stdout, sys.stderr):
        if stream is not None and not stream.isatty():
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (AttributeError, ValueError):
                pass


def set_console_title(text):
    if os.name != "nt":
        return
    try:
        import ctypes
        ctypes.windll.kernel32.SetConsoleTitleW(text)
    except Exception:
        pass


def console_attached():
    """True, только если ввод и вывод идут в настоящее окно консоли.
    В Windows isatty() ошибочно отвечает «да» для пустого устройства (NUL),
    поэтому там дополнительно спрашиваем у системы, консоль ли это."""
    if os.name != "nt":
        return sys.stdin is not None and sys.stdin.isatty()
    try:
        import ctypes
        import msvcrt
        kernel32 = ctypes.windll.kernel32
        for stream in (sys.stdin, sys.stdout):
            mode = ctypes.c_uint()
            handle = msvcrt.get_osfhandle(stream.fileno())
            if not kernel32.GetConsoleMode(ctypes.c_void_p(handle), ctypes.byref(mode)):
                return False
    except (OSError, ValueError, AttributeError, ImportError):
        return False
    return True


def read_secret(prompt):
    """Спрашивает пароль, не показывая символы. Без консоли (автопроверки) читает строку."""
    if console_attached():
        return getpass.getpass(prompt)
    sys.stdout.write(prompt + " ")
    sys.stdout.flush()
    line = sys.stdin.readline()
    if line == "":
        raise EOFError
    return line.rstrip("\r\n")


def read_new_password(label):
    while True:
        first = read_secret(label + " (символы не показываются): ")
        if len(first) < MIN_PASSWORD:
            print("Пароль — не меньше " + str(MIN_PASSWORD) + " символов. Попробуйте ещё раз.")
            continue
        second = read_secret("Повторите пароль: ")
        if first != second:
            print("Пароли не совпадают. Попробуйте ещё раз.")
            continue
        return first


def wait_before_close():
    if console_attached():
        try:
            input("\nНажмите Enter, чтобы закрыть окно…")
        except EOFError:
            pass


def parse_args():
    parser = argparse.ArgumentParser(description="Сервер учебного клиентского портала «Паяльник»")
    parser.add_argument("--host", default=HOST, help="адрес для подключений (по умолчанию 127.0.0.1; в Docker — 0.0.0.0)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="порт (по умолчанию 8000)")
    parser.add_argument("--db", default=DEFAULT_DB, help="путь к базе SQLite или :memory:")
    parser.add_argument("--no-browser", action="store_true", help="не открывать браузер")
    parser.add_argument("--selftest", action="store_true", help="автопроверка сервера")
    parser.add_argument("--reset-operator-password", action="store_true", help="задать оператору новый пароль")
    return parser.parse_args()


def reset_operator_password(db):
    if db.path == MEMORY_DB:
        print("--reset-operator-password работает только с базой в файле.")
        return 2
    print("Новый пароль для оператора (логин operator).")
    password = read_new_password("Пароль оператора")
    if db.ensure_operator(password):
        print("Оператора ещё не было: он создан с этим паролем.")
    else:
        operator = db.user_by_login(OPERATOR_LOGIN)
        db.set_password(operator["id"], password)
        db.drop_user_sessions(operator["id"])
    print("Пароль оператора изменён.")
    return 0


def run(args):
    db = Database(args.db)
    if args.reset_operator_password:
        return reset_operator_password(db)

    try:
        server = PortalServer((args.host, args.port), PortalHandler)
    except OSError:
        print("Порт {} занят. Возможно, портал уже запущен — откройте его в браузере.".format(args.port))
        print("Если нет — закройте программу, которая занимает этот порт, и запустите снова.")
        wait_before_close()
        return 1

    server.db = db
    if db.user_by_login(OPERATOR_LOGIN) is None:
        print("Это первый запуск сервера.")
        print("Придумайте пароль оператора (логин operator). Он сохранится в базе;")
        print("поменять его можно будет в личном кабинете оператора.")
        # Без консоли (контейнер Docker) пароль можно передать переменной окружения.
        preset = os.environ.get(OPERATOR_PASSWORD_ENV, "")
        if MIN_PASSWORD <= len(preset) <= MAX_PASSWORD:
            print("Пароль оператора взят из переменной окружения " + OPERATOR_PASSWORD_ENV + ".")
            db.ensure_operator(preset)
        else:
            db.ensure_operator(read_new_password("Пароль оператора"))
        operator_note = "пароль задан сейчас, при первом запуске"
    else:
        operator_note = "пароль задан при первом запуске и хранится в базе"

    url = server.origin
    set_console_title("Мастерская «Паяльник» — портал запущен")
    print("")
    print("Мастерская «Паяльник» — сервер клиентского портала запущен")
    print("  Адрес:       " + url)
    print("  База данных: " + (db.path if db.path == MEMORY_DB else os.path.relpath(db.path, ROOT)))
    print("  Оператор:    логин operator (" + operator_note + ")")
    print("  Остановка:   закройте это окно или нажмите Ctrl+C")
    if db.path == MEMORY_DB:
        print("  ВНИМАНИЕ: база в памяти — после остановки все данные исчезнут.")
    print("")
    if not args.no_browser:
        webbrowser.open(url)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    print("Сервер остановлен.")
    return 0


def main():
    setup_streams()
    args = parse_args()
    if args.selftest:
        return run_selftest()
    try:
        return run(args)
    except EOFError:
        print("\nПароль не введён — запуск отменён.")
        if not console_attached():
            print("Без консоли задайте пароль оператора переменной окружения " + OPERATOR_PASSWORD_ENV
                  + " (не меньше " + str(MIN_PASSWORD) + " символов) и запустите снова.")
        wait_before_close()
        return 2
    except KeyboardInterrupt:
        print("\nСервер остановлен.")
        return 0
    except Exception as error:
        traceback.print_exc()
        print("Ошибка запуска: {}".format(error))
        wait_before_close()
        return 1


if __name__ == "__main__":
    sys.exit(main())