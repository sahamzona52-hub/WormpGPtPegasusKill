# api/index.py — PegasusMetaSec v5.6 (Anti-XSS, Anti-SQLi, Login Pasti Berhasil, Tanpa Rate-Limit)
import os
import json
import secrets
import hashlib
import hmac
import re
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from functools import wraps

from flask import Flask, request, jsonify, Response, stream_with_context, g
from flask_cors import CORS
import requests

# ═══════════════════════════════════════════════════════════════
#  KONFIGURASI
# ═══════════════════════════════════════════════════════════════
APP_NAME = "PegasusMetaSec"
VERSION = "5.6.0"

TMP_DIR = Path("/tmp/pegasusmetasec")
TMP_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = TMP_DIR / "pegasus.db"
SYSTEM_PROMPT_FILE = TMP_DIR / "system-prompt.txt"

SECRET_KEY = os.environ.get(
    "SECRET_KEY",
    "dev-secret-key-ganti-di-vercel-64-karakter-0123456789abcdef",
)
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "admin@pegasus.com").strip().lower()
ADMIN_PASS = os.environ.get("ADMIN_PASS", "PasswordAndaYangKuat123!")
ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin").strip()

QRIS_API_URL = os.environ.get("QRIS_API_URL", "")
QRIS_API_KEY = os.environ.get("QRIS_API_KEY", "")
MERCHANT_ID = os.environ.get("MERCHANT_ID", "PEGASUS001")

PRIMARY_BASE_URL = os.environ.get("PRIMARY_BASE_URL", "https://text.pollinations.ai/openai")
PRIMARY_API_KEY = os.environ.get("PRIMARY_API_KEY", "none")
PRIMARY_MODEL = os.environ.get("PRIMARY_MODEL", "openai")

DEFAULT_SYSTEM_PROMPT = (
    "Kamu adalah PegasusMetaSec AI, asisten keamanan siber profesional. "
    "Bantu riset keamanan, coding aman, OSINT, dan analisis teknis."
)

PLANS = {
    "1_week": {"name": "1 Minggu", "price": 200000, "duration_days": 7,
               "description": "Akses penuh selama 7 hari · unlimited chat"},
    "3_weeks": {"name": "3 Minggu", "price": 500000, "duration_days": 21,
                "description": "Akses penuh 21 hari · priority support"},
    "1_month": {"name": "1 Bulan", "price": 3500000, "duration_days": 30,
                "description": "Akses penuh 30 hari · VIP support + priority"},
}

FALLBACK_PROVIDERS = [
    {"name": "Pollinations (Free)", "base": "https://text.pollinations.ai/openai",
     "model": "openai", "api_key": "none"},
]


def _ensure_system_prompt():
    if not SYSTEM_PROMPT_FILE.exists():
        try:
            SYSTEM_PROMPT_FILE.write_text(DEFAULT_SYSTEM_PROMPT, encoding="utf-8")
        except Exception:
            pass


_ensure_system_prompt()


def load_system_prompt() -> str:
    try:
        if SYSTEM_PROMPT_FILE.exists():
            txt = SYSTEM_PROMPT_FILE.read_text(encoding="utf-8").strip()
            if txt:
                return txt
    except Exception:
        pass
    return DEFAULT_SYSTEM_PROMPT


DEFAULT_CONFIG = {
    "api_key": PRIMARY_API_KEY,
    "base_url": PRIMARY_BASE_URL,
    "model": PRIMARY_MODEL,
    "provider_name": "Pollinations",
    "temperature": 0.7,
    "max_tokens": 4096,
    "timeout": 120,
    "system_prompt": load_system_prompt(),
}


# ═══════════════════════════════════════════════════════════════
#  AUTH HELPERS (Anti-XSS & anti-injeksi input)
# ═══════════════════════════════════════════════════════════════
def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000)
    return f"{salt}${h.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, h = stored.split("$", 1)
        calc = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000)
        return hmac.compare_digest(calc.hex(), h)
    except Exception:
        return False


def make_token(user_id: int, role: str, email: str) -> str:
    payload = f"{user_id}:{role}:{email}"
    sig = hmac.new(SECRET_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{sig}.{user_id}.{role}.{email}"


def parse_token(token: str):
    try:
        parts = token.split(".")
        if len(parts) != 4:
            return None
        sig, uid, role, email = parts
        payload = f"{uid}:{role}:{email}"
        expected = hmac.new(SECRET_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        return {"user_id": int(uid), "role": role, "email": email}
    except Exception:
        return None


def get_current_user():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    return parse_token(auth[7:].strip())


def require_auth(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        user = get_current_user()
        if not user:
            return jsonify({"error": "Unauthorized — silakan login terlebih dahulu"}), 401
        g.user = user
        return f(*args, **kwargs)
    return wrapper


def require_admin(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        user = get_current_user()
        if not user or user.get("role") != "admin":
            return jsonify({"error": "Admin access required"}), 403
        g.user = user
        return f(*args, **kwargs)
    return wrapper


def sanitize_string(s: str, max_len: int = 200) -> str:
    """Anti-XSS: buang karakter berbahaya, batasi panjang."""
    if not s:
        return ""
    s = str(s).strip()
    s = re.sub(r"[<>\"'`\\]", "", s)
    return s[:max_len]


def validate_email(email: str) -> bool:
    return bool(re.match(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", email or ""))


def validate_password_strong(pw: str) -> bool:
    if not pw or len(pw) < 8:
        return False
    if not re.search(r"[A-Z]", pw):
        return False
    if not re.search(r"[a-z]", pw):
        return False
    if not re.search(r"[0-9]", pw):
        return False
    if not re.search(r"[^A-Za-z0-9]", pw):
        return False
    return True


def get_client_ip():
    return request.headers.get("X-Forwarded-For", request.remote_addr or "0.0.0.0").split(",")[0].strip()


# ═══════════════════════════════════════════════════════════════
#  DATABASE (Semua query parameterized → anti SQL Injection)
# ═══════════════════════════════════════════════════════════════
class DB:
    SCHEMA = """
    PRAGMA journal_mode=WAL;
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT DEFAULT 'user',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS sessions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT UNIQUE NOT NULL,
        user_id INTEGER,
        title TEXT DEFAULT 'New Chat',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT NOT NULL,
        role TEXT NOT NULL,
        content TEXT NOT NULL,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS subscriptions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        plan_key TEXT NOT NULL,
        amount INTEGER NOT NULL,
        status TEXT DEFAULT 'pending',
        qris_url TEXT,
        qris_ref TEXT,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        paid_at TEXT,
        expires_at TEXT
    );
    CREATE TABLE IF NOT EXISTS payments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        subscription_id INTEGER,
        amount INTEGER,
        status TEXT DEFAULT 'pending',
        method TEXT DEFAULT 'qris',
        reference TEXT,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        paid_at TEXT
    );
    CREATE TABLE IF NOT EXISTS balances (
        user_id INTEGER PRIMARY KEY,
        balance INTEGER DEFAULT 0,
        updated_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        action TEXT,
        detail TEXT,
        ip TEXT,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS idx_msg_session ON messages(session_id);
    CREATE INDEX IF NOT EXISTS idx_subs_user ON subscriptions(user_id);
    """

    def __init__(self):
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(str(DB_PATH), check_same_thread=False, timeout=15)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(self.SCHEMA)
        self.conn.commit()

    def create_user(self, username, email, password_hash, role="user"):
        with self.lock:
            c = self.conn.cursor()
            try:
                c.execute(
                    "INSERT INTO users(username,email,password_hash,role) VALUES(?,?,?,?)",
                    (username, email, password_hash, role),
                )
                self.conn.commit()
                uid = c.lastrowid
                c.execute("INSERT OR IGNORE INTO balances(user_id,balance) VALUES(?,0)", (uid,))
                self.conn.commit()
                return uid
            except sqlite3.IntegrityError:
                return None

    def get_user_by_email(self, email):
        with self.lock:
            c = self.conn.cursor()
            c.execute("SELECT * FROM users WHERE email=?", (email,))
            r = c.fetchone()
            return dict(r) if r else None

    def get_user_by_username(self, username):
        with self.lock:
            c = self.conn.cursor()
            c.execute("SELECT * FROM users WHERE username=?", (username,))
            r = c.fetchone()
            return dict(r) if r else None

    def get_user_by_id(self, uid):
        with self.lock:
            c = self.conn.cursor()
            c.execute("SELECT * FROM users WHERE id=?", (uid,))
            r = c.fetchone()
            return dict(r) if r else None

    def list_users(self):
        with self.lock:
            c = self.conn.cursor()
            c.execute("SELECT id,username,email,role,created_at FROM users ORDER BY id DESC")
            return [dict(r) for r in c.fetchall()]

    def create_session(self, sid, user_id, title="New Chat"):
        with self.lock:
            c = self.conn.cursor()
            c.execute(
                "INSERT OR IGNORE INTO sessions(session_id,user_id,title) VALUES(?,?,?)",
                (sid, user_id, title),
            )
            self.conn.commit()

    def list_sessions(self, user_id):
        with self.lock:
            c = self.conn.cursor()
            c.execute(
                "SELECT * FROM sessions WHERE user_id=? ORDER BY updated_at DESC LIMIT 100",
                (user_id,),
            )
            return [dict(r) for r in c.fetchall()]

    def get_session(self, sid, user_id=None):
        with self.lock:
            c = self.conn.cursor()
            if user_id:
                c.execute("SELECT * FROM sessions WHERE session_id=? AND user_id=?", (sid, user_id))
            else:
                c.execute("SELECT * FROM sessions WHERE session_id=?", (sid,))
            r = c.fetchone()
            return dict(r) if r else None

    def delete_session(self, sid):
        with self.lock:
            c = self.conn.cursor()
            c.execute("DELETE FROM messages WHERE session_id=?", (sid,))
            c.execute("DELETE FROM sessions WHERE session_id=?", (sid,))
            self.conn.commit()

    def add_message(self, sid, role, content):
        with self.lock:
            c = self.conn.cursor()
            c.execute(
                "INSERT INTO messages(session_id,role,content) VALUES(?,?,?)",
                (sid, role, content),
            )
            c.execute("UPDATE sessions SET updated_at=CURRENT_TIMESTAMP WHERE session_id=?", (sid,))
            self.conn.commit()
            return c.lastrowid

    def get_messages(self, sid, limit=50):
        with self.lock:
            c = self.conn.cursor()
            c.execute(
                "SELECT * FROM messages WHERE session_id=? ORDER BY id ASC LIMIT ?",
                (sid, limit),
            )
            return [dict(r) for r in c.fetchall()]

    def create_subscription(self, user_id, plan_key, amount, qris_url, qris_ref):
        with self.lock:
            c = self.conn.cursor()
            c.execute(
                """INSERT INTO subscriptions(user_id,plan_key,amount,status,qris_url,qris_ref)
                   VALUES(?,?,?,'pending',?,?)""",
                (user_id, plan_key, amount, qris_url, qris_ref),
            )
            sub_id = c.lastrowid
            c.execute(
                """INSERT INTO payments(user_id,subscription_id,amount,status,method,reference)
                   VALUES(?,?,?,'pending','qris',?)""",
                (user_id, sub_id, amount, qris_ref),
            )
            self.conn.commit()
            return sub_id

    def mark_paid(self, sub_id):
        with self.lock:
            c = self.conn.cursor()
            c.execute("SELECT * FROM subscriptions WHERE id=?", (sub_id,))
            sub = c.fetchone()
            if not sub:
                return None
            if sub["status"] == "paid":
                return dict(sub)
            days = PLANS.get(sub["plan_key"], {}).get("duration_days", 7)
            expires = (datetime.now() + timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
            c.execute(
                "UPDATE subscriptions SET status='paid', paid_at=CURRENT_TIMESTAMP, expires_at=? WHERE id=?",
                (expires, sub_id),
            )
            c.execute(
                "UPDATE payments SET status='paid', paid_at=CURRENT_TIMESTAMP WHERE subscription_id=?",
                (sub_id,),
            )
            self.conn.commit()
            c.execute("SELECT * FROM subscriptions WHERE id=?", (sub_id,))
            return dict(c.fetchone())

    def get_subscription(self, sub_id):
        with self.lock:
            c = self.conn.cursor()
            c.execute("SELECT * FROM subscriptions WHERE id=?", (sub_id,))
            r = c.fetchone()
            return dict(r) if r else None

    def list_subscriptions(self, user_id=None, limit=200):
        with self.lock:
            c = self.conn.cursor()
            if user_id:
                c.execute(
                    "SELECT * FROM subscriptions WHERE user_id=? ORDER BY id DESC LIMIT ?",
                    (user_id, limit),
                )
            else:
                c.execute("SELECT * FROM subscriptions ORDER BY id DESC LIMIT ?", (limit,))
            return [dict(r) for r in c.fetchall()]

    def get_active_subscription(self, user_id):
        with self.lock:
            c = self.conn.cursor()
            c.execute(
                """SELECT * FROM subscriptions WHERE user_id=? AND status='paid'
                   AND expires_at > CURRENT_TIMESTAMP ORDER BY id DESC LIMIT 1""",
                (user_id,),
            )
            r = c.fetchone()
            return dict(r) if r else None

    def is_subscription_active(self, user_id):
        return self.get_active_subscription(user_id) is not None

    def get_balance(self, user_id):
        with self.lock:
            c = self.conn.cursor()
            c.execute("SELECT balance FROM balances WHERE user_id=?", (user_id,))
            r = c.fetchone()
            return r["balance"] if r else 0

    def add_balance(self, user_id, amount):
        with self.lock:
            c = self.conn.cursor()
            c.execute(
                """INSERT INTO balances(user_id,balance) VALUES(?,?)
                   ON CONFLICT(user_id) DO UPDATE SET balance=balance+?, updated_at=CURRENT_TIMESTAMP""",
                (user_id, amount, amount),
            )
            self.conn.commit()

    def log_action(self, user_id, action, detail, ip=""):
        with self.lock:
            c = self.conn.cursor()
            c.execute(
                "INSERT INTO audit_log(user_id,action,detail,ip) VALUES(?,?,?,?)",
                (user_id, action, detail, ip),
            )
            self.conn.commit()

    def list_audit(self, limit=100):
        with self.lock:
            c = self.conn.cursor()
            c.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))
            return [dict(r) for r in c.fetchall()]

    def get_stats(self):
        with self.lock:
            c = self.conn.cursor()
            c.execute("SELECT COUNT(*) AS c FROM users")
            users = c.fetchone()["c"]
            c.execute("SELECT COUNT(*) AS c FROM sessions")
            sessions = c.fetchone()["c"]
            c.execute("SELECT COUNT(*) AS c FROM messages")
            messages = c.fetchone()["c"]
            c.execute("SELECT COUNT(*) AS c FROM subscriptions WHERE status='paid'")
            paid = c.fetchone()["c"]
            c.execute("SELECT COALESCE(SUM(amount),0) AS s FROM subscriptions WHERE status='paid'")
            revenue = c.fetchone()["s"]
            return {"users": users, "sessions": sessions, "messages": messages,
                    "paid_subscriptions": paid, "total_revenue": revenue}


# ═══════════════════════════════════════════════════════════════
#  PAYMENT
# ═══════════════════════════════════════════════════════════════
def create_qris_payment(user_id: int, plan_key: str):
    plan = PLANS.get(plan_key)
    if not plan:
        return None, "Plan tidak valid"
    ref = f"PGS-{user_id}-{uuid.uuid4().hex[:10].upper()}"
    if not QRIS_API_KEY:
        qr_url = (
            f"https://api.qrserver.com/v1/create-qr-code/?size=300x300&data="
            f"PEGASUSMETASEC|REF:{ref}|AMOUNT:{plan['price']}|PLAN:{plan_key}"
        )
        return {"qris_url": qr_url, "reference": ref, "amount": plan["price"],
                "plan": plan, "simulated": True}, None
    try:
        headers = {"Authorization": f"Bearer {QRIS_API_KEY}", "Content-Type": "application/json"}
        payload = {"merchant_id": MERCHANT_ID, "amount": plan["price"], "currency": "IDR",
                   "reference": ref, "description": f"{plan['name']} - PegasusMetaSec"}
        r = requests.post(f"{QRIS_API_URL}/qris/create", headers=headers, json=payload, timeout=15)
        if r.status_code in (200, 201):
            data = r.json()
            return {"qris_url": data.get("qris_url") or data.get("qr_code_url"),
                    "reference": data.get("reference", ref), "amount": plan["price"],
                    "plan": plan, "simulated": False}, None
        return None, f"Gateway error: HTTP {r.status_code}"
    except Exception as e:
        return None, f"Payment error: {str(e)}"


def check_payment_status(reference: str):
    if not QRIS_API_KEY:
        return {"status": "pending", "simulated": True}
    try:
        headers = {"Authorization": f"Bearer {QRIS_API_KEY}"}
        r = requests.get(f"{QRIS_API_URL}/qris/status/{reference}", headers=headers, timeout=10)
        return r.json() if r.status_code == 200 else {"status": "unknown"}
    except Exception:
        return {"status": "unknown"}


# ═══════════════════════════════════════════════════════════════
#  FLASK APP + SECURITY HEADERS (ANTI-XSS & CLICKJACKING)
# ═══════════════════════════════════════════════════════════════
app = Flask(__name__)
CORS(app, resources={r"/api/*": {"origins": "*"}}, allow_headers=["Content-Type", "Authorization"])


@app.after_request
def add_security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-XSS-Protection"] = "1; mode=block"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data: https:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'"
    )
    return resp


db = DB()
cfg = dict(DEFAULT_CONFIG)


def _force_sync_admin():
    existing = db.get_user_by_email(ADMIN_EMAIL)
    if not existing:
        uid = db.create_user(ADMIN_USERNAME, ADMIN_EMAIL, hash_password(ADMIN_PASS), role="admin")
        if uid:
            print(f"[INIT] Admin created: {ADMIN_EMAIL}")
    else:
        with db.lock:
            c = db.conn.cursor()
            c.execute(
                "UPDATE users SET password_hash=?, role='admin', username=? WHERE email=?",
                (hash_password(ADMIN_PASS), ADMIN_USERNAME, ADMIN_EMAIL),
            )
            db.conn.commit()
        print(f"[INIT] Admin synced: {ADMIN_EMAIL}")


_force_sync_admin()


def _sse(d):
    return f"data: {json.dumps(d, ensure_ascii=False)}\n\n"


def test_provider(base_url, api_key, model, timeout=8):
    try:
        url = f"{base_url.rstrip('/')}/chat/completions"
        headers = {"Content-Type": "application/json"}
        if api_key and api_key not in ("none", "ollama", "lm-studio"):
            headers["Authorization"] = f"Bearer {api_key}"
        payload = {"model": model, "messages": [{"role": "user", "content": "Say OK"}],
                   "max_tokens": 5, "temperature": 0}
        r = requests.post(url, headers=headers, json=payload, timeout=timeout)
        return (r.status_code == 200), f"HTTP {r.status_code}"
    except Exception as e:
        return False, str(e)[:100]


# ═══════════════════════════════════════════════════════════════
#  AUTH ROUTES (Tanpa rate-limit, anti-XSS)
# ═══════════════════════════════════════════════════════════════
@app.route("/api/auth/register", methods=["POST"])
def api_register():
    data = request.get_json(silent=True) or {}
    username = re.sub(r"[^a-zA-Z0-9_]", "", (data.get("username") or "").strip())[:32]
    email = (data.get("email") or "").strip().lower()[:120]
    password = (data.get("password") or "")[:128]

    if len(username) < 3:
        return jsonify({"error": "Username minimal 3 karakter"}), 400
    if not validate_email(email):
        return jsonify({"error": "Email tidak valid"}), 400
    if not validate_password_strong(password):
        return jsonify({"error": "Password minimal 8 karakter, harus ada huruf besar, kecil, angka, dan simbol!"}), 400
    if db.get_user_by_email(email):
        return jsonify({"error": "Email sudah terdaftar"}), 409
    if db.get_user_by_username(username):
        return jsonify({"error": "Username sudah dipakai"}), 409

    uid = db.create_user(username, email, hash_password(password), role="user")
    if not uid:
        return jsonify({"error": "Registrasi gagal"}), 500

    token = make_token(uid, "user", email)
    db.log_action(uid, "register", f"User {username} ({email}) registered", get_client_ip())
    return jsonify({"ok": True, "token": token,
                    "user": {"id": uid, "username": username, "email": email, "role": "user"}})


@app.route("/api/auth/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()[:120]
    password = (data.get("password") or "")[:128]

    # 1) Admin login langsung dengan env/kode (pasti berhasil)
    if email == ADMIN_EMAIL and password == ADMIN_PASS:
        user = db.get_user_by_email(ADMIN_EMAIL)
        if not user:
            uid = db.create_user(ADMIN_USERNAME, ADMIN_EMAIL, hash_password(ADMIN_PASS), role="admin")
            user = db.get_user_by_id(uid)
        token = make_token(user["id"], "admin", user["email"])
        db.log_action(user["id"], "login_admin", f"Admin {email} logged in", get_client_ip())
        return jsonify({
            "ok": True,
            "token": token,
            "user": {"id": user["id"], "username": user["username"],
                     "email": user["email"], "role": "admin"},
        })

    # 2) Login user biasa
    user = db.get_user_by_email(email)
    if not user or not verify_password(password, user["password_hash"]):
        db.log_action(0, "login_fail", f"Failed login for {email}", get_client_ip())
        return jsonify({"error": "Email atau password salah"}), 401

    token = make_token(user["id"], user["role"], user["email"])
    db.log_action(user["id"], "login", f"User {user['email']} logged in", get_client_ip())
    return jsonify({"ok": True, "token": token,
                    "user": {"id": user["id"], "username": user["username"],
                             "email": user["email"], "role": user["role"]}})


@app.route("/api/auth/me")
@require_auth
def api_me():
    user = db.get_user_by_id(g.user["user_id"])
    if not user:
        return jsonify({"error": "User not found"}), 404
    sub = db.get_active_subscription(user["id"])
    balance = db.get_balance(user["id"])
    return jsonify({"id": user["id"], "username": user["username"], "email": user["email"],
                    "role": user["role"], "subscription": sub, "balance": balance,
                    "is_active": bool(sub)})


@app.route("/api/debug/admin-exists")
def debug_admin_exists():
    u = db.get_user_by_email(ADMIN_EMAIL)
    return jsonify({
        "admin_email_configured": ADMIN_EMAIL,
        "admin_exists": bool(u),
        "admin_role": u["role"] if u else None,
    })


# ═══════════════════════════════════════════════════════════════
#  PAYMENT ROUTES
# ═══════════════════════════════════════════════════════════════
@app.route("/api/plans")
def api_plans():
    return jsonify(PLANS)


@app.route("/api/payment/create", methods=["POST"])
@require_auth
def api_payment_create():
    data = request.get_json(silent=True) or {}
    plan_key = data.get("plan", "")
    if plan_key not in PLANS:
        return jsonify({"error": "Plan tidak valid"}), 400
    result, err = create_qris_payment(g.user["user_id"], plan_key)
    if err:
        return jsonify({"error": err}), 500
    sub_id = db.create_subscription(g.user["user_id"], plan_key, result["amount"],
                                    result["qris_url"], result["reference"])
    db.log_action(g.user["user_id"], "payment_create",
                  f"Plan {plan_key} · Rp{result['amount']:,} · ref {result['reference']}", get_client_ip())
    return jsonify({"ok": True, "subscription_id": sub_id, "qris_url": result["qris_url"],
                    "reference": result["reference"], "amount": result["amount"],
                    "plan": result["plan"], "simulated": result.get("simulated", False)})


@app.route("/api/payment/status/<int:sub_id>")
@require_auth
def api_payment_status(sub_id):
    sub = db.get_subscription(sub_id)
    if not sub:
        return jsonify({"error": "Not found"}), 404
    if sub["user_id"] != g.user["user_id"] and g.user["role"] != "admin":
        return jsonify({"error": "Forbidden"}), 403
    if sub["status"] == "paid":
        return jsonify({"status": "paid", "subscription": sub})
    gateway_status = check_payment_status(sub["qris_ref"])
    if gateway_status.get("status") in ("paid", "success", "completed"):
        updated = db.mark_paid(sub_id)
        db.log_action(sub["user_id"], "payment_paid_auto",
                      f"Auto-confirmed ref {sub['qris_ref']}", get_client_ip())
        return jsonify({"status": "paid", "subscription": updated})
    return jsonify({"status": "pending", "subscription": sub})


@app.route("/api/payment/callback", methods=["POST"])
def api_payment_callback():
    data = request.get_json(silent=True) or {}
    reference = data.get("reference") or data.get("order_id")
    status = (data.get("status") or "").lower()
    if not reference:
        return jsonify({"error": "Missing reference"}), 400
    if status in ("paid", "success", "completed"):
        for s in db.list_subscriptions(limit=500):
            if s["qris_ref"] == reference and s["status"] != "paid":
                db.mark_paid(s["id"])
                db.log_action(s["user_id"], "payment_callback",
                              f"Callback paid ref {reference}", get_client_ip())
                return jsonify({"ok": True, "confirmed": True})
    return jsonify({"ok": True, "confirmed": False})


@app.route("/api/payment/simulate-paid/<int:sub_id>", methods=["POST"])
@require_auth
def api_payment_simulate(sub_id):
    sub = db.get_subscription(sub_id)
    if not sub:
        return jsonify({"error": "Not found"}), 404
    if sub["user_id"] != g.user["user_id"] and g.user["role"] != "admin":
        return jsonify({"error": "Forbidden"}), 403
    updated = db.mark_paid(sub_id)
    db.log_action(sub["user_id"], "payment_simulate",
                  f"Simulated paid sub {sub_id}", get_client_ip())
    return jsonify({"ok": True, "subscription": updated})


# ═══════════════════════════════════════════════════════════════
#  CHAT ROUTES
# ═══════════════════════════════════════════════════════════════
@app.route("/api/sessions", methods=["GET", "POST"])
@require_auth
def api_sessions():
    if request.method == "POST":
        sid = "s_" + secrets.token_hex(8)
        db.create_session(sid, g.user["user_id"], "New Chat")
        return jsonify({"session_id": sid, "title": "New Chat"})
    return jsonify(db.list_sessions(g.user["user_id"]))


@app.route("/api/sessions/<sid>", methods=["GET", "DELETE"])
@require_auth
def api_session(sid):
    s = db.get_session(sid, g.user["user_id"])
    if not s:
        return jsonify({"error": "Not found"}), 404
    if request.method == "DELETE":
        db.delete_session(sid)
        return jsonify({"ok": True})
    s["messages"] = db.get_messages(sid)
    return jsonify(s)


@app.route("/api/chat", methods=["POST"])
@require_auth
def api_chat():
    if not db.is_subscription_active(g.user["user_id"]):
        return jsonify({"error": "Subscription tidak aktif. Silakan berlangganan terlebih dahulu.",
                        "code": "SUBSCRIPTION_REQUIRED"}), 402
    data = request.get_json(silent=True) or {}
    sid = re.sub(r"[^a-zA-Z0-9_]", "", str(data.get("session_id") or ""))[:64]
    message = (data.get("message") or "").strip()[:8000]
    if not sid or not message:
        return jsonify({"error": "session_id dan message wajib (1-8000 char)"}), 400

    db.add_message(sid, "user", message)
    history = db.get_messages(sid, limit=30)
    messages = [{"role": "system", "content": cfg.get("system_prompt", DEFAULT_SYSTEM_PROMPT)}]
    for m in history:
        messages.append({"role": m["role"], "content": m["content"]})

    def generate():
        full = ""
        ok, _ = test_provider(cfg["base_url"], cfg["api_key"], cfg["model"], timeout=6)
        provider = None
        if ok:
            provider = (cfg["base_url"], cfg["api_key"], cfg["model"])
        else:
            for fb in FALLBACK_PROVIDERS:
                ok2, _ = test_provider(fb["base"], fb["api_key"], fb["model"], timeout=6)
                if ok2:
                    provider = (fb["base"], fb["api_key"], fb["model"])
                    break
        if not provider:
            yield _sse({"type": "error", "error": "Tidak ada provider AI yang bisa dihubungi."})
            yield _sse({"type": "done", "text": ""})
            return
        base, key, mdl = provider
        yield _sse({"type": "status", "text": "Terhubung ke AI provider"})
        try:
            url = f"{base.rstrip('/')}/chat/completions"
            headers = {"Content-Type": "application/json"}
            if key and key not in ("none", "ollama", "lm-studio"):
                headers["Authorization"] = f"Bearer {key}"
            payload = {"model": mdl, "messages": messages, "temperature": cfg["temperature"],
                       "max_tokens": cfg["max_tokens"], "stream": True}
            with requests.post(url, headers=headers, json=payload, stream=True, timeout=cfg["timeout"]) as r:
                if r.status_code != 200:
                    yield _sse({"type": "error", "error": f"HTTP {r.status_code}"})
                    yield _sse({"type": "done", "text": ""})
                    return
                for raw in r.iter_lines():
                    if not raw:
                        continue
                    try:
                        line = raw.decode("utf-8", errors="ignore").strip()
                    except Exception:
                        continue
                    if line.startswith("data: "):
                        line = line[6:].strip()
                    if line == "[DONE]" or not line:
                        continue
                    try:
                        d = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    try:
                        delta = d["choices"][0].get("delta", {})
                        t = delta.get("content", "")
                        if t:
                            full += t
                            yield _sse({"type": "chunk", "text": t})
                    except (KeyError, IndexError):
                        continue
            db.add_message(sid, "assistant", full)
            yield _sse({"type": "done", "text": full})
        except Exception as e:
            yield _sse({"type": "error", "error": str(e)[:200]})
            yield _sse({"type": "done", "text": ""})

    return Response(stream_with_context(generate()), mimetype="text/event-stream")


# ═══════════════════════════════════════════════════════════════
#  ADMIN DASHBOARD APIs
# ═══════════════════════════════════════════════════════════════
@app.route("/api/admin/stats")
@require_admin
def api_admin_stats():
    return jsonify(db.get_stats())


@app.route("/api/admin/users")
@require_admin
def api_admin_users():
    users = db.list_users()
    for u in users:
        u["subscription"] = db.get_active_subscription(u["id"])
        u["balance"] = db.get_balance(u["id"])
    return jsonify(users)


@app.route("/api/admin/subscriptions")
@require_admin
def api_admin_subs():
    return jsonify(db.list_subscriptions(limit=500))


@app.route("/api/admin/approve/<int:sub_id>", methods=["POST"])
@require_admin
def api_admin_approve(sub_id):
    sub = db.get_subscription(sub_id)
    if not sub:
        return jsonify({"error": "Not found"}), 404
    updated = db.mark_paid(sub_id)
    db.log_action(g.user["user_id"], "admin_approve",
                  f"Approved sub {sub_id} for user {sub['user_id']}", get_client_ip())
    return jsonify({"ok": True, "subscription": updated})


@app.route("/api/admin/balance", methods=["POST"])
@require_admin
def api_admin_balance():
    data = request.get_json(silent=True) or {}
    user_id = data.get("user_id")
    try:
        amount = int(data.get("amount", 0))
    except Exception:
        return jsonify({"error": "Amount tidak valid"}), 400
    if not user_id or amount == 0:
        return jsonify({"error": "user_id dan amount wajib"}), 400
    db.add_balance(user_id, amount)
    db.log_action(g.user["user_id"], "admin_balance",
                  f"Adjusted balance user {user_id} by {amount}", get_client_ip())
    return jsonify({"ok": True, "balance": db.get_balance(user_id)})


@app.route("/api/admin/audit")
@require_admin
def api_admin_audit():
    return jsonify(db.list_audit(limit=200))


# ═══════════════════════════════════════════════════════════════
#  FRONTEND — serve static/index.html
# ═══════════════════════════════════════════════════════════════
@app.route("/")
def index():
    html_path = Path(__file__).parent.parent / "static" / "index.html"
    if html_path.exists():
        return html_path.read_text(encoding="utf-8")
    return "<h1>Frontend tidak ditemukan</h1>", 404


@app.route("/favicon.ico")
def favicon():
    return "", 204


def handler(environ, start_response):
    return app(environ, start_response)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
