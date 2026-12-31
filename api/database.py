import sqlite3
import threading
from datetime import datetime, timedelta
from api.config import DB_PATH, PLANS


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

    # ─── Users ───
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

    # ─── Sessions ───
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

    # ─── Subscriptions ───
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

    # ─── Balance ───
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

    # ─── Audit ───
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

    # ─── Stats ───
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
            return {
                "users": users,
                "sessions": sessions,
                "messages": messages,
                "paid_subscriptions": paid,
                "total_revenue": revenue,
            }