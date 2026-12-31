import sqlite3, threading, os, tempfile
from pathlib import Path
from datetime import datetime, timedelta


# ═══════════════════════════════════════════════════════════════
#  PATH DATABASE — Cross-platform (Windows + Linux + Vercel)
# ═══════════════════════════════════════════════════════════════
def _resolve_db_path() -> Path:
    """Cari lokasi DB yang valid & writable."""
    # 1. Coba dari env DB_PATH
    env_path = os.getenv("DB_PATH")
    if env_path:
        p = Path(env_path)
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            test = p.parent / ".write_test"
            test.write_text("ok")
            test.unlink()
            return p
        except Exception:
            pass

    # 2. Coba folder project (root)
    try:
        project_root = Path(__file__).resolve().parent.parent
        candidate = project_root / "pegasus.db"
        project_root.mkdir(parents=True, exist_ok=True)
        return candidate
    except Exception:
        pass

    # 3. Last resort: system temp
    return Path(tempfile.gettempdir()) / "pegasus.db"


DB_PATH = _resolve_db_path()


class DB:
    SCHEMA = """
    PRAGMA journal_mode=WAL;
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        email TEXT DEFAULT '',
        balance INTEGER DEFAULT 0,
        is_admin INTEGER DEFAULT 0,
        plan_id TEXT DEFAULT NULL,
        plan_expires_at TEXT DEFAULT NULL,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE IF NOT EXISTS sessions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT UNIQUE NOT NULL,
        user_id INTEGER NOT NULL,
        title TEXT DEFAULT 'New Chat',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT NOT NULL,
        user_id INTEGER,
        role TEXT NOT NULL,
        content TEXT NOT NULL,
        tokens INTEGER DEFAULT 0,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE IF NOT EXISTS payments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        plan_id TEXT NOT NULL,
        amount INTEGER NOT NULL,
        unique_code TEXT UNIQUE NOT NULL,
        status TEXT DEFAULT 'pending',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        verified_at TEXT DEFAULT NULL,
        verified_by INTEGER DEFAULT NULL,
        admin_note TEXT DEFAULT '');
    CREATE TABLE IF NOT EXISTS transactions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        amount INTEGER NOT NULL,
        type TEXT NOT NULL,
        note TEXT DEFAULT '',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE IF NOT EXISTS learnings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        category TEXT NOT NULL,
        content TEXT NOT NULL,
        weight REAL DEFAULT 1.0,
        hits INTEGER DEFAULT 0,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        action TEXT NOT NULL,
        detail TEXT DEFAULT '',
        ip TEXT DEFAULT '',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE INDEX IF NOT EXISTS idx_sess_user ON sessions(user_id);
    CREATE INDEX IF NOT EXISTS idx_msg_sess ON messages(session_id);
    CREATE INDEX IF NOT EXISTS idx_pay_user ON payments(user_id);
    CREATE INDEX IF NOT EXISTS idx_tx_user ON transactions(user_id);
    """

    def __init__(self, path=None):
        path = Path(path) if path else DB_PATH
        path.parent.mkdir(parents=True, exist_ok=True)

        self.path = path
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(str(path), check_same_thread=False, timeout=30)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(self.SCHEMA)
        self.conn.commit()
        self._seed_admin()

    # ── Seed admin ──
    def _seed_admin(self):
        """Buat admin default kalau belum ada."""
        try:
            # Import aman — karena database.py ada di folder api/
            from config import ADMIN_USER, ADMIN_PASS
        except ImportError:
            ADMIN_USER = os.getenv("ADMIN_USER", "admin")
            ADMIN_PASS = os.getenv("ADMIN_PASS", "PegasusAdmin2024!")

        try:
            from security import hash_password
        except ImportError:
            # Fallback hash sederhana kalau security.py belum ada
            import hashlib, secrets
            def hash_password(pw):
                salt = secrets.token_hex(16)
                return f"{salt}${hashlib.sha256((salt + pw).encode()).hexdigest()}"

        c = self.conn.cursor()
        c.execute("SELECT id FROM users WHERE username=?", (ADMIN_USER,))
        if not c.fetchone():
            c.execute(
                "INSERT INTO users(username,password_hash,is_admin,balance,plan_id,plan_expires_at) "
                "VALUES(?,?,1,999999999,'monthly',?)",
                (ADMIN_USER, hash_password(ADMIN_PASS),
                 (datetime.utcnow() + timedelta(days=3650)).isoformat())
            )
            self.conn.commit()

    # ── Users ──
    def create_user(self, username, password_hash, email=""):
        with self.lock:
            c = self.conn.cursor()
            try:
                c.execute("INSERT INTO users(username,password_hash,email) VALUES(?,?,?)",
                          (username, password_hash, email))
                self.conn.commit()
                return c.lastrowid
            except sqlite3.IntegrityError:
                return None

    def get_user(self, uid=None, username=None):
        with self.lock:
            c = self.conn.cursor()
            if uid:
                c.execute("SELECT * FROM users WHERE id=?", (uid,))
            else:
                c.execute("SELECT * FROM users WHERE username=?", (username,))
            r = c.fetchone()
            return dict(r) if r else None

    def list_users(self, limit=200):
        with self.lock:
            c = self.conn.cursor()
            c.execute("SELECT id,username,email,balance,is_admin,plan_id,plan_expires_at,created_at "
                      "FROM users ORDER BY id DESC LIMIT ?", (limit,))
            return [dict(r) for r in c.fetchall()]

    def update_user_plan(self, uid, plan_id, expires_at):
        with self.lock:
            c = self.conn.cursor()
            c.execute("UPDATE users SET plan_id=?, plan_expires_at=? WHERE id=?",
                      (plan_id, expires_at, uid))
            self.conn.commit()

    def add_balance(self, uid, amount, note=""):
        with self.lock:
            c = self.conn.cursor()
            c.execute("UPDATE users SET balance=balance+? WHERE id=?", (amount, uid))
            c.execute("INSERT INTO transactions(user_id,amount,type,note) VALUES(?,?,?,?)",
                      (uid, amount, "credit" if amount > 0 else "debit", note))
            self.conn.commit()

    def deduct_balance(self, uid, amount, note=""):
        with self.lock:
            c = self.conn.cursor()
            c.execute("SELECT balance FROM users WHERE id=?", (uid,))
            row = c.fetchone()
            if not row or row["balance"] < amount:
                return False
            c.execute("UPDATE users SET balance=balance-? WHERE id=?", (amount, uid))
            c.execute("INSERT INTO transactions(user_id,amount,type,note) VALUES(?,?,?,?)",
                      (uid, -amount, "debit", note))
            self.conn.commit()
            return True

    # ── Sessions ──
    def create_session(self, sid, user_id, title="New Chat"):
        with self.lock:
            c = self.conn.cursor()
            c.execute("INSERT OR IGNORE INTO sessions(session_id,user_id,title) VALUES(?,?,?)",
                      (sid, user_id, title))
            self.conn.commit()

    def list_sessions(self, user_id):
        with self.lock:
            c = self.conn.cursor()
            c.execute("SELECT * FROM sessions WHERE user_id=? ORDER BY updated_at DESC LIMIT 100",
                      (user_id,))
            return [dict(r) for r in c.fetchall()]

    def get_session(self, sid, user_id):
        with self.lock:
            c = self.conn.cursor()
            c.execute("SELECT * FROM sessions WHERE session_id=? AND user_id=?", (sid, user_id))
            r = c.fetchone()
            return dict(r) if r else None

    def delete_session(self, sid, user_id):
        with self.lock:
            c = self.conn.cursor()
            c.execute("DELETE FROM messages WHERE session_id=? AND user_id=?", (sid, user_id))
            c.execute("DELETE FROM sessions WHERE session_id=? AND user_id=?", (sid, user_id))
            self.conn.commit()

    def add_message(self, sid, user_id, role, content, tokens=0):
        with self.lock:
            c = self.conn.cursor()
            c.execute("INSERT INTO messages(session_id,user_id,role,content,tokens) VALUES(?,?,?,?,?)",
                      (sid, user_id, role, content, tokens))
            c.execute("UPDATE sessions SET updated_at=CURRENT_TIMESTAMP WHERE session_id=?", (sid,))
            self.conn.commit()
            return c.lastrowid

    def get_messages(self, sid, limit=100):
        with self.lock:
            c = self.conn.cursor()
            c.execute("SELECT * FROM messages WHERE session_id=? ORDER BY id ASC LIMIT ?", (sid, limit))
            return [dict(r) for r in c.fetchall()]

    # ── Payments ──
    def create_payment(self, user_id, plan_id, amount, unique_code):
        with self.lock:
            c = self.conn.cursor()
            c.execute("INSERT INTO payments(user_id,plan_id,amount,unique_code) VALUES(?,?,?,?)",
                      (user_id, plan_id, amount, unique_code))
            self.conn.commit()
            return c.lastrowid

    def get_payment(self, pid=None, unique_code=None):
        with self.lock:
            c = self.conn.cursor()
            if pid:
                c.execute("SELECT * FROM payments WHERE id=?", (pid,))
            else:
                c.execute("SELECT * FROM payments WHERE unique_code=?", (unique_code,))
            r = c.fetchone()
            return dict(r) if r else None

    def list_payments(self, status=None, limit=200):
        with self.lock:
            c = self.conn.cursor()
            if status:
                c.execute("SELECT * FROM payments WHERE status=? ORDER BY id DESC LIMIT ?",
                          (status, limit))
            else:
                c.execute("SELECT * FROM payments ORDER BY id DESC LIMIT ?", (limit,))
            return [dict(r) for r in c.fetchall()]

    def verify_payment(self, pid, admin_id, note=""):
        with self.lock:
            c = self.conn.cursor()
            c.execute("SELECT * FROM payments WHERE id=?", (pid,))
            p = c.fetchone()
            if not p or p["status"] != "pending":
                return False
            c.execute("UPDATE payments SET status='paid', verified_at=CURRENT_TIMESTAMP, "
                      "verified_by=?, admin_note=? WHERE id=?", (admin_id, note, pid))
            self.conn.commit()
            return True

    def reject_payment(self, pid, admin_id, note=""):
        with self.lock:
            c = self.conn.cursor()
            c.execute("UPDATE payments SET status='rejected', verified_at=CURRENT_TIMESTAMP, "
                      "verified_by=?, admin_note=? WHERE id=? AND status='pending'",
                      (admin_id, note, pid))
            self.conn.commit()

    # ── Stats ──
    def get_stats(self):
        with self.lock:
            c = self.conn.cursor()
            c.execute("SELECT COUNT(*) AS c FROM users")
            users = c.fetchone()["c"]
            c.execute("SELECT COUNT(*) AS c FROM sessions")
            sessions = c.fetchone()["c"]
            c.execute("SELECT COUNT(*) AS c FROM messages")
            messages = c.fetchone()["c"]
            c.execute("SELECT COUNT(*) AS c FROM payments WHERE status='paid'")
            paid = c.fetchone()["c"]
            c.execute("SELECT COALESCE(SUM(amount),0) AS s FROM payments WHERE status='paid'")
            revenue = c.fetchone()["s"]
            c.execute("SELECT COUNT(*) AS c FROM payments WHERE status='pending'")
            pending = c.fetchone()["c"]
            return {"users": users, "sessions": sessions, "messages": messages,
                    "paid_payments": paid, "revenue": revenue, "pending_payments": pending}

    # ── Audit ──
    def log_audit(self, user_id, action, detail="", ip=""):
        with self.lock:
            c = self.conn.cursor()
            c.execute("INSERT INTO audit_log(user_id,action,detail,ip) VALUES(?,?,?,?)",
                      (user_id, action, detail[:500], ip))
            self.conn.commit()

    def list_audit(self, limit=100):
        with self.lock:
            c = self.conn.cursor()
            c.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))
            return [dict(r) for r in c.fetchall()]

    # ── Learnings ──
    def add_learning(self, user_id, category, content, weight=1.0):
        with self.lock:
            c = self.conn.cursor()
            c.execute("INSERT INTO learnings(user_id,category,content,weight) VALUES(?,?,?,?)",
                      (user_id, category, content[:2000], weight))
            self.conn.commit()

    def get_learnings(self, user_id, limit=20):
        with self.lock:
            c = self.conn.cursor()
            c.execute("SELECT * FROM learnings WHERE user_id=? ORDER BY weight DESC, hits DESC LIMIT ?",
                      (user_id, limit))
            return [dict(r) for r in c.fetchall()]


# ═══ INIT DB ═══
db = DB()
print(f"[DB] SQLite: {DB_PATH}")