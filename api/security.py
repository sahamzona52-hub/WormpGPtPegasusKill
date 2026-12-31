import jwt, time, hashlib, secrets, re
from functools import wraps
from flask import request, jsonify
from datetime import datetime, timedelta
from config import APP_SECRET, JWT_EXPIRY_HOURS, RATE_LIMIT_PER_MINUTE

# ═══ RATE LIMIT (in-memory, simple) ═══
_rate_buckets = {}

def rate_limit(key: str, limit: int = RATE_LIMIT_PER_MINUTE) -> bool:
    now = time.time()
    bucket = _rate_buckets.get(key, [])
    bucket = [t for t in bucket if now - t < 60]
    if len(bucket) >= limit:
        _rate_buckets[key] = bucket
        return False
    bucket.append(now)
    _rate_buckets[key] = bucket
    return True

def rate_limit_decorator(limit: int = 60):
    def deco(f):
        @wraps(f)
        def wrapper(*a, **kw):
            ip = request.headers.get("X-Forwarded-For", request.remote_addr or "unknown")
            ip = ip.split(",")[0].strip()
            if not rate_limit(f"rl:{ip}:{f.__name__}", limit):
                return jsonify({"error": "Rate limit exceeded"}), 429
            return f(*a, **kw)
        return wrapper
    return deco

# ═══ JWT ═══
def make_token(user_id: int, username: str, is_admin: bool = False) -> str:
    payload = {
        "uid": user_id,
        "sub": username,
        "adm": is_admin,
        "exp": datetime.utcnow() + timedelta(hours=JWT_EXPIRY_HOURS),
        "iat": datetime.utcnow(),
    }
    return jwt.encode(payload, APP_SECRET, algorithm="HS256")

def verify_token(token: str):
    try:
        return jwt.decode(token, APP_SECRET, algorithms=["HS256"])
    except Exception:
        return None

def get_current_user():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    return verify_token(auth[7:])

def require_auth(f):
    @wraps(f)
    def wrapper(*a, **kw):
        u = get_current_user()
        if not u:
            return jsonify({"error": "Unauthorized"}), 401
        request.user = u
        return f(*a, **kw)
    return wrapper

def require_admin(f):
    @wraps(f)
    def wrapper(*a, **kw):
        u = get_current_user()
        if not u or not u.get("adm"):
            return jsonify({"error": "Admin only"}), 403
        request.user = u
        return f(*a, **kw)
    return wrapper

# ═══ PASSWORD ═══
def hash_password(pw: str) -> str:
    salt = secrets.token_hex(16)
    h = hashlib.sha256((salt + pw).encode()).hexdigest()
    return f"{salt}${h}"

def verify_password(pw: str, stored: str) -> bool:
    try:
        salt, h = stored.split("$", 1)
        return hashlib.sha256((salt + pw).encode()).hexdigest() == h
    except Exception:
        return False

# ═══ VALIDATION ═══
def is_valid_username(u: str) -> bool:
    return bool(re.match(r"^[a-zA-Z0-9_.-]{3,32}$", u or ""))

def is_valid_password(p: str) -> bool:
    return bool(p and len(p) >= 6)

# ═══ CSRF ═══
def csrf_token(user_id: int) -> str:
    return hashlib.sha256(f"{APP_SECRET}:{user_id}".encode()).hexdigest()[:32]