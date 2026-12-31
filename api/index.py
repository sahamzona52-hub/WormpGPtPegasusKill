import os
import sys
import json
import secrets
import re
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from flask import Flask, request, jsonify, Response, stream_with_context, g
from flask_cors import CORS
import requests

from api.config import (
    APP_NAME, VERSION, PLANS, DEFAULT_CONFIG,
    FALLBACK_PROVIDERS, ADMIN_EMAIL, ADMIN_PASS, ADMIN_USERNAME,
)
from api.database import DB
from api.auth import (
    hash_password, verify_password, make_token,
    require_auth, require_admin, validate_email,
    validate_password_strong, rate_limit,
)
from api.payment import create_qris_payment, check_payment_status

app = Flask(__name__)
CORS(app, resources={r"/api/*": {"origins": "*"}}, allow_headers=["Content-Type", "Authorization"])

# ═══════════════════════════════════════════════════════════════
#  SECURITY HEADERS (ANTI-XSS, ANTI-CLICKJACKING, HSTS)
# ═══════════════════════════════════════════════════════════════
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


def _seed_admin():
    existing = db.get_user_by_email(ADMIN_EMAIL)
    if not existing:
        uid = db.create_user(ADMIN_USERNAME, ADMIN_EMAIL, hash_password(ADMIN_PASS), role="admin")
        if uid:
            print(f"[INIT] Admin seeded successfully.")


_seed_admin()


def _sse(d):
    return f"data: {json.dumps(d, ensure_ascii=False)}\n\n"


def test_provider(base_url, api_key, model, timeout=8):
    try:
        url = f"{base_url.rstrip('/')}/chat/completions"
        headers = {"Content-Type": "application/json"}
        if api_key and api_key not in ("none", "ollama", "lm-studio"):
            headers["Authorization"] = f"Bearer {api_key}"
        payload = {
            "model": model,
            "messages": [{"role": "user", "content": "Say OK"}],
            "max_tokens": 5,
            "temperature": 0,
        }
        r = requests.post(url, headers=headers, json=payload, timeout=timeout)
        return (r.status_code == 200), f"HTTP {r.status_code}"
    except Exception as e:
        return False, str(e)[:100]


def get_client_ip():
    return request.headers.get("X-Forwarded-For", request.remote_addr or "0.0.0.0").split(",")[0].strip()


# ═══════════════════════════════════════════════════════════════
#  AUTH ROUTES (ANTI BRUTE-FORCE & VALIDASI KUAT)
# ═══════════════════════════════════════════════════════════════
@app.route("/api/auth/register", methods=["POST"])
def api_register():
    ip = get_client_ip()
    if not rate_limit(f"register:{ip}", max_attempts=3, window=3600):
        return jsonify({"error": "Terlalu banyak percobaan registrasi. Coba lagi nanti."}), 429

    data = request.get_json(silent=True) or {}
    username = re.sub(r"[^a-zA-Z0-9_]", "", (data.get("username") or "").strip())[:32]
    email = (data.get("email") or "").strip().lower()[:120]
    password = (data.get("password") or "")[:128]

    if len(username) < 3:
        return jsonify({"error": "Username minimal 3 karakter (huruf/angka/_)"}), 400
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
    db.log_action(uid, "register", f"User {username} ({email}) registered", ip)
    return jsonify({
        "ok": True,
        "token": token,
        "user": {"id": uid, "username": username, "email": email, "role": "user"},
    })


@app.route("/api/auth/login", methods=["POST"])
def api_login():
    ip = get_client_ip()
    if not rate_limit(f"login:{ip}", max_attempts=5, window=300):
        return jsonify({"error": "Terlalu banyak percobaan login. Coba lagi 5 menit."}), 429

    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()[:120]
    password = (data.get("password") or "")[:128]

    user = db.get_user_by_email(email)
    if not user or not verify_password(password, user["password_hash"]):
        db.log_action(0, "login_fail", f"Failed login for {email}", ip)
        return jsonify({"error": "Email atau password salah"}), 401

    token = make_token(user["id"], user["role"], user["email"])
    db.log_action(user["id"], "login", f"User {user['email']} logged in", ip)
    return jsonify({
        "ok": True,
        "token": token,
        "user": {"id": user["id"], "username": user["username"], "email": user["email"], "role": user["role"]},
    })


@app.route("/api/auth/me")
@require_auth
def api_me():
    user = db.get_user_by_id(g.user["user_id"])
    if not user:
        return jsonify({"error": "User not found"}), 404
    sub = db.get_active_subscription(user["id"])
    balance = db.get_balance(user["id"])
    return jsonify({
        "id": user["id"],
        "username": user["username"],
        "email": user["email"],
        "role": user["role"],
        "subscription": sub,
        "balance": balance,
        "is_active": bool(sub),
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

    sub_id = db.create_subscription(
        g.user["user_id"], plan_key, result["amount"], result["qris_url"], result["reference"]
    )
    db.log_action(
        g.user["user_id"], "payment_create",
        f"Plan {plan_key} · Rp{result['amount']:,} · ref {result['reference']}",
        get_client_ip(),
    )
    return jsonify({
        "ok": True,
        "subscription_id": sub_id,
        "qris_url": result["qris_url"],
        "reference": result["reference"],
        "amount": result["amount"],
        "plan": result["plan"],
        "simulated": result.get("simulated", False),
    })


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
        db.log_action(
            sub["user_id"], "payment_paid_auto",
            f"Auto-confirmed ref {sub['qris_ref']}", get_client_ip(),
        )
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
        subs = db.list_subscriptions(limit=500)
        for s in subs:
            if s["qris_ref"] == reference and s["status"] != "paid":
                db.mark_paid(s["id"])
                db.log_action(s["user_id"], "payment_callback", f"Callback paid ref {reference}", get_client_ip())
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
    db.log_action(sub["user_id"], "payment_simulate", f"Simulated paid sub {sub_id}", get_client_ip())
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
        return jsonify({
            "error": "Subscription tidak aktif. Silakan berlangganan terlebih dahulu.",
            "code": "SUBSCRIPTION_REQUIRED",
        }), 402

    data = request.get_json(silent=True) or {}
    sid = re.sub(r"[^a-zA-Z0-9_]", "", str(data.get("session_id") or ""))[:64]
    message = (data.get("message") or "").strip()[:8000]
    if not sid or not message:
        return jsonify({"error": "session_id dan message wajib (1-8000 char)"}), 400

    db.add_message(sid, "user", message)
    history = db.get_messages(sid, limit=30)
    messages = [{"role": "system", "content": cfg.get("system_prompt", "You are a helpful assistant.")}]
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
            payload = {
                "model": mdl,
                "messages": messages,
                "temperature": cfg["temperature"],
                "max_tokens": cfg["max_tokens"],
                "stream": True,
            }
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
    db.log_action(
        g.user["user_id"], "admin_approve",
        f"Approved sub {sub_id} for user {sub['user_id']}", get_client_ip(),
    )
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
    db.log_action(
        g.user["user_id"], "admin_balance",
        f"Adjusted balance user {user_id} by {amount}", get_client_ip(),
    )
    return jsonify({"ok": True, "balance": db.get_balance(user_id)})


@app.route("/api/admin/audit")
@require_admin
def api_admin_audit():
    return jsonify(db.list_audit(limit=200))


# ═══════════════════════════════════════════════════════════════
#  FRONTEND (BERSIH, TENGAH, TANPA INFO ADMIN)
# ═══════════════════════════════════════════════════════════════
FRONTEND_HTML = r"""<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<meta name="description" content="PegasusMetaSec — Elite Cybersecurity AI Workspace">
<meta name="referrer" content="no-referrer">
<title>PegasusMetaSec — Cybersecurity AI Workspace</title>
<link rel="icon" href="https://c.top4top.io/p_3925lctl51.jpeg">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800;900&family=JetBrains+Mono:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg-0:#040406;--bg-1:#0a0a0f;--bg-2:#101018;--bg-3:#16161f;--bg-4:#1c1c28;
  --red:#ff2244;--red-dark:#cc0022;--red-light:#ff5577;
  --red-glow:rgba(255,34,68,.45);--red-bg:rgba(255,34,68,.08);
  --green:#00ff9d;--green-dark:#00cc7a;--green-light:#66ffc2;
  --green-glow:rgba(0,255,157,.45);--green-bg:rgba(0,255,157,.08);
  --cyan:#00d4ff;--purple:#a855f7;--yellow:#ffaa00;
  --text:#f5f5f8;--text-dim:#b8b8c8;--text-muted:#6a6a7a;--text-faint:#3a3a48;
  --border:#1e1e2a;--border-light:#2a2a3a;
  --grad-elite:linear-gradient(135deg,#ff2244 0%,#a855f7 50%,#00ff9d 100%);
  --grad-red:linear-gradient(135deg,#ff2244 0%,#cc0022 100%);
  --grad-green:linear-gradient(135deg,#00ff9d 0%,#00cc7a 100%);
  --grad-cyan:linear-gradient(135deg,#00d4ff 0%,#0088cc 100%);
  --shadow-sm:0 2px 8px rgba(0,0,0,.4);
  --shadow-md:0 8px 24px rgba(0,0,0,.6);
  --shadow-lg:0 16px 56px rgba(0,0,0,.8);
  --radius-sm:8px;--radius-md:12px;--radius-lg:16px;--radius-xl:20px;
}
html,body{height:100%;width:100%;overflow-x:hidden}
body{
  font-family:'Inter',-apple-system,BlinkMacSystemFont,sans-serif;
  font-size:14px;line-height:1.6;color:var(--text);
  background:var(--bg-0);-webkit-font-smoothing:antialiased;
  -moz-osx-font-smoothing:grayscale;
  min-height:100vh;position:relative;
}

#bgCanvas{position:fixed;inset:0;z-index:0;pointer-events:none}
#bgGrid{
  position:fixed;inset:0;z-index:0;pointer-events:none;
  background-image:
    linear-gradient(rgba(0,255,157,.03) 1px,transparent 1px),
    linear-gradient(90deg,rgba(0,255,157,.03) 1px,transparent 1px);
  background-size:50px 50px;
  animation:gridMove 20s linear infinite;
}
@keyframes gridMove{from{background-position:0 0}to{background-position:50px 50px}}
#bgGlow{
  position:fixed;inset:0;z-index:0;pointer-events:none;
  background:
    radial-gradient(circle at 15% 20%,rgba(255,34,68,.12),transparent 40%),
    radial-gradient(circle at 85% 80%,rgba(0,255,157,.12),transparent 40%),
    radial-gradient(circle at 50% 50%,rgba(168,85,247,.06),transparent 50%);
  animation:glowPulse 8s ease-in-out infinite;
}
@keyframes glowPulse{0%,100%{opacity:.7}50%{opacity:1}}
#bgScan{
  position:fixed;inset:0;z-index:0;pointer-events:none;
  background:repeating-linear-gradient(0deg,rgba(0,0,0,.15) 0px,rgba(0,0,0,.15) 1px,transparent 1px,transparent 3px);
  opacity:.3;
}

::-webkit-scrollbar{width:8px;height:8px}
::-webkit-scrollbar-track{background:transparent}
::-webkit-scrollbar-thumb{background:linear-gradient(180deg,var(--red-dark),var(--green-dark));border-radius:10px}

.hidden{display:none!important}
.text-green{color:var(--green)}
.text-red{color:var(--red)}
.text-cyan{color:var(--cyan)}
.text-dim{color:var(--text-dim)}
.text-muted{color:var(--text-muted)}
.font-mono{font-family:'JetBrains Mono',monospace}
.w-full{width:100%}

/* ================= AUTH PAGE (TENGAH & BERSIH) ================= */
.auth-wrap{
  display:flex;
  align-items:center;
  justify-content:center;
  min-height:100vh;
  width:100%;
  padding:24px;
  position:relative;
  z-index:1;
}
.auth-box{
  width:100%;
  max-width:440px;
  padding:40px 36px;
  background:rgba(13,13,20,.95);
  backdrop-filter:blur(24px);
  -webkit-backdrop-filter:blur(24px);
  border:1px solid var(--border);
  border-radius:var(--radius-xl);
  box-shadow:var(--shadow-lg);
  position:relative;
  overflow:hidden;
  margin:auto;
  animation:fadeInUp .6s cubic-bezier(.4,0,.2,1);
}
.auth-box::before{
  content:'';position:absolute;top:0;left:0;right:0;height:3px;
  background:var(--grad-elite);
}
@keyframes fadeInUp{from{opacity:0;transform:translateY(24px)}to{opacity:1;transform:translateY(0)}}
.auth-logo{
  width:80px;height:80px;border-radius:50%;object-fit:cover;
  margin:0 auto 20px;display:block;
  border:3px solid transparent;
  background:linear-gradient(var(--bg-2),var(--bg-2)) padding-box,var(--grad-elite) border-box;
  box-shadow:0 0 40px var(--red-glow),0 0 80px var(--green-glow);
  animation:float 5s ease-in-out infinite;
}
@keyframes float{0%,100%{transform:translateY(0)}50%{transform:translateY(-8px)}}
.auth-box h1{
  text-align:center;font-size:28px;font-weight:900;margin-bottom:6px;
  background:var(--grad-elite);
  -webkit-background-clip:text;-webkit-text-fill-color:transparent;
  letter-spacing:-.5px;
}
.auth-box .auth-subtitle{
  text-align:center;color:var(--text-dim);font-size:12px;
  margin-bottom:28px;letter-spacing:.3px;
}
.tabs{
  display:flex;gap:6px;margin-bottom:24px;
  background:var(--bg-3);padding:6px;border-radius:var(--radius-md);
}
.tabs button{
  flex:1;padding:11px;background:transparent;border:none;
  color:var(--text-dim);font-weight:700;font-size:13px;
  cursor:pointer;border-radius:var(--radius-sm);
  transition:all .25s;font-family:inherit;
}
.tabs button.active{background:var(--grad-red);color:#fff;box-shadow:0 4px 16px var(--red-glow)}

.form-group{margin-bottom:16px}
.form-group label{
  display:block;font-size:11px;font-weight:800;
  color:var(--green);text-transform:uppercase;
  letter-spacing:1.2px;margin-bottom:8px;
}
input,textarea,select{
  width:100%;padding:12px 16px;
  background:var(--bg-3);border:1px solid var(--border);
  border-radius:var(--radius-sm);color:var(--text);
  font-family:inherit;font-size:13px;outline:none;transition:all .25s;
}
input:focus,textarea:focus,select:focus{
  border-color:var(--green);
  box-shadow:0 0 0 3px rgba(0,255,157,.15);
  background:rgba(22,22,31,.9);
}
input::placeholder,textarea::placeholder{color:var(--text-muted)}

.btn{
  padding:12px 24px;border-radius:var(--radius-sm);
  border:none;font-size:13px;font-weight:700;
  cursor:pointer;transition:all .25s;font-family:inherit;
  display:inline-flex;align-items:center;justify-content:center;
  gap:8px;text-decoration:none;
}
.btn-primary{background:var(--grad-red);color:#fff;box-shadow:0 4px 18px var(--red-glow)}
.btn-primary:hover:not(:disabled){transform:translateY(-2px);box-shadow:0 8px 28px var(--red-glow)}
.btn-green{background:var(--grad-green);color:var(--bg-0);box-shadow:0 4px 18px var(--green-glow)}
.btn-green:hover:not(:disabled){transform:translateY(-2px);box-shadow:0 8px 28px var(--green-glow)}
.btn-secondary{background:var(--bg-3);color:var(--text);border:1px solid var(--border)}
.btn-secondary:hover:not(:disabled){background:var(--bg-4);border-color:var(--green);color:var(--green)}
.btn:disabled{opacity:.5;cursor:not-allowed;transform:none!important}
.btn-full{width:100%}
.btn-sm{padding:6px 14px;font-size:11px}
.btn-lg{padding:14px 32px;font-size:14px}

#app{display:flex;min-height:100vh;width:100%;position:relative;z-index:1}
.sidebar{
  width:280px;background:rgba(10,10,15,.85);backdrop-filter:blur(24px);
  border-right:1px solid var(--border);display:flex;flex-direction:column;
  flex-shrink:0;padding:20px;position:relative;
}
.brand{display:flex;align-items:center;gap:12px;margin-bottom:28px;padding-bottom:20px;border-bottom:1px solid var(--border)}
.brand img{
  width:44px;height:44px;border-radius:50%;object-fit:cover;border:2px solid transparent;
  background:linear-gradient(var(--bg-2),var(--bg-2)) padding-box,var(--grad-elite) border-box;
  box-shadow:0 0 20px var(--red-glow);
}
.brand-text{flex:1;min-width:0}
.brand-title{
  font-size:15px;font-weight:900;background:var(--grad-elite);
  -webkit-background-clip:text;-webkit-text-fill-color:transparent;
}
.brand-sub{font-size:9px;color:var(--text-muted);text-transform:uppercase;letter-spacing:1.5px;font-weight:800;margin-top:3px}
.nav-btn{
  width:100%;padding:12px 14px;background:transparent;color:var(--text-dim);
  border:1px solid var(--border);border-radius:var(--radius-sm);text-align:left;
  cursor:pointer;font-size:13px;font-weight:600;margin-bottom:6px;transition:all .25s;
  display:flex;align-items:center;gap:10px;font-family:inherit;
}
.nav-btn:hover{background:var(--bg-3);color:var(--green);border-color:var(--green);transform:translateX(3px)}
.nav-btn.active{background:var(--red-bg);color:var(--red);border-color:var(--red)}
.sidebar-footer{margin-top:auto;padding-top:16px;border-top:1px solid var(--border)}
.sub-badge{font-size:11px;font-weight:700;padding:8px 12px;border-radius:var(--radius-sm);margin-bottom:10px;text-align:center}
.sub-badge.active{background:var(--green-bg);color:var(--green);border:1px solid var(--green-dark)}
.sub-badge.inactive{background:var(--red-bg);color:var(--red);border:1px solid var(--red-dark)}
.user-email{font-size:11px;color:var(--text-muted);margin-bottom:12px;text-align:center;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}

.main{flex:1;padding:24px;overflow-y:auto;max-height:100vh}
.topbar{
  display:flex;align-items:center;justify-content:space-between;margin-bottom:24px;
  padding:16px 20px;background:rgba(13,13,20,.8);backdrop-filter:blur(20px);
  border:1px solid var(--border);border-radius:var(--radius-lg);
}
.topbar h2{font-size:18px;font-weight:800;display:flex;align-items:center;gap:10px}
.user-badge{
  display:flex;align-items:center;gap:10px;padding:8px 14px;
  background:var(--bg-3);border-radius:999px;border:1px solid var(--border);
  font-size:12px;font-weight:600;
}
.user-badge .dot{width:8px;height:8px;border-radius:50%;background:var(--green);box-shadow:0 0 10px var(--green)}
.user-badge .dot.inactive{background:var(--red);box-shadow:0 0 10px var(--red)}

.card{background:rgba(13,13,20,.8);backdrop-filter:blur(20px);border:1px solid var(--border);border-radius:var(--radius-lg);padding:24px;margin-bottom:20px}
.card h3{font-size:15px;font-weight:700;margin-bottom:16px;color:var(--green);display:flex;align-items:center;gap:8px}
.grid{display:grid;gap:16px}
.grid-3{grid-template-columns:repeat(auto-fit,minmax(240px,1fr))}
.grid-4{grid-template-columns:repeat(auto-fit,minmax(180px,1fr))}
.stat{padding:20px;background:var(--bg-3);border:1px solid var(--border);border-radius:var(--radius-md);text-align:center}
.stat .num{font-size:28px;font-weight:900;background:var(--grad-elite);-webkit-background-clip:text;-webkit-text-fill-color:transparent;margin-bottom:4px}
.stat .lbl{font-size:10px;color:var(--text-muted);text-transform:uppercase;letter-spacing:1px;font-weight:800}
.stat.highlight{border:2px solid var(--green);background:linear-gradient(135deg,var(--bg-2),var(--green-bg))}
.stat.highlight .num{font-size:38px}

.plan-card{padding:28px 24px;background:linear-gradient(135deg,rgba(20,20,31,.9),rgba(13,13,20,.9));border:2px solid var(--border);border-radius:var(--radius-lg);position:relative;overflow:hidden}
.plan-card.popular{border-color:var(--red);box-shadow:0 0 32px rgba(255,34,68,.3)}
.plan-card .badge{position:absolute;top:14px;right:14px;background:var(--grad-red);color:#fff;padding:4px 12px;border-radius:999px;font-size:10px;font-weight:800}
.plan-card h4{font-size:18px;font-weight:800;margin-bottom:8px}
.plan-card .price{font-size:32px;font-weight:900;color:var(--green);margin:16px 0;line-height:1.1}
.plan-card .price small{font-size:12px;color:var(--text-dim);font-weight:500;display:block;margin-top:4px}
.plan-card p{font-size:12px;color:var(--text-dim);margin-bottom:20px;line-height:1.7}
.plan-card .plan-features{list-style:none;margin-bottom:20px;padding:0;font-size:12px;color:var(--text-dim)}
.plan-card .plan-features li{padding:6px 0;display:flex;align-items:center;gap:8px}
.plan-card .plan-features li::before{content:'✓';color:var(--green);font-weight:900}

.chat-layout{display:grid;grid-template-columns:280px 1fr;gap:16px;align-items:start}
.chat-sidebar{background:rgba(13,13,20,.8);border:1px solid var(--border);border-radius:var(--radius-lg);padding:16px;max-height:70vh;overflow-y:auto}
.session-item{padding:10px 12px;border-radius:var(--radius-sm);cursor:pointer;font-size:12px;margin-bottom:4px;border-left:3px solid transparent;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.session-item:hover{background:var(--bg-3);border-left-color:var(--green)}
.session-item.active{background:var(--red-bg);color:var(--red);border-left-color:var(--red)}
.chat-main{background:rgba(13,13,20,.8);border:1px solid var(--border);border-radius:var(--radius-lg);display:flex;flex-direction:column;height:70vh;overflow:hidden}
.chat-header{padding:16px 20px;border-bottom:1px solid var(--border);font-weight:700;font-size:13px;display:flex;justify-content:space-between}
.chat-messages{flex:1;overflow-y:auto;padding:20px;display:flex;flex-direction:column;gap:16px}
.msg{max-width:85%;padding:12px 16px;border-radius:var(--radius-md);font-size:13px;line-height:1.7;word-wrap:break-word}
.msg.user{align-self:flex-end;background:var(--grad-red);color:#fff}
.msg.assistant{align-self:flex-start;background:var(--bg-3);color:var(--text);border:1px solid var(--border)}
.chat-input-area{padding:16px;border-top:1px solid var(--border);display:flex;gap:10px;align-items:flex-end}
.chat-input-area textarea{flex:1;resize:none;max-height:120px;min-height:44px}

.modal{position:fixed;inset:0;background:rgba(0,0,0,.88);backdrop-filter:blur(12px);z-index:1000;display:flex;align-items:center;justify-content:center;padding:20px}
.modal-box{width:100%;max-width:560px;max-height:90vh;overflow-y:auto;padding:28px;background:var(--bg-2);border:1px solid var(--border);border-radius:var(--radius-lg);position:relative}
.modal-close{position:absolute;top:14px;right:14px;background:transparent;border:none;color:var(--text-dim);font-size:22px;cursor:pointer}
.qris-box{text-align:center;padding:24px;background:#fff;border-radius:var(--radius-lg);margin:20px 0}
.qris-box img{max-width:280px;width:100%;display:block;margin:0 auto}
.payment-info{display:flex;justify-content:space-between;padding:10px 0;border-bottom:1px solid var(--border);font-size:13px}
.alert{padding:12px 16px;border-radius:var(--radius-sm);font-size:13px;margin-bottom:16px;border-left:3px solid;display:flex;align-items:center;gap:10px}
.alert-error{background:rgba(255,34,68,.1);border-color:var(--red);color:#ff8899}
.alert-success{background:rgba(0,255,157,.1);border-color:var(--green);color:#88ffcc}
.alert-info{background:rgba(0,212,255,.1);border-color:var(--cyan);color:#88ddff}
.alert-warn{background:rgba(255,170,0,.1);border-color:var(--yellow);color:#ffdd88}

.table-wrap{overflow-x:auto;border:1px solid var(--border);border-radius:var(--radius-sm)}
table{width:100%;border-collapse:collapse;font-size:12px}
th,td{padding:12px 14px;text-align:left;border-bottom:1px solid var(--border)}
th{color:var(--green);font-size:10px;text-transform:uppercase;background:var(--bg-3)}
.badge-status{padding:4px 10px;border-radius:999px;font-size:10px;font-weight:800;display:inline-block}
.badge-paid{background:rgba(0,255,157,.15);color:var(--green);border:1px solid var(--green-dark)}
.badge-pending{background:rgba(255,170,0,.15);color:var(--yellow);border:1px solid var(--yellow)}
.badge-expired{background:rgba(255,34,68,.15);color:var(--red);border:1px solid var(--red-dark)}

.toast{position:fixed;bottom:24px;right:24px;padding:14px 20px;background:rgba(16,16,24,.98);border:1px solid var(--green);border-left:3px solid var(--green);border-radius:var(--radius-md);font-size:13px;font-weight:600;z-index:2000}
.toast.error{border-color:var(--red);border-left-color:var(--red)}
.spinner{width:20px;height:20px;border:2px solid var(--border);border-top-color:var(--green);border-radius:50%;animation:spin .8s linear infinite;display:inline-block}
@keyframes spin{to{transform:rotate(360deg)}}
.loading-overlay{position:fixed;inset:0;background:rgba(0,0,0,.7);backdrop-filter:blur(6px);display:flex;align-items:center;justify-content:center;z-index:1500}
.loading-overlay .spinner{width:48px;height:48px;border-width:3px}

@media(max-width:900px){
  .sidebar{width:100%;flex-direction:row;overflow-x:auto;padding:12px}
  .brand-text,.user-email{display:none}
  .main{padding:16px}
  .chat-layout{grid-template-columns:1fr}
  .chat-sidebar{max-height:200px}
  .chat-main{height:60vh}
}
</style>
</head>
<body>

<canvas id="bgCanvas"></canvas>
<div id="bgGrid"></div>
<div id="bgGlow"></div>
<div id="bgScan"></div>

<div id="app"></div>
<div id="modalRoot"></div>
<div id="toast" class="toast hidden"></div>
<div id="loading" class="loading-overlay hidden"><div class="spinner"></div></div>

<script>
(function initBackground(){
  const canvas = document.getElementById('bgCanvas');
  const ctx = canvas.getContext('2d');
  let w, h, particles = [], pulses = [];
  const COLORS = ['#ff2244', '#00ff9d', '#a855f7', '#00d4ff'];
  const MAX_PARTICLES = 60, CONNECT_DIST = 140;
  function resize(){ w = canvas.width = window.innerWidth; h = canvas.height = window.innerHeight; }
  resize(); window.addEventListener('resize', resize);
  class Particle{
    constructor(){
      this.x = Math.random()*w; this.y = Math.random()*h;
      this.vx = (Math.random()-.5)*.5; this.vy = (Math.random()-.5)*.5;
      this.r = Math.random()*2+1; this.color = COLORS[Math.floor(Math.random()*COLORS.length)];
      this.alpha = Math.random()*.5+.2;
    }
    update(){ this.x+=this.vx; this.y+=this.vy; if(this.x<0||this.x>w)this.vx*=-1; if(this.y<0||this.y>h)this.vy*=-1; }
    draw(){ ctx.beginPath(); ctx.arc(this.x,this.y,this.r,0,Math.PI*2); ctx.fillStyle=this.color; ctx.globalAlpha=this.alpha; ctx.fill(); ctx.globalAlpha=1; }
  }
  for(let i=0;i<MAX_PARTICLES;i++) particles.push(new Particle());
  function animate(){
    ctx.clearRect(0,0,w,h);
    for(let i=0;i<particles.length;i++){
      for(let j=i+1;j<particles.length;j++){
        const dx=particles[i].x-particles[j].x, dy=particles[i].y-particles[j].y;
        const dist=Math.sqrt(dx*dx+dy*dy);
        if(dist<CONNECT_DIST){
          ctx.beginPath(); ctx.moveTo(particles[i].x,particles[i].y); ctx.lineTo(particles[j].x,particles[j].y);
          ctx.strokeStyle=particles[i].color; ctx.globalAlpha=(1-dist/CONNECT_DIST)*.25; ctx.lineWidth=1; ctx.stroke(); ctx.globalAlpha=1;
        }
      }
    }
    particles.forEach(p=>{p.update();p.draw();});
    pulses.forEach(p=>{
      p.x+=p.vx; p.y+=p.vy; if(p.x<0||p.x>w||p.y<0||p.y>h)p.dead=true;
      ctx.beginPath(); ctx.arc(p.x,p.y,p.r,0,Math.PI*2); ctx.fillStyle=p.color; ctx.globalAlpha=p.alpha; ctx.fill(); ctx.globalAlpha=1;
    });
    pulses = pulses.filter(p=>!p.dead);
    if(Math.random()<.08) pulses.push({x:Math.random()*w,y:Math.random()*h,vx:(Math.random()-.5)*3,vy:(Math.random()-.5)*3,r:Math.random()*2+1.5,color:COLORS[Math.floor(Math.random()*COLORS.length)],alpha:.8});
    requestAnimationFrame(animate);
  }
  animate();
})();

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => document.querySelectorAll(sel);

function esc(t){
  if(t===null||t===undefined) return '';
  return String(t).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#039;');
}
function fmtRp(n){ return 'Rp ' + Number(n||0).toLocaleString('id-ID'); }
function fmtDate(s){
  if(!s) return '-';
  try{ return new Date(s.replace(' ','T') + (s.includes('Z')?'':'Z')).toLocaleString('id-ID',{year:'numeric',month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'}); }
  catch(e){ return s; }
}
function toast(msg, type='success'){
  const t = $('#toast'); t.textContent = msg;
  t.classList.remove('hidden','error','warning');
  if(type==='error') t.classList.add('error');
  else if(type==='warning') t.classList.add('warning');
  clearTimeout(t._timer); t._timer = setTimeout(()=>t.classList.add('hidden'), 4000);
}
function loading(show=true){ $('#loading').classList.toggle('hidden', !show); }

function renderMarkdown(text){
  if(!text) return '';
  const codeBlocks = [];
  let html = text.replace(/```(\w*)\n?([\s\S]*?)```/g, (m,lang,code)=>{
    const i = codeBlocks.length;
    codeBlocks.push(`<pre><code>${esc(code.trim())}</code></pre>`);
    return `__CODE_${i}__`;
  });
  html = esc(html);
  html = html.replace(/__CODE_(\d+)__/g, (m,i)=>codeBlocks[parseInt(i)]);
  html = html.replace(/`([^`\n]+)`/g,'<code>$1</code>');
  html = html.replace(/^### (.*)$/gm,'<h3>$1</h3>');
  html = html.replace(/^## (.*)$/gm,'<h2>$1</h2>');
  html = html.replace(/^# (.*)$/gm,'<h1>$1</h1>');
  html = html.replace(/\*\*([^*]+)\*\*/g,'<strong>$1</strong>');
  html = html.replace(/\*([^*\n]+)\*/g,'<em>$1</em>');
  html = html.replace(/^&gt; (.*)$/gm,'<blockquote>$1</blockquote>');
  html = html.replace(/^[\-\*] (.*)$/gm,'<li>$1</li>');
  html = html.replace(/(<li>[\s\S]*?<\/li>)/g,'<ul>$1</ul>');
  html = html.replace(/<\/ul>\s*<ul>/g,'');
  html = html.split(/\n\n+/).map(p=>{
    p = p.trim(); if(!p) return '';
    if(/^<(h[1-6]|ul|ol|pre|blockquote|li|table|div)/.test(p)) return p;
    return `<p>${p.replace(/\n/g,'<br>')}</p>`;
  }).join('\n');
  return html;
}

const API = {
  token: localStorage.getItem('pegasus_token') || '',
  baseURL: '',
  async request(path, opts={}){
    const headers = { 'Content-Type': 'application/json', ...(opts.headers||{}) };
    if(this.token) headers['Authorization'] = 'Bearer ' + this.token;
    try {
      const r = await fetch(this.baseURL + path, { ...opts, headers });
      const text = await r.text();
      let data; try{ data = JSON.parse(text); } catch { data = { error: text }; }
      if(!r.ok) throw Object.assign(new Error(data.error||`HTTP ${r.status}`), { status: r.status, data });
      return data;
    } catch(e){
      if(e.status===401){ localStorage.removeItem('pegasus_token'); this.token=''; state.user=null; renderAuth(); }
      throw e;
    }
  },
  get(p){ return this.request(p); },
  post(p,body){ return this.request(p,{method:'POST',body:JSON.stringify(body||{})}); },
  del(p){ return this.request(p,{method:'DELETE'}); },
};

const state = { user:null, view:'chat', sessionId:null, sessions:[], messages:[], plans:{}, activeSub:null, balance:0, streaming:false, abortController:null };

function renderAuth(){
  document.getElementById('app').innerHTML = `
    <div class="auth-wrap">
      <div class="auth-box">
        <img src="https://c.top4top.io/p_3925lctl51.jpeg" alt="Logo" class="auth-logo">
        <h1>PegasusMetaSec</h1>
        <p class="auth-subtitle">🛡️ Elite Cybersecurity AI Workspace · v5.0</p>

        <div class="tabs">
          <button id="tabLogin" class="active">Login</button>
          <button id="tabRegister">Register</button>
        </div>

        <form id="authForm" autocomplete="on" novalidate>
          <div class="form-group hidden" id="usernameGroup">
            <label>Username</label>
            <input id="authUsername" type="text" placeholder="min 3 karakter" autocomplete="username" maxlength="32">
          </div>
          <div class="form-group">
            <label>Email</label>
            <input id="authEmail" type="email" placeholder="email@example.com" autocomplete="email" maxlength="120">
          </div>
          <div class="form-group">
            <label>Password</label>
            <input id="authPass" type="password" placeholder="min 8 karakter" autocomplete="current-password" maxlength="128">
          </div>
          <div id="authError" class="alert alert-error hidden"></div>
          <button type="submit" class="btn btn-primary btn-full btn-lg" id="authSubmit">Login</button>
        </form>

        <div style="text-align:center;margin-top:24px;padding-top:20px;border-top:1px solid var(--border);font-size:11px;color:var(--text-muted);line-height:1.8">
          🔒 Dilindungi enkripsi PBKDF2 · Rate-limited · Anti-Brute Force
        </div>
      </div>
    </div>`;

  let mode = 'login';
  const switchAuth = () => {
    $('#tabLogin').classList.toggle('active', mode==='login');
    $('#tabRegister').classList.toggle('active', mode==='register');
    $('#usernameGroup').classList.toggle('hidden', mode==='login');
    $('#authSubmit').textContent = mode==='login' ? 'Login' : 'Daftar Sekarang';
    $('#authError').classList.add('hidden');
  };
  $('#tabLogin').onclick = ()=>{ mode='login'; switchAuth(); };
  $('#tabRegister').onclick = ()=>{ mode='register'; switchAuth(); };

  $('#authForm').onsubmit = async (e) => {
    e.preventDefault();
    const email = $('#authEmail').value.trim().toLowerCase();
    const password = $('#authPass').value;
    const username = $('#authUsername').value.trim();
    const errEl = $('#authError');
    errEl.classList.add('hidden');
    loading(true);
    try {
      const path = mode==='login' ? '/api/auth/login' : '/api/auth/register';
      const body = mode==='login' ? { email, password } : { username, email, password };
      const d = await API.post(path, body);
      API.token = d.token;
      localStorage.setItem('pegasus_token', d.token);
      state.user = d.user;
      await bootstrap();
    } catch(err){
      errEl.textContent = err.message;
      errEl.classList.remove('hidden');
    } finally { loading(false); }
  };
}

async function bootstrap(){
  if(!API.token) return renderAuth();
  loading(true);
  try {
    const me = await API.get('/api/auth/me');
    state.user = me;
    state.activeSub = me.subscription;
    state.balance = me.balance;
    state.plans = await API.get('/api/plans');
    state.sessions = await API.get('/api/sessions').catch(()=>[]);
    renderApp();
  } catch(e){ renderAuth(); }
  finally { loading(false); }
}

function renderApp(){
  const isAdmin = state.user.role === 'admin';
  const subBadge = state.activeSub
    ? `<div class="sub-badge active">● Aktif s/d ${fmtDate(state.activeSub.expires_at)}</div>`
    : `<div class="sub-badge inactive">● Subscription Tidak Aktif</div>`;
  document.getElementById('app').innerHTML = `
    <aside class="sidebar">
      <div class="brand">
        <img src="https://c.top4top.io/p_3925lctl51.jpeg" alt="Logo">
        <div class="brand-text">
          <div class="brand-title">PegasusMetaSec</div>
          <div class="brand-sub">Cyber AI v5.0</div>
        </div>
      </div>
      <button class="nav-btn" data-view="chat"><span class="icon">💬</span> AI Chat</button>
      <button class="nav-btn" data-view="plans"><span class="icon">💎</span> Berlangganan</button>
      <button class="nav-btn" data-view="account"><span class="icon">👤</span> Akun & Saldo</button>
      ${isAdmin ? `<button class="nav-btn" data-view="admin"><span class="icon">🛡️</span> Admin Dashboard</button>` : ''}
      <div class="sidebar-footer">
        ${subBadge}
        <div class="user-email">${esc(state.user.email)}</div>
        <button class="btn btn-secondary btn-full" id="logoutBtn">Logout</button>
      </div>
    </aside>
    <main class="main" id="mainContent"></main>`;
  $$('.nav-btn').forEach(b=>{
    b.onclick = ()=>{ state.view = b.dataset.view; renderApp(); };
    if(b.dataset.view===state.view) b.classList.add('active');
  });
  $('#logoutBtn').onclick = ()=>{
    if(!confirm('Logout sekarang?')) return;
    localStorage.removeItem('pegasus_token'); API.token=''; state.user=null; renderAuth();
  };
  renderView();
}

function renderView(){
  const el = $('#mainContent');
  if(state.view==='chat') renderChat(el);
  else if(state.view==='plans') renderPlans(el);
  else if(state.view==='account') renderAccount(el);
  else if(state.view==='admin') renderAdmin(el);
}

function renderChat(el){
  const hasSub = !!state.activeSub;
  el.innerHTML = `
    <div class="topbar">
      <h2>💬 AI Chat Assistant</h2>
      <div class="user-badge"><span class="dot ${hasSub?'':'inactive'}"></span>${esc(state.user.username||state.user.email)}</div>
    </div>
    ${!hasSub ? `<div class="alert alert-warn">⚠️ <b>Subscription Anda tidak aktif.</b> Silakan berlangganan.<button class="btn btn-primary btn-sm" style="margin-left:auto" onclick="state.view='plans';renderApp();">Lihat Paket</button></div>` : ''}
    <div class="chat-layout">
      <div class="chat-sidebar">
        <h3>💬 Riwayat Chat</h3>
        <button class="btn btn-primary btn-full" id="newChatBtn" style="margin-bottom:12px">＋ New Chat</button>
        <div id="sessionList"></div>
      </div>
      <div class="chat-main">
        <div class="chat-header">
          <span>${state.sessionId ? 'Chat Aktif' : 'Pilih atau buat chat baru'}</span>
          <span style="font-size:11px;color:var(--text-muted)">${state.activeSub ? `Aktif s/d ${fmtDate(state.activeSub.expires_at)}` : 'Tidak aktif'}</span>
        </div>
        <div class="chat-messages" id="chatMessages"></div>
        <div class="chat-input-area">
          <textarea id="chatInput" rows="1" placeholder="Tanya apa saja..." maxlength="8000"></textarea>
          <button class="btn btn-primary" id="sendBtn">➤</button>
        </div>
      </div>
    </div>`;
  $('#newChatBtn').onclick = async ()=>{
    if(!hasSub){ toast('Subscription tidak aktif','error'); state.view='plans'; renderApp(); return; }
    try{
      const d = await API.post('/api/sessions');
      state.sessionId = d.session_id; state.messages = [];
      state.sessions = await API.get('/api/sessions').catch(()=>[]);
      renderChat(el);
    } catch(e){ toast(e.message,'error'); }
  };
  renderSessionList();
  if(state.sessionId) loadMessages();
  $('#sendBtn').onclick = sendChat;
  $('#chatInput').onkeydown = (e)=>{ if(e.key==='Enter'&&!e.shiftKey){ e.preventDefault(); sendChat(); } };
  $('#chatInput').oninput = function(){ this.style.height='auto'; this.style.height=Math.min(this.scrollHeight,120)+'px'; };
}

function renderSessionList(){
  const list = $('#sessionList'); if(!list) return;
  if(!state.sessions.length){ list.innerHTML = '<div style="text-align:center;color:var(--text-muted);font-size:12px;padding:20px">Belum ada chat</div>'; return; }
  list.innerHTML = state.sessions.map(s=>`<div class="session-item ${s.session_id===state.sessionId?'active':''}" onclick="loadSession('${esc(s.session_id)}')">💬 ${esc(s.title||'New Chat')}</div>`).join('');
}
window.loadSession = async (sid)=>{ state.sessionId = sid; await loadMessages(); renderSessionList(); };
async function loadMessages(){
  if(!state.sessionId) return;
  try{ const d = await API.get('/api/sessions/' + encodeURIComponent(state.sessionId)); state.messages = d.messages||[]; renderMessages(); }
  catch(e){ toast(e.message,'error'); }
}
function renderMessages(){
  const box = $('#chatMessages'); if(!box) return;
  box.innerHTML = state.messages.map(m=>`<div class="msg ${m.role==='user'?'user':'assistant'}">${renderMarkdown(m.content)}</div>`).join('');
  box.scrollTop = box.scrollHeight;
}
async function sendChat(){
  if(state.streaming) return;
  const input = $('#chatInput'); const text = input.value.trim(); if(!text) return;
  if(!state.activeSub){ toast('Subscription tidak aktif','error'); return; }
  if(!state.sessionId){ try{ const d = await API.post('/api/sessions'); state.sessionId = d.session_id; } catch(e){ toast(e.message,'error'); return; } }
  input.value=''; input.style.height='auto';
  state.messages.push({role:'user',content:text}); renderMessages();
  const box = $('#chatMessages');
  const aiEl = document.createElement('div'); aiEl.className = 'msg assistant';
  aiEl.innerHTML = '<div class="typing"><span></span><span></span><span></span></div>';
  box.appendChild(aiEl); box.scrollTop = box.scrollHeight;
  state.streaming = true; state.abortController = new AbortController(); $('#sendBtn').disabled = true;
  let full = '';
  try{
    const resp = await fetch('/api/chat',{
      method:'POST',
      headers:{'Content-Type':'application/json','Authorization':'Bearer '+API.token},
      body:JSON.stringify({session_id:state.sessionId,message:text}),
      signal:state.abortController.signal,
    });
    if(!resp.ok){ const j = await resp.json().catch(()=>({})); throw new Error(j.error||'HTTP '+resp.status); }
    const reader = resp.body.getReader(); const decoder = new TextDecoder(); let buffer = '';
    while(true){
      const {done,value} = await reader.read(); if(done) break;
      buffer += decoder.decode(value,{stream:true});
      const lines = buffer.split('\n\n'); buffer = lines.pop();
      for(const block of lines){
        if(!block.startsWith('data: ')) continue;
        try{
          const d = JSON.parse(block.slice(6).trim());
          if(d.type==='chunk'){ full += d.text; aiEl.innerHTML = renderMarkdown(full); box.scrollTop = box.scrollHeight; }
          else if(d.type==='error'){ aiEl.innerHTML = `<div style="color:var(--red)">❌ ${esc(d.error)}</div>`; }
        } catch {}
      }
    }
    state.messages.push({role:'assistant',content:full||'(kosong)'});
  } catch(e){
    if(e.name!=='AbortError') aiEl.innerHTML = `<div style="color:var(--red)">❌ ${esc(e.message)}</div>`;
  } finally { state.streaming=false; $('#sendBtn').disabled=false; state.abortController=null; }
}

function renderPlans(el){
  const plans = state.plans;
  const planFeatures = {
    '1_week':['Unlimited AI Chat','Priority Queue','History Chat','Export Chat'],
    '3_weeks':['Unlimited AI Chat','Priority Queue','History Chat','Export Chat','Priority Support'],
    '1_month':['Unlimited AI Chat','Priority Queue','History Chat','Export Chat','VIP Support','Early Access Features'],
  };
  el.innerHTML = `
    <div class="topbar"><h2>💎 Berlangganan</h2><div class="user-badge"><span class="dot ${state.activeSub?'':'inactive'}"></span>${state.activeSub?'Premium':'Free'}</div></div>
    ${state.activeSub ? `<div class="alert alert-success">✅ <b>Subscription Anda aktif!</b> Berlaku sampai ${fmtDate(state.activeSub.expires_at)} (${esc(state.activeSub.plan_key)})</div>` : `<div class="alert alert-info">ℹ️ Pilih paket di bawah untuk mulai menggunakan AI Chat.</div>`}
    <div class="grid grid-3">
      ${Object.entries(plans).map(([key,p])=>`
        <div class="plan-card ${key==='3_weeks'?'popular':''}">
          ${key==='3_weeks'?'<div class="badge">POPULAR</div>':''}
          <h4>${esc(p.name)}</h4>
          <div class="price">${fmtRp(p.price)}<small>untuk ${p.duration_days} hari · ≈ ${fmtRp(Math.round(p.price/p.duration_days))}/hari</small></div>
          <p>${esc(p.description)}</p>
          <ul class="plan-features">${(planFeatures[key]||[]).map(f=>`<li>${esc(f)}</li>`).join('')}</ul>
          <button class="btn btn-primary btn-full" onclick="buyPlan('${esc(key)}')">💳 Bayar dengan QRIS</button>
        </div>`).join('')}
    </div>`;
}

window.buyPlan = async (planKey)=>{
  try{ loading(true); const d = await API.post('/api/payment/create',{plan:planKey}); showPaymentModal(d); }
  catch(e){ toast(e.message,'error'); } finally { loading(false); }
};

function showPaymentModal(d){
  const root = $('#modalRoot');
  root.innerHTML = `
    <div class="modal" onclick="if(event.target===this)this.remove()">
      <div class="modal-box">
        <button class="modal-close" onclick="document.getElementById('modalRoot').innerHTML=''">✕</button>
        <h3>💳 Pembayaran QRIS</h3>
        <div class="payment-info"><span class="label">Paket</span><span class="value">${esc(d.plan.name)}</span></div>
        <div class="payment-info"><span class="label">Durasi</span><span class="value">${d.plan.duration_days} hari</span></div>
        <div class="payment-info"><span class="label">Total</span><span class="value text-green">${fmtRp(d.amount)}</span></div>
        <div class="payment-info"><span class="label">Reference</span><span class="value font-mono" style="font-size:11px;color:var(--cyan)">${esc(d.reference)}</span></div>
        <div class="qris-box"><img src="${esc(d.qris_url)}" alt="QRIS Code"><div class="qris-label">Scan QRIS dengan aplikasi bank/e-wallet</div></div>
        <div id="payStatus" class="alert alert-warn">⏳ Menunggu pembayaran... Scan QRIS di atas.</div>
        ${d.simulated ? `<div class="alert alert-info" style="font-size:12px">ℹ️ <b>Mode Simulasi:</b> Klik tombol di bawah untuk simulasi.</div><button class="btn btn-green btn-full" id="simulatePayBtn">✅ Simulasi Pembayaran Sukses</button>` : ''}
        <div style="display:flex;gap:10px;margin-top:16px">
          <button class="btn btn-secondary btn-full" onclick="document.getElementById('modalRoot').innerHTML=''">Tutup</button>
          <button class="btn btn-primary btn-full" id="checkPayBtn">🔄 Cek Status</button>
        </div>
      </div>
    </div>`;
  $('#checkPayBtn').onclick = ()=>checkPaymentStatus(d.subscription_id);
  if(d.simulated){
    $('#simulatePayBtn').onclick = async ()=>{
      try{ loading(true); await API.post('/api/payment/simulate-paid/'+d.subscription_id); toast('✅ Pembayaran sukses!'); root.innerHTML=''; await bootstrap(); }
      catch(e){ toast(e.message,'error'); } finally { loading(false); }
    };
  }
  const poll = setInterval(()=>{ if(!$('#payStatus')){ clearInterval(poll); return; } checkPaymentStatus(d.subscription_id, true); }, 5000);
}

async function checkPaymentStatus(subId, silent=false){
  try{
    const d = await API.get('/api/payment/status/'+subId);
    const el = $('#payStatus'); if(!el) return;
    if(d.status==='paid'){
      el.className='alert alert-success'; el.innerHTML='✅ Pembayaran berhasil! Subscription aktif.';
      toast('✅ Pembayaran sukses!');
      setTimeout(async ()=>{ $('#modalRoot').innerHTML=''; await bootstrap(); }, 2000);
    } else if(!silent){ el.className='alert alert-warn'; el.innerHTML='⏳ Masih menunggu pembayaran...'; }
  } catch(e){ if(!silent) toast(e.message,'error'); }
}

async function renderAccount(el){
  el.innerHTML = '<div class="topbar"><h2>👤 Akun & Saldo</h2></div><div class="card">Loading...</div>';
  try{
    const me = await API.get('/api/auth/me');
    state.activeSub = me.subscription; state.balance = me.balance;
    el.innerHTML = `
      <div class="topbar"><h2>👤 Akun & Saldo</h2></div>
      <div class="grid grid-3">
        <div class="stat highlight"><div class="num">${fmtRp(me.balance)}</div><div class="lbl">💰 Saldo</div></div>
        <div class="stat"><div class="num">${me.subscription?'AKTIF':'TIDAK'}</div><div class="lbl">📅 Subscription</div></div>
        <div class="stat"><div class="num">${esc(me.role.toUpperCase())}</div><div class="lbl">🔑 Role</div></div>
      </div>
      <div class="card" style="margin-top:20px">
        <h3>📋 Detail Akun</h3>
        <div class="table-wrap"><table><tbody>
          <tr><td style="color:var(--text-muted);width:180px">Username</td><td><b>${esc(me.username)}</b></td></tr>
          <tr><td style="color:var(--text-muted)">Email</td><td>${esc(me.email)}</td></tr>
          <tr><td style="color:var(--text-muted)">Role</td><td><span class="badge-status badge-paid">${esc(me.role)}</span></td></tr>
          <tr><td style="color:var(--text-muted)">Subscription</td><td>${me.subscription?`<span class="badge-status badge-paid">AKTIF</span> s/d ${fmtDate(me.subscription.expires_at)}`:'<span class="badge-status badge-expired">TIDAK AKTIF</span>'}</td></tr>
          <tr><td style="color:var(--text-muted)">Saldo</td><td><b class="text-green">${fmtRp(me.balance)}</b></td></tr>
        </tbody></table></div>
      </div>`;
  } catch(e){ el.innerHTML = `<div class="alert alert-error">Error: ${esc(e.message)}</div>`; }
}

async function renderAdmin(el){
  el.innerHTML = `<div class="topbar"><h2>🛡️ Admin Dashboard</h2></div><div class="card" style="text-align:center"><div class="spinner"></div><div style="margin-top:12px;color:var(--text-muted)">Loading dashboard...</div></div>`;
  try{
    const [stats,users,subs,audit] = await Promise.all([
      API.get('/api/admin/stats').catch(()=>({})),
      API.get('/api/admin/users').catch(()=>[]),
      API.get('/api/admin/subscriptions').catch(()=>[]),
      API.get('/api/admin/audit').catch(()=>[]),
    ]);
    el.innerHTML = `
      <div class="topbar"><h2>🛡️ Admin Dashboard</h2><div class="user-badge"><span class="dot"></span>${esc(state.user.email)}</div></div>
      <div class="grid grid-4">
        <div class="stat"><div class="num">${stats.users||0}</div><div class="lbl">👥 Total User</div></div>
        <div class="stat"><div class="num">${stats.sessions||0}</div><div class="lbl">💬 Total Chat</div></div>
        <div class="stat"><div class="num">${stats.paid_subscriptions||0}</div><div class="lbl">💳 Paid Subs</div></div>
        <div class="stat highlight"><div class="num">${fmtRp(stats.total_revenue||0)}</div><div class="lbl">💰 Revenue</div></div>
      </div>
      <div class="card">
        <h3>💳 Subscriptions (Terbaru)</h3>
        <div class="table-wrap" style="max-height:500px;overflow-y:auto">
          <table><thead><tr><th>ID</th><th>User</th><th>Plan</th><th>Amount</th><th>Status</th><th>Ref</th><th>Dibuat</th><th>Aksi</th></tr></thead>
          <tbody>${subs.length?subs.slice(0,100).map(s=>`
            <tr>
              <td>#${s.id}</td><td>${s.user_id}</td><td>${esc(s.plan_key)}</td>
              <td><b>${fmtRp(s.amount)}</b></td>
              <td><span class="badge-status badge-${esc(s.status)}">${esc(s.status)}</span></td>
              <td style="font-size:11px;font-family:'JetBrains Mono',monospace">${esc(s.qris_ref||'-')}</td>
              <td style="font-size:11px">${fmtDate(s.created_at)}</td>
              <td>${s.status!=='paid'?`<button class="btn btn-green btn-sm" onclick="adminApprove(${s.id})">✅ Approve</button>`:'✅ Paid'}</td>
            </tr>`).join(''):'<tr><td colspan="8" style="text-align:center;color:var(--text-muted)">Belum ada subscription</td></tr>'}</tbody></table>
        </div>
      </div>
      <div class="card">
        <h3>👥 Users</h3>
        <div class="table-wrap" style="max-height:400px;overflow-y:auto">
          <table><thead><tr><th>ID</th><th>Username</th><th>Email</th><th>Role</th><th>Subscription</th><th>Saldo</th><th>Dibuat</th></tr></thead>
          <tbody>${users.length?users.map(u=>`
            <tr>
              <td>#${u.id}</td><td><b>${esc(u.username)}</b></td><td style="font-size:11px">${esc(u.email||'-')}</td>
              <td><span class="badge-status badge-${u.role==='admin'?'paid':'pending'}">${esc(u.role)}</span></td>
              <td>${u.subscription?'<span class="badge-status badge-paid">AKTIF</span>':'<span class="badge-status badge-expired">TIDAK</span>'}</td>
              <td>${fmtRp(u.balance)}</td><td style="font-size:11px">${fmtDate(u.created_at)}</td>
            </tr>`).join(''):'<tr><td colspan="7" style="text-align:center;color:var(--text-muted)">Belum ada user</td></tr>'}</tbody></table>
        </div>
      </div>
      <div class="card">
        <h3>📜 Audit Log (50 terbaru)</h3>
        <div class="table-wrap" style="max-height:400px;overflow-y:auto">
          <table><thead><tr><th>Waktu</th><th>User</th><th>Aksi</th><th>Detail</th><th>IP</th></tr></thead>
          <tbody>${audit.length?audit.slice(0,50).map(a=>`
            <tr>
              <td style="font-size:11px;white-space:nowrap">${fmtDate(a.created_at)}</td>
              <td>${a.user_id||'-'}</td>
              <td style="color:var(--cyan);font-weight:700">${esc(a.action)}</td>
              <td style="font-size:11px">${esc(a.detail)}</td>
              <td style="font-size:11px;font-family:'JetBrains Mono',monospace">${esc(a.ip||'-')}</td>
            </tr>`).join(''):'<tr><td colspan="5" style="text-align:center;color:var(--text-muted)">Belum ada audit log</td></tr>'}</tbody></table>
        </div>
      </div>`;
  } catch(e){ el.innerHTML = `<div class="alert alert-error">Error: ${esc(e.message)}</div>`; }
}

window.adminApprove = async (subId)=>{
  if(!confirm('Approve subscription #'+subId+'?')) return;
  try{ loading(true); await API.post('/api/admin/approve/'+subId); toast('✅ Subscription approved!'); await renderAdmin($('#mainContent')); }
  catch(e){ toast(e.message,'error'); } finally { loading(false); }
};

document.addEventListener('keydown', (e)=>{
  if((e.ctrlKey||e.metaKey)&&e.key==='k'){ e.preventDefault(); if(state.user&&state.view==='chat'){ const btn=$('#newChatBtn'); if(btn) btn.click(); } }
  if(e.key==='Escape'){ $$('.modal').forEach(m=>m.remove()); }
});

bootstrap();
</script>
</body>
</html>"""


@app.route("/")
def index():
    return FRONTEND_HTML


@app.route("/favicon.ico")
def favicon():
    return "", 204


def handler(environ, start_response):
    return app(environ, start_response)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
