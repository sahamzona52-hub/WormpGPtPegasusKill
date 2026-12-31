import os
import sys
import json
import secrets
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
)
from api.payment import create_qris_payment, check_payment_status

app = Flask(__name__)
CORS(app, resources={r"/*": {"origins": "*"}}, allow_headers=["Content-Type", "Authorization"])

db = DB()
cfg = dict(DEFAULT_CONFIG)


def _seed_admin():
    existing = db.get_user_by_email(ADMIN_EMAIL)
    if not existing:
        uid = db.create_user(ADMIN_USERNAME, ADMIN_EMAIL, hash_password(ADMIN_PASS), role="admin")
        if uid:
            print(f"[INIT] Admin created: {ADMIN_EMAIL} / {ADMIN_PASS}")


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


# ═══════════════════════════════════════════════════════════════
#  AUTH ROUTES
# ═══════════════════════════════════════════════════════════════
@app.route("/api/auth/register", methods=["POST"])
def api_register():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = (data.get("password") or "").strip()

    if len(username) < 3:
        return jsonify({"error": "Username minimal 3 karakter"}), 400
    if not validate_email(email):
        return jsonify({"error": "Email tidak valid"}), 400
    if len(password) < 6:
        return jsonify({"error": "Password minimal 6 karakter"}), 400
    if db.get_user_by_email(email):
        return jsonify({"error": "Email sudah terdaftar"}), 409
    if db.get_user_by_username(username):
        return jsonify({"error": "Username sudah dipakai"}), 409

    uid = db.create_user(username, email, hash_password(password), role="user")
    if not uid:
        return jsonify({"error": "Registrasi gagal"}), 500

    token = make_token(uid, "user", email)
    db.log_action(uid, "register", f"User {username} ({email}) registered", request.remote_addr)
    return jsonify({
        "ok": True,
        "token": token,
        "user": {"id": uid, "username": username, "email": email, "role": "user"},
    })


@app.route("/api/auth/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = (data.get("password") or "").strip()

    user = db.get_user_by_email(email)
    if not user or not verify_password(password, user["password_hash"]):
        return jsonify({"error": "Email atau password salah"}), 401

    token = make_token(user["id"], user["role"], user["email"])
    db.log_action(user["id"], "login", f"User {user['email']} logged in", request.remote_addr)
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
        request.remote_addr,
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
            f"Auto-confirmed ref {sub['qris_ref']}", request.remote_addr,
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
                db.log_action(s["user_id"], "payment_callback", f"Callback paid ref {reference}", request.remote_addr)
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
    db.log_action(sub["user_id"], "payment_simulate", f"Simulated paid sub {sub_id}", request.remote_addr)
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
    sid = data.get("session_id")
    message = (data.get("message") or "").strip()
    if not sid or not message:
        return jsonify({"error": "session_id dan message wajib"}), 400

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
        f"Approved sub {sub_id} for user {sub['user_id']}", request.remote_addr,
    )
    return jsonify({"ok": True, "subscription": updated})


@app.route("/api/admin/balance", methods=["POST"])
@require_admin
def api_admin_balance():
    data = request.get_json(silent=True) or {}
    user_id = data.get("user_id")
    amount = int(data.get("amount", 0))
    if not user_id or amount == 0:
        return jsonify({"error": "user_id dan amount wajib"}), 400
    db.add_balance(user_id, amount)
    db.log_action(
        g.user["user_id"], "admin_balance",
        f"Adjusted balance user {user_id} by {amount}", request.remote_addr,
    )
    return jsonify({"ok": True, "balance": db.get_balance(user_id)})


@app.route("/api/admin/audit")
@require_admin
def api_admin_audit():
    return jsonify(db.list_audit(limit=200))


# ═══════════════════════════════════════════════════════════════
#  FRONTEND
# ═══════════════════════════════════════════════════════════════
@app.route("/")
def index():
    return FRONTEND_HTML


@app.route("/favicon.ico")
def favicon():
    return "", 204


FRONTEND_HTML = r"""<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>PegasusMetaSec — Cybersecurity AI</title>
<link rel="icon" href="https://c.top4top.io/p_3925lctl51.jpeg">
<style>
:root{
  --bg:#06060a;--bg2:#0d0d14;--bg3:#14141f;--border:#1e1e2e;
  --red:#ff2244;--green:#00ff9d;--cyan:#00d4ff;--purple:#a855f7;
  --text:#f0f0f8;--dim:#a0a0b8;--muted:#606078;
}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Inter',system-ui,sans-serif;background:var(--bg);color:var(--text);min-height:100vh;overflow-x:hidden}
body::before{content:'';position:fixed;inset:0;z-index:0;pointer-events:none;
  background:radial-gradient(circle at 20% 20%,rgba(255,34,68,.10),transparent 40%),
             radial-gradient(circle at 80% 80%,rgba(0,255,157,.10),transparent 40%);
  animation:glow 8s ease-in-out infinite}
@keyframes glow{0%,100%{opacity:.7}50%{opacity:1}}
#app{position:relative;z-index:1;display:flex;min-height:100vh}
.sidebar{width:280px;background:rgba(13,13,20,.9);backdrop-filter:blur(20px);border-right:1px solid var(--border);
  display:flex;flex-direction:column;flex-shrink:0;padding:20px}
.brand{display:flex;align-items:center;gap:12px;margin-bottom:24px}
.brand img{width:44px;height:44px;border-radius:50%;border:2px solid var(--red);box-shadow:0 0 20px rgba(255,34,68,.4)}
.brand h1{font-size:16px;font-weight:900;background:linear-gradient(135deg,var(--red),var(--green));
  -webkit-background-clip:text;-webkit-text-fill-color:transparent}
.brand p{font-size:9px;color:var(--muted);text-transform:uppercase;letter-spacing:1.5px}
.nav-btn{width:100%;padding:12px 14px;background:transparent;color:var(--dim);border:1px solid var(--border);
  border-radius:10px;text-align:left;cursor:pointer;font-size:13px;font-weight:600;margin-bottom:6px;
  transition:all .2s;display:flex;align-items:center;gap:10px;font-family:inherit}
.nav-btn:hover{background:var(--bg3);color:var(--green);border-color:var(--green);transform:translateX(3px)}
.nav-btn.active{background:rgba(255,34,68,.1);color:var(--red);border-color:var(--red)}
.main{flex:1;padding:24px;overflow-y:auto;max-height:100vh}
.topbar{display:flex;align-items:center;justify-content:space-between;margin-bottom:24px;
  padding:16px 20px;background:rgba(13,13,20,.8);backdrop-filter:blur(20px);border:1px solid var(--border);border-radius:14px}
.topbar h2{font-size:18px;font-weight:800}
.user-badge{display:flex;align-items:center;gap:10px;padding:8px 14px;background:var(--bg3);
  border-radius:999px;border:1px solid var(--border);font-size:12px;font-weight:600}
.user-badge .dot{width:8px;height:8px;border-radius:50%;background:var(--green);box-shadow:0 0 10px var(--green)}
.card{background:rgba(13,13,20,.8);backdrop-filter:blur(20px);border:1px solid var(--border);border-radius:16px;padding:24px;margin-bottom:20px}
.card h3{font-size:15px;font-weight:700;margin-bottom:16px;color:var(--green)}
.grid{display:grid;gap:16px}
.grid-3{grid-template-columns:repeat(auto-fit,minmax(260px,1fr))}
.grid-4{grid-template-columns:repeat(auto-fit,minmax(180px,1fr))}
.stat{padding:20px;background:var(--bg3);border:1px solid var(--border);border-radius:14px;text-align:center}
.stat .num{font-size:28px;font-weight:900;background:linear-gradient(135deg,var(--red),var(--green));
  -webkit-background-clip:text;-webkit-text-fill-color:transparent;margin-bottom:4px}
.stat .lbl{font-size:10px;color:var(--muted);text-transform:uppercase;letter-spacing:1px;font-weight:800}
.plan-card{padding:24px;background:linear-gradient(135deg,rgba(20,20,31,.9),rgba(13,13,20,.9));
  border:2px solid var(--border);border-radius:16px;transition:all .3s;position:relative;overflow:hidden}
.plan-card:hover{border-color:var(--green);transform:translateY(-4px);box-shadow:0 12px 36px rgba(0,255,157,.2)}
.plan-card.popular{border-color:var(--red);box-shadow:0 0 24px rgba(255,34,68,.25)}
.plan-card .badge{position:absolute;top:12px;right:12px;background:var(--red);color:#fff;
  padding:4px 10px;border-radius:999px;font-size:10px;font-weight:800;letter-spacing:1px}
.plan-card h4{font-size:16px;font-weight:800;margin-bottom:8px}
.plan-card .price{font-size:28px;font-weight:900;color:var(--green);margin:12px 0}
.plan-card .price small{font-size:12px;color:var(--dim);font-weight:500}
.plan-card p{font-size:12px;color:var(--dim);margin-bottom:16px;line-height:1.6}
.btn{padding:12px 24px;border-radius:10px;border:none;font-size:13px;font-weight:700;cursor:pointer;
  transition:all .25s;font-family:inherit;display:inline-flex;align-items:center;justify-content:center;gap:8px}
.btn-primary{background:linear-gradient(135deg,var(--red),#cc0022);color:#fff;box-shadow:0 4px 18px rgba(255,34,68,.4)}
.btn-primary:hover{transform:translateY(-2px);box-shadow:0 8px 28px rgba(255,34,68,.5)}
.btn-green{background:linear-gradient(135deg,var(--green),#00cc7a);color:var(--bg);box-shadow:0 4px 18px rgba(0,255,157,.4)}
.btn-green:hover{transform:translateY(-2px);box-shadow:0 8px 28px rgba(0,255,157,.5)}
.btn-secondary{background:var(--bg3);color:var(--text);border:1px solid var(--border)}
.btn-secondary:hover{background:#1a1a28;border-color:var(--green);color:var(--green)}
.btn:disabled{opacity:.5;cursor:not-allowed;transform:none!important}
.btn-full{width:100%}
input,textarea,select{width:100%;padding:12px 16px;background:var(--bg3);border:1px solid var(--border);
  border-radius:10px;color:var(--text);font-family:inherit;font-size:13px;outline:none;transition:all .25s}
input:focus,textarea:focus,select:focus{border-color:var(--green);box-shadow:0 0 0 3px rgba(0,255,157,.15)}
label{display:block;font-size:11px;font-weight:800;color:var(--green);text-transform:uppercase;
  letter-spacing:1px;margin-bottom:8px}
.form-group{margin-bottom:16px}
.auth-wrap{display:flex;align-items:center;justify-content:center;min-height:100vh;padding:20px}
.auth-box{width:100%;max-width:420px;padding:36px;background:rgba(13,13,20,.95);backdrop-filter:blur(24px);
  border:1px solid var(--border);border-radius:20px;box-shadow:0 20px 60px rgba(0,0,0,.6)}
.auth-box h1{text-align:center;font-size:24px;font-weight:900;margin-bottom:8px;
  background:linear-gradient(135deg,var(--red),var(--green));-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.auth-box p{text-align:center;color:var(--dim);font-size:12px;margin-bottom:28px}
.tabs{display:flex;gap:8px;margin-bottom:20px;background:var(--bg3);padding:6px;border-radius:12px}
.tabs button{flex:1;padding:10px;background:transparent;border:none;color:var(--dim);font-weight:700;
  font-size:13px;cursor:pointer;border-radius:8px;transition:all .2s;font-family:inherit}
.tabs button.active{background:var(--red);color:#fff}
.modal{position:fixed;inset:0;background:rgba(0,0,0,.85);backdrop-filter:blur(10px);z-index:1000;
  display:flex;align-items:center;justify-content:center;padding:20px}
.modal-box{width:100%;max-width:520px;max-height:90vh;overflow-y:auto;padding:28px;background:var(--bg2);
  border:1px solid var(--border);border-radius:16px;box-shadow:0 20px 60px rgba(0,0,0,.8)}
.modal-box h3{margin-bottom:16px;color:var(--green)}
.qris-box{text-align:center;padding:20px;background:#fff;border-radius:16px;margin:16px 0}
.qris-box img{max-width:280px;width:100%;display:block;margin:0 auto}
.alert{padding:12px 16px;border-radius:10px;font-size:13px;margin-bottom:16px;border-left:3px solid}
.alert-error{background:rgba(255,34,68,.1);border-color:var(--red);color:#ff8899}
.alert-success{background:rgba(0,255,157,.1);border-color:var(--green);color:#88ffcc}
.alert-info{background:rgba(0,212,255,.1);border-color:var(--cyan);color:#88ddff}
.alert-warn{background:rgba(255,170,0,.1);border-color:#ffaa00;color:#ffdd88}
.typing{display:inline-flex;gap:4px}
.typing span{width:7px;height:7px;border-radius:50%;background:var(--red);animation:bounce 1.4s infinite}
.typing span:nth-child(2){animation-delay:.15s}
.typing span:nth-child(3){animation-delay:.3s}
@keyframes bounce{0%,60%,100%{transform:translateY(0);opacity:.4}30%{transform:translateY(-6px);opacity:1}}
.toast{position:fixed;bottom:24px;right:24px;padding:14px 20px;background:var(--bg3);border:1px solid var(--green);
  border-left:3px solid var(--green);border-radius:12px;font-size:13px;font-weight:600;z-index:2000;
  box-shadow:0 12px 36px rgba(0,0,0,.8);animation:slideIn .3s}
.toast.error{border-color:var(--red);border-left-color:var(--red)}
@keyframes slideIn{from{transform:translateX(400px);opacity:0}to{transform:translateX(0);opacity:1}}
.hidden{display:none!important}
table{width:100%;border-collapse:collapse;font-size:12px}
th,td{padding:10px;text-align:left;border-bottom:1px solid var(--border)}
th{color:var(--green);font-size:10px;text-transform:uppercase;letter-spacing:1px}
tr:hover{background:var(--bg3)}
.badge-status{padding:3px 10px;border-radius:999px;font-size:10px;font-weight:800}
.badge-paid{background:rgba(0,255,157,.15);color:var(--green)}
.badge-pending{background:rgba(255,170,0,.15);color:#ffaa00}
@media(max-width:768px){
  #app{flex-direction:column}
  .sidebar{width:100%;flex-direction:row;overflow-x:auto;padding:12px}
  .brand{margin-bottom:0;margin-right:12px}
  .nav-btn{margin-bottom:0;margin-right:6px;white-space:nowrap;width:auto}
  .main{padding:16px}
}
</style>
</head>
<body>
<div id="app"></div>
<div id="modalRoot"></div>
<div id="toast" class="toast hidden"></div>

<script>
const API = {
  token: localStorage.getItem('pegasus_token') || '',
  async request(path, opts = {}) {
    const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
    if (this.token) headers['Authorization'] = 'Bearer ' + this.token;
    try {
      const r = await fetch(path, { ...opts, headers });
      const text = await r.text();
      let data; try { data = JSON.parse(text); } catch { data = { error: text }; }
      if (!r.ok) throw Object.assign(new Error(data.error || 'Request failed'), { status: r.status, data });
      return data;
    } catch (e) {
      if (e.status === 401) { localStorage.removeItem('pegasus_token'); this.token = ''; state.user = null; renderAuth(); }
      throw e;
    }
  },
  get(p) { return this.request(p); },
  post(p, body) { return this.request(p, { method: 'POST', body: JSON.stringify(body || {}) }); },
  del(p) { return this.request(p, { method: 'DELETE' }); },
};

const state = {
  user: null, view: 'chat', sessionId: null, sessions: [],
  messages: [], plans: {}, activeSub: null, balance: 0, streaming: false,
};

function toast(msg, err) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.classList.remove('hidden');
  t.classList.toggle('error', !!err);
  clearTimeout(t._timer);
  t._timer = setTimeout(() => t.classList.add('hidden'), 4000);
}
function esc(t) { return String(t ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }
function fmtRp(n) { return 'Rp ' + Number(n || 0).toLocaleString('id-ID'); }
function fmtDate(s) { try { return new Date(s.replace(' ','T') + 'Z').toLocaleString('id-ID'); } catch { return s || '-'; } }

// ═══ AUTH VIEW ═══
function renderAuth() {
  document.getElementById('app').innerHTML = `
    <div class="auth-wrap">
      <div class="auth-box">
        <h1>PegasusMetaSec</h1>
        <p>Cybersecurity AI Workspace · v5.0</p>
        <div class="tabs">
          <button id="tabLogin" class="active">Login</button>
          <button id="tabRegister">Register</button>
        </div>
        <form id="authForm">
          <div class="form-group" id="usernameGroup" style="display:none">
            <label>Username</label>
            <input id="authUsername" type="text" placeholder="min 3 karakter">
          </div>
          <div class="form-group">
            <label>Email</label>
            <input id="authEmail" type="email" placeholder="email@example.com" autocomplete="email">
          </div>
          <div class="form-group">
            <label>Password</label>
            <input id="authPass" type="password" placeholder="min 6 karakter" autocomplete="current-password">
          </div>
          <div id="authError" class="alert alert-error hidden"></div>
          <button type="submit" class="btn btn-primary btn-full" id="authSubmit">Login</button>
        </form>
        <div style="text-align:center;margin-top:20px;font-size:11px;color:var(--muted)">
          Admin default: <b style="color:var(--green)">admin@pegasus.com / Admin@123456</b>
        </div>
      </div>
    </div>`;
  let mode = 'login';
  document.getElementById('tabLogin').onclick = () => { mode = 'login'; switchAuth(); };
  document.getElementById('tabRegister').onclick = () => { mode = 'register'; switchAuth(); };
  function switchAuth() {
    document.getElementById('tabLogin').classList.toggle('active', mode === 'login');
    document.getElementById('tabRegister').classList.toggle('active', mode === 'register');
    document.getElementById('usernameGroup').style.display = mode === 'register' ? 'block' : 'none';
    document.getElementById('authSubmit').textContent = mode === 'login' ? 'Login' : 'Daftar';
    document.getElementById('authError').classList.add('hidden');
  }
  document.getElementById('authForm').onsubmit = async (e) => {
    e.preventDefault();
    const email = document.getElementById('authEmail').value.trim();
    const password = document.getElementById('authPass').value;
    const username = document.getElementById('authUsername').value.trim();
    const errEl = document.getElementById('authError');
    errEl.classList.add('hidden');
    try {
      const path = mode === 'login' ? '/api/auth/login' : '/api/auth/register';
      const body = mode === 'login' ? { email, password } : { username, email, password };
      const d = await API.post(path, body);
      API.token = d.token;
      localStorage.setItem('pegasus_token', d.token);
      state.user = d.user;
      await bootstrap();
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove('hidden');
    }
  };
}

// ═══ BOOTSTRAP ═══
async function bootstrap() {
  if (!API.token) return renderAuth();
  try {
    const me = await API.get('/api/auth/me');
    state.user = me;
    state.activeSub = me.subscription;
    state.balance = me.balance;
    state.plans = await API.get('/api/plans');
    state.sessions = await API.get('/api/sessions').catch(() => []);
    renderApp();
  } catch (e) { renderAuth(); }
}

// ═══ MAIN APP ═══
function renderApp() {
  const isAdmin = state.user.role === 'admin';
  const subBadge = state.activeSub
    ? `<span style="color:var(--green)">● Aktif s/d ${fmtDate(state.activeSub.expires_at)}</span>`
    : `<span style="color:var(--red)">● Tidak Aktif</span>`;
  document.getElementById('app').innerHTML = `
    <aside class="sidebar">
      <div class="brand">
        <img src="https://c.top4top.io/p_3925lctl51.jpeg" alt="Logo">
        <div><h1>PegasusMetaSec</h1><p>Cyber AI v5.0</p></div>
      </div>
      <button class="nav-btn" data-view="chat">💬 Chat</button>
      <button class="nav-btn" data-view="plans">💎 Berlangganan</button>
      <button class="nav-btn" data-view="account">👤 Akun & Saldo</button>
      ${isAdmin ? '<button class="nav-btn" data-view="admin">Admin Dashboard</button>' : ''}
      <div style="margin-top:auto;padding-top:16px;border-top:1px solid var(--border)">
        <div style="font-size:11px;color:var(--muted);margin-bottom:10px">${subBadge}</div>
        <div style="font-size:12px;color:var(--dim);margin-bottom:10px">${esc(state.user.email)}</div>
        <button class="btn btn-secondary btn-full" id="logoutBtn">Logout</button>
      </div>
    </aside>
    <main class="main" id="mainContent"></main>`;
  document.querySelectorAll('.nav-btn').forEach(b => {
    b.onclick = () => { state.view = b.dataset.view; renderApp(); };
    if (b.dataset.view === state.view) b.classList.add('active');
  });
  document.getElementById('logoutBtn').onclick = () => {
    localStorage.removeItem('pegasus_token'); API.token = ''; state.user = null;
    renderAuth();
  };
  renderView();
}

function renderView() {
  const el = document.getElementById('mainContent');
  if (state.view === 'chat') renderChat(el);
  else if (state.view === 'plans') renderPlans(el);
  else if (state.view === 'account') renderAccount(el);
  else if (state.view === 'admin') renderAdmin(el);
}

// ═══ CHAT VIEW ═══
function renderChat(el) {
  const hasSub = !!state.activeSub;
  el.innerHTML = `
    <div class="topbar">
      <h2>💬 AI Chat</h2>
      <div class="user-badge">
        <span class="dot" style="background:${hasSub ? 'var(--green)' : 'var(--red)'}"></span>
        ${esc(state.user.username || state.user.email)}
      </div>
    </div>
    ${!hasSub ? `
      <div class="alert alert-warn">
        ⚠️ Subscription Anda tidak aktif. Silakan berlangganan untuk menggunakan AI chat.
        <button class="btn btn-primary" style="margin-left:12px;padding:6px 14px;font-size:12px" onclick="state.view='plans';renderApp();">Lihat Paket</button>
      </div>` : ''}
    <div class="grid" style="grid-template-columns:280px 1fr;gap:16px;align-items:start">
      <div class="card" style="padding:16px">
        <h3 style="margin-bottom:12px;font-size:13px">Riwayat Chat</h3>
        <button class="btn btn-primary btn-full" id="newChatBtn" style="margin-bottom:12px">＋ New Chat</button>
        <div id="sessionList"></div>
      </div>
      <div class="card" style="display:flex;flex-direction:column;height:70vh;padding:0;overflow:hidden">
        <div id="chatHeader" style="padding:16px;border-bottom:1px solid var(--border);font-weight:700;font-size:13px">
          ${state.sessionId ? 'Chat Aktif' : 'Pilih atau buat chat baru'}
        </div>
        <div id="chatMessages" style="flex:1;overflow-y:auto;padding:20px;display:flex;flex-direction:column;gap:16px"></div>
        <div style="padding:16px;border-top:1px solid var(--border);display:flex;gap:10px">
          <textarea id="chatInput" rows="1" placeholder="Tanya apa saja..." style="resize:none;max-height:120px"></textarea>
          <button class="btn btn-primary" id="sendBtn">➤</button>
        </div>
      </div>
    </div>`;
  document.getElementById('newChatBtn').onclick = async () => {
    if (!hasSub) { toast('Subscription tidak aktif', true); return; }
    const d = await API.post('/api/sessions');
    state.sessionId = d.session_id;
    state.messages = [];
    state.sessions = await API.get('/api/sessions').catch(() => []);
    renderChat(el);
  };
  renderSessionList();
  if (state.sessionId) loadMessages();
  document.getElementById('sendBtn').onclick = sendChat;
  document.getElementById('chatInput').onkeydown = (e) => {
    if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendChat(); }
  };
}

function renderSessionList() {
  const list = document.getElementById('sessionList');
  if (!list) return;
  if (!state.sessions.length) {
    list.innerHTML = '<div style="text-align:center;color:var(--muted);font-size:12px;padding:20px">Belum ada chat</div>';
    return;
  }
  list.innerHTML = state.sessions.map(s => `
    <div style="padding:10px;border-radius:8px;cursor:pointer;font-size:12px;margin-bottom:4px;
      background:${s.session_id === state.sessionId ? 'rgba(255,34,68,.15)' : 'var(--bg3)'};
      color:${s.session_id === state.sessionId ? 'var(--red)' : 'var(--dim)'};
      border:1px solid ${s.session_id === state.sessionId ? 'var(--red)' : 'transparent'}"
      onclick="loadSession('${s.session_id}')">
      💬 ${esc(s.title || 'New Chat')}
    </div>`).join('');
}

window.loadSession = async (sid) => {
  state.sessionId = sid;
  await loadMessages();
  document.querySelectorAll('#sessionList > div').forEach(d => {
    const active = d.getAttribute('onclick').includes(sid);
    d.style.background = active ? 'rgba(255,34,68,.15)' : 'var(--bg3)';
    d.style.color = active ? 'var(--red)' : 'var(--dim)';
    d.style.borderColor = active ? 'var(--red)' : 'transparent';
  });
};

async function loadMessages() {
  if (!state.sessionId) return;
  const d = await API.get('/api/sessions/' + state.sessionId);
  state.messages = d.messages || [];
  renderMessages();
}

function renderMessages() {
  const box = document.getElementById('chatMessages');
  if (!box) return;
  box.innerHTML = state.messages.map(m => `
    <div style="max-width:85%;padding:12px 16px;border-radius:12px;font-size:13px;line-height:1.7;word-wrap:break-word;
      align-self:${m.role === 'user' ? 'flex-end' : 'flex-start'};
      background:${m.role === 'user' ? 'var(--red)' : 'var(--bg3)'};
      color:${m.role === 'user' ? '#fff' : 'var(--text)'};
      border:1px solid ${m.role === 'user' ? 'transparent' : 'var(--border)'}">
      ${esc(m.content).replace(/\n/g, '<br>')}
    </div>`).join('');
  box.scrollTop = box.scrollHeight;
}

async function sendChat() {
  if (state.streaming) return;
  const input = document.getElementById('chatInput');
  const text = input.value.trim();
  if (!text) return;
  if (!state.sessionId) {
    const d = await API.post('/api/sessions');
    state.sessionId = d.session_id;
  }
  if (!state.activeSub) { toast('Subscription tidak aktif', true); return; }
  input.value = '';
  state.messages.push({ role: 'user', content: text });
  renderMessages();
  const box = document.getElementById('chatMessages');
  const aiEl = document.createElement('div');
  aiEl.style.cssText = 'max-width:85%;padding:12px 16px;border-radius:12px;background:var(--bg3);border:1px solid var(--border);font-size:13px;line-height:1.7;align-self:flex-start';
  aiEl.innerHTML = '<div class="typing"><span></span><span></span><span></span></div>';
  box.appendChild(aiEl);
  box.scrollTop = box.scrollHeight;
  state.streaming = true;
  let full = '';
  try {
    const resp = await fetch('/api/chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + API.token },
      body: JSON.stringify({ session_id: state.sessionId, message: text }),
    });
    if (!resp.ok) {
      const j = await resp.json().catch(() => ({}));
      throw new Error(j.error || 'HTTP ' + resp.status);
    }
    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split('\n\n');
      buffer = lines.pop();
      for (const block of lines) {
        if (!block.startsWith('data: ')) continue;
        try {
          const d = JSON.parse(block.slice(6).trim());
          if (d.type === 'chunk') {
            full += d.text;
            aiEl.innerHTML = esc(full).replace(/\n/g, '<br>');
            box.scrollTop = box.scrollHeight;
          } else if (d.type === 'error') {
            aiEl.innerHTML = '<div style="color:var(--red)">❌ ' + esc(d.error) + '</div>';
          }
        } catch {}
      }
    }
    state.messages.push({ role: 'assistant', content: full || '(kosong)' });
    state.streaming = false;
  } catch (e) {
    aiEl.innerHTML = '<div style="color:var(--red)">❌ ' + esc(e.message) + '</div>';
    state.streaming = false;
  }
}

// ═══ PLANS VIEW ═══
function renderPlans(el) {
  const plans = state.plans;
  el.innerHTML = `
    <div class="topbar"><h2>💎 Berlangganan</h2></div>
    ${state.activeSub ? `<div class="alert alert-success">✅ Subscription aktif sampai <b>${fmtDate(state.activeSub.expires_at)}</b></div>` : ''}
    <div class="grid grid-3">
      ${Object.entries(plans).map(([key, p]) => `
        <div class="plan-card ${key === '3_weeks' ? 'popular' : ''}">
          ${key === '3_weeks' ? '<div class="badge">POPULAR</div>' : ''}
          <h4>${esc(p.name)}</h4>
          <div class="price">${fmtRp(p.price)}<small> / ${p.duration_days} hari</small></div>
          <p>${esc(p.description)}</p>
          <button class="btn btn-primary btn-full" onclick="buyPlan('${key}')">Bayar dengan QRIS</button>
        </div>`).join('')}
    </div>
    <div class="card" style="margin-top:20px">
      <h3>ℹ️ Cara Pembayaran</h3>
      <ol style="font-size:13px;color:var(--dim);line-height:1.9;padding-left:20px">
        <li>Pilih paket lalu klik <b>Bayar dengan QRIS</b></li>
        <li>Scan QRIS yang muncul menggunakan aplikasi bank/e-wallet Anda</li>
        <li>Setelah pembayaran sukses, subscription <b>otomatis aktif</b></li>
        <li>Jika tidak otomatis, admin akan approve manual dalam 1×24 jam</li>
      </ol>
    </div>`;
}

window.buyPlan = async (planKey) => {
  try {
    const d = await API.post('/api/payment/create', { plan: planKey });
    showPaymentModal(d);
  } catch (e) { toast(e.message, true); }
};

function showPaymentModal(d) {
  const root = document.getElementById('modalRoot');
  root.innerHTML = `
    <div class="modal">
      <div class="modal-box">
        <h3>💳 Pembayaran QRIS</h3>
        <div class="alert alert-info">
          Paket: <b>${esc(d.plan.name)}</b><br>
          Total: <b style="color:var(--green)">${fmtRp(d.amount)}</b><br>
          Ref: <code style="color:var(--cyan)">${esc(d.reference)}</code>
        </div>
        <div class="qris-box"><img src="${esc(d.qris_url)}" alt="QRIS"></div>
        <div id="payStatus" class="alert alert-warn">⏳ Menunggu pembayaran... Scan QRIS di atas.</div>
        ${d.simulated ? `
          <div class="alert alert-info" style="font-size:11px">
            ℹ️ Mode simulasi: klik tombol di bawah untuk mensimulasikan pembayaran sukses.
          </div>
          <button class="btn btn-green btn-full" id="simulatePayBtn">✅ Simulasi Pembayaran Sukses</button>` : ''}
        <div style="display:flex;gap:10px;margin-top:16px">
          <button class="btn btn-secondary btn-full" id="closePayModal">Tutup</button>
          <button class="btn btn-primary btn-full" id="checkPayBtn">🔄 Cek Status</button>
        </div>
      </div>
    </div>`;
  document.getElementById('closePayModal').onclick = () => root.innerHTML = '';
  document.getElementById('checkPayBtn').onclick = () => checkPaymentStatus(d.subscription_id);
  if (d.simulated) {
    document.getElementById('simulatePayBtn').onclick = async () => {
      try {
        await API.post('/api/payment/simulate-paid/' + d.subscription_id);
        toast('✅ Pembayaran sukses! Subscription aktif.');
        root.innerHTML = '';
        await bootstrap();
      } catch (e) { toast(e.message, true); }
    };
  }
  const poll = setInterval(() => {
    if (!document.getElementById('payStatus')) { clearInterval(poll); return; }
    checkPaymentStatus(d.subscription_id, true);
  }, 5000);
}

async function checkPaymentStatus(subId, silent) {
  try {
    const d = await API.get('/api/payment/status/' + subId);
    const el = document.getElementById('payStatus');
    if (!el) return;
    if (d.status === 'paid') {
      el.className = 'alert alert-success';
      el.innerHTML = '✅ Pembayaran berhasil! Subscription aktif.';
      toast('✅ Pembayaran sukses!');
      setTimeout(async () => {
        document.getElementById('modalRoot').innerHTML = '';
        await bootstrap();
      }, 2000);
    } else if (!silent) {
      el.className = 'alert alert-warn';
      el.innerHTML = '⏳ Masih menunggu pembayaran...';
    }
  } catch (e) { if (!silent) toast(e.message, true); }
}

// ═══ ACCOUNT VIEW ═══
async function renderAccount(el) {
  const me = await API.get('/api/auth/me');
  state.activeSub = me.subscription;
  state.balance = me.balance;
  el.innerHTML = `
    <div class="topbar"><h2>👤 Akun & Saldo</h2></div>
    <div class="grid grid-3">
      <div class="stat"><div class="num">${fmtRp(me.balance)}</div><div class="lbl">Saldo</div></div>
      <div class="stat"><div class="num">${me.subscription ? 'AKTIF' : 'TIDAK'}</div><div class="lbl">Subscription</div></div>
      <div class="stat"><div class="num">${esc(me.role.toUpperCase())}</div><div class="lbl">Role</div></div>
    </div>
    <div class="card" style="margin-top:20px">
      <h3>📋 Detail Akun</h3>
      <table>
        <tr><td style="color:var(--muted);width:160px">Username</td><td><b>${esc(me.username)}</b></td></tr>
        <tr><td style="color:var(--muted)">Email</td><td>${esc(me.email)}</td></tr>
        <tr><td style="color:var(--muted)">Role</td><td>${esc(me.role)}</td></tr>
        <tr><td style="color:var(--muted)">Subscription</td><td>${me.subscription ? `Aktif s/d ${fmtDate(me.subscription.expires_at)} (${esc(me.subscription.plan_key)})` : 'Tidak aktif'}</td></tr>
        <tr><td style="color:var(--muted)">Saldo</td><td>${fmtRp(me.balance)}</td></tr>
      </table>
    </div>`;
}

// ═══ ADMIN DASHBOARD ═══
async function renderAdmin(el) {
  el.innerHTML = '<div class="topbar"><h2>Admin Dashboard</h2></div><div id="adminContent">Loading...</div>';
  const [stats, users, subs, audit] = await Promise.all([
    API.get('/api/admin/stats').catch(() => ({})),
    API.get('/api/admin/users').catch(() => []),
    API.get('/api/admin/subscriptions').catch(() => []),
    API.get('/api/admin/audit').catch(() => []),
  ]);
  document.getElementById('adminContent').innerHTML = `
    <div class="grid grid-4">
      <div class="stat"><div class="num">${stats.users || 0}</div><div class="lbl">Total User</div></div>
      <div class="stat"><div class="num">${stats.sessions || 0}</div><div class="lbl">Total Chat</div></div>
      <div class="stat"><div class="num">${stats.paid_subscriptions || 0}</div><div class="lbl">Paid Subs</div></div>
      <div class="stat"><div class="num">${fmtRp(stats.total_revenue || 0)}</div><div class="lbl">Revenue</div></div>
    </div>
    <div class="card">
      <h3>💳 Subscriptions (Terbaru)</h3>
      <div style="overflow-x:auto">
        <table>
          <thead><tr><th>ID</th><th>User</th><th>Plan</th><th>Amount</th><th>Status</th><th>Ref</th><th>Dibuat</th><th>Aksi</th></tr></thead>
          <tbody>
            ${subs.slice(0, 50).map(s => `
              <tr>
                <td>${s.id}</td><td>${s.user_id}</td><td>${esc(s.plan_key)}</td>
                <td>${fmtRp(s.amount)}</td>
                <td><span class="badge-status badge-${s.status}">${esc(s.status)}</span></td>
                <td style="font-size:11px">${esc(s.qris_ref || '-')}</td>
                <td style="font-size:11px">${fmtDate(s.created_at)}</td>
                <td>${s.status !== 'paid' ? `<button class="btn btn-green" style="padding:5px 12px;font-size:11px" onclick="adminApprove(${s.id})">Approve</button>` : '✅'}</td>
              </tr>`).join('')}
          </tbody>
        </table>
      </div>
    </div>
    <div class="card">
      <h3>👥 Users</h3>
      <div style="overflow-x:auto">
        <table>
          <thead><tr><th>ID</th><th>Username</th><th>Email</th><th>Role</th><th>Subscription</th><th>Saldo</th><th>Dibuat</th></tr></thead>
          <tbody>
            ${users.map(u => `
              <tr>
                <td>${u.id}</td><td><b>${esc(u.username)}</b></td><td>${esc(u.email || '-')}</td><td>${esc(u.role)}</td>
                <td>${u.subscription ? '<span class="badge-status badge-paid">AKTIF</span>' : '<span class="badge-status badge-pending">TIDAK</span>'}</td>
                <td>${fmtRp(u.balance)}</td><td style="font-size:11px">${fmtDate(u.created_at)}</td>
              </tr>`).join('')}
          </tbody>
        </table>
      </div>
    </div>
    <div class="card">
      <h3>📜 Audit Log (50 terbaru)</h3>
      <div style="overflow-x:auto;max-height:400px;overflow-y:auto">
        <table>
          <thead><tr><th>Waktu</th><th>User</th><th>Aksi</th><th>Detail</th><th>IP</th></tr></thead>
          <tbody>
            ${audit.slice(0, 50).map(a => `
              <tr>
                <td style="font-size:11px;white-space:nowrap">${fmtDate(a.created_at)}</td>
                <td>${a.user_id || '-'}</td>
                <td style="color:var(--cyan)">${esc(a.action)}</td>
                <td style="font-size:11px">${esc(a.detail)}</td>
                <td style="font-size:11px">${esc(a.ip || '-')}</td>
              </tr>`).join('')}
          </tbody>
        </table>
      </div>
    </div>`;
}

window.adminApprove = async (subId) => {
  if (!confirm('Approve subscription #' + subId + '?')) return;
  try {
    await API.post('/api/admin/approve/' + subId);
    toast('✅ Approved!');
    renderAdmin(document.getElementById('mainContent'));
  } catch (e) { toast(e.message, true); }
};

bootstrap();
</script>
</body>
</html>"""


def handler(environ, start_response):
    return app(environ, start_response)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)