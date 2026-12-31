import sys, os, json, time, secrets, traceback
sys.path.insert(0, os.path.dirname(__file__))

from flask import Flask, request, jsonify, Response, stream_with_context, render_template_string
from flask_cors import CORS
import requests

from config import (APP_NAME, VERSION, PLANS, QRIS_STATIC_URL,
                    PRIMARY_BASE_URL, PRIMARY_API_KEY, PRIMARY_MODEL,
                    FALLBACK_PROVIDERS, DEFAULT_SYSTEM_PROMPT)
from database import db
from security import (make_token, verify_token, get_current_user,
                      require_auth, require_admin, hash_password,
                      verify_password, is_valid_username, is_valid_password,
                      rate_limit_decorator, csrf_token)
from payment import create_payment, check_plan_active
from admin import admin_bp

app = Flask(__name__, static_folder="../static", static_url_path="/static")
CORS(app)
app.register_blueprint(admin_bp)

# ═══ HELPERS ═══
def _sse(d):
    return f"data: {json.dumps(d, ensure_ascii=False)}\n\n"

def is_plan_active_for_user(uid):
    u = db.get_user(uid=uid)
    return check_plan_active(u)

# ═══ LOGIN / REGISTER PAGE ═══
LOGIN_HTML = r"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Login — PegasusMetaSec</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
*{box-sizing:border-box;margin:0;padding:0;font-family:Inter,system-ui,sans-serif}
body{min-height:100vh;background:linear-gradient(135deg,#040406,#0a0a0f);color:#f5f5f8;display:flex;align-items:center;justify-content:center;padding:20px}
.card{background:rgba(16,16,24,.9);border:1px solid #2a2a3a;border-radius:20px;padding:40px;max-width:420px;width:100%;box-shadow:0 20px 80px rgba(0,0,0,.8)}
h1{font-size:32px;background:linear-gradient(135deg,#ff2244,#00ff9d);-webkit-background-clip:text;-webkit-text-fill-color:transparent;margin-bottom:6px}
.sub{color:#6a6a7a;font-size:13px;margin-bottom:28px}
input{width:100%;padding:14px 16px;background:#0a0a0f;border:1px solid #2a2a3a;border-radius:10px;color:#f5f5f8;margin-bottom:14px;font-size:14px;outline:none;transition:all .25s}
input:focus{border-color:#00ff9d;box-shadow:0 0 0 3px rgba(0,255,157,.15)}
button{width:100%;padding:14px;background:linear-gradient(135deg,#ff2244,#cc0022);color:#fff;border:none;border-radius:10px;font-weight:700;font-size:14px;cursor:pointer;transition:all .25s;margin-bottom:10px}
button:hover{transform:translateY(-2px);box-shadow:0 10px 30px rgba(255,34,68,.4)}
button.secondary{background:#16161f;border:1px solid #2a2a3a}
button.secondary:hover{background:#1c1c28;box-shadow:none}
.toggle{text-align:center;color:#6a6a7a;font-size:13px;margin-top:16px}
.toggle a{color:#00ff9d;cursor:pointer;text-decoration:none;font-weight:700}
.error{background:#ff224422;border-left:3px solid #ff2244;padding:10px 14px;border-radius:8px;color:#ff5577;font-size:13px;margin-bottom:16px;display:none}
</style></head><body>
<div class="card">
  <h1>PegasusMetaSec</h1>
  <p class="sub">Cybersecurity AI Workspace</p>
  <div class="error" id="error"></div>
  <div id="loginForm">
    <input id="username" placeholder="Username" autocomplete="username">
    <input id="password" type="password" placeholder="Password" autocomplete="current-password">
    <button onclick="doLogin()">Login</button>
    <div class="toggle">Belum punya akun? <a onclick="toggleForm()">Daftar</a></div>
  </div>
  <div id="registerForm" style="display:none">
    <input id="reg_user" placeholder="Username (3-32 chars)" autocomplete="username">
    <input id="reg_email" type="email" placeholder="Email (optional)">
    <input id="reg_pass" type="password" placeholder="Password (min 6 chars)">
    <input id="reg_pass2" type="password" placeholder="Confirm password">
    <button onclick="doRegister()">Daftar</button>
    <button class="secondary" onclick="toggleForm()">Kembali ke Login</button>
  </div>
</div>
<script>
function showError(msg) {
  const e = document.getElementById('error');
  e.textContent = msg; e.style.display = 'block';
  setTimeout(() => e.style.display = 'none', 4000);
}
function toggleForm() {
  const l = document.getElementById('loginForm'), r = document.getElementById('registerForm');
  l.style.display = l.style.display === 'none' ? 'block' : 'none';
  r.style.display = r.style.display === 'none' ? 'block' : 'none';
}
async function doLogin() {
  const u = document.getElementById('username').value, p = document.getElementById('password').value;
  if(!u || !p) return showError('Username & password required');
  const r = await fetch('/api/auth/login', {
    method: 'POST', headers: {'Content-Type':'application/json'},
    body: JSON.stringify({username: u, password: p})
  });
  const d = await r.json();
  if(d.ok) { localStorage.setItem('token', d.token); window.location = '/'; }
  else showError(d.error || 'Login failed');
}
async function doRegister() {
  const u = document.getElementById('reg_user').value;
  const e = document.getElementById('reg_email').value;
  const p = document.getElementById('reg_pass').value;
  const p2 = document.getElementById('reg_pass2').value;
  if(p !== p2) return showError('Password tidak cocok');
  const r = await fetch('/api/auth/register', {
    method: 'POST', headers: {'Content-Type':'application/json'},
    body: JSON.stringify({username: u, email: e, password: p})
  });
  const d = await r.json();
  if(d.ok) { localStorage.setItem('token', d.token); window.location = '/'; }
  else showError(d.error || 'Register failed');
}
</script></body></html>"""

# ═══ AUTH ROUTES ═══
@app.route("/login")
def login_page():
    return render_template_string(LOGIN_HTML)

@app.route("/api/auth/register", methods=["POST"])
@rate_limit_decorator(10)
def auth_register():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    email = (data.get("email") or "").strip()
    if not is_valid_username(username):
        return jsonify({"ok": False, "error": "Username invalid (3-32 chars, alphanumeric)"}), 400
    if not is_valid_password(password):
        return jsonify({"ok": False, "error": "Password min 6 chars"}), 400
    uid = db.create_user(username, hash_password(password), email)
    if not uid:
        return jsonify({"ok": False, "error": "Username already taken"}), 409
    ip = request.headers.get("X-Forwarded-For", request.remote_addr or "")
    db.log_audit(uid, "register", username, ip)
    token = make_token(uid, username)
    return jsonify({"ok": True, "token": token, "user": {"id": uid, "username": username}})

@app.route("/api/auth/login", methods=["POST"])
@rate_limit_decorator(20)
def auth_login():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    user = db.get_user(username=username)
    if not user or not verify_password(password, user["password_hash"]):
        return jsonify({"ok": False, "error": "Invalid credentials"}), 401
    token = make_token(user["id"], user["username"], bool(user["is_admin"]))
    db.log_audit(user["id"], "login", "", request.remote_addr or "")
    return jsonify({"ok": True, "token": token,
                    "user": {"id": user["id"], "username": user["username"],
                             "is_admin": bool(user["is_admin"])}})

@app.route("/api/auth/me")
@require_auth
def auth_me():
    u = db.get_user(uid=request.user["uid"])
    if not u:
        return jsonify({"error": "User not found"}), 404
    return jsonify({
        "id": u["id"], "username": u["username"], "email": u["email"],
        "balance": u["balance"], "plan_id": u["plan_id"],
        "plan_expires_at": u["plan_expires_at"],
        "plan_active": check_plan_active(u),
        "is_admin": bool(u["is_admin"]),
    })

# ═══ PLANS & PAYMENT ═══
@app.route("/api/plans")
def api_plans():
    return jsonify({"plans": list(PLANS.values()), "qris_url": QRIS_STATIC_URL})

@app.route("/api/payments/create", methods=["POST"])
@require_auth
@rate_limit_decorator(10)
def api_payment_create():
    data = request.get_json(silent=True) or {}
    plan_id = data.get("plan_id")
    result, err = create_payment(request.user["uid"], plan_id)
    if err:
        return jsonify({"ok": False, "error": err}), 400
    db.log_audit(request.user["uid"], "create_payment", f"plan={plan_id} amount={result['amount']}")
    return jsonify({"ok": True, "payment": result})

@app.route("/api/payments/my")
@require_auth
def api_my_payments():
    payments = [p for p in db.list_payments() if p["user_id"] == request.user["uid"]]
    return jsonify(payments)

# ═══ CHAT (protected by plan) ═══
@app.route("/api/chat", methods=["POST"])
@require_auth
@rate_limit_decorator(30)
def api_chat():
    uid = request.user["uid"]
    user = db.get_user(uid=uid)
    if not check_plan_active(user):
        return jsonify({"error": "Plan tidak aktif. Silakan berlangganan.", "need_payment": True}), 402

    data = request.get_json(silent=True) or {}
    sid = data.get("session_id")
    message = (data.get("message") or "").strip()
    model = data.get("model") or PRIMARY_MODEL
    if not message:
        return jsonify({"error": "Empty message"}), 400

    sess = db.get_session(sid, uid)
    if not sess:
        sid = "s_" + secrets.token_hex(8)
        db.create_session(sid, uid, message[:40])

    db.add_message(sid, uid, "user", message)
    history = db.get_messages(sid, 30)
    messages_payload = [{"role": "system", "content": DEFAULT_SYSTEM_PROMPT}]
    for m in history:
        messages_payload.append({"role": m["role"], "content": m["content"]})

    def generate():
        full = ""
        provider_used = None
        for prov in [{"name": "Primary", "base": PRIMARY_BASE_URL, "key": PRIMARY_API_KEY, "model": model}] + \
                    [{"name": f["name"], "base": f["base"], "key": f["api_key"], "model": f["model"]} for f in FALLBACK_PROVIDERS]:
            try:
                url = prov["base"].rstrip("/") + "/chat/completions"
                headers = {"Content-Type": "application/json"}
                if prov["key"] and prov["key"] not in ("none", "ollama"):
                    headers["Authorization"] = f"Bearer {prov['key']}"
                payload = {"model": prov["model"], "messages": messages_payload,
                           "temperature": 0.7, "max_tokens": 4096, "stream": True}
                with requests.post(url, headers=headers, json=payload,
                                   stream=True, timeout=60) as r:
                    if r.status_code != 200:
                        continue
                    provider_used = prov["name"]
                    yield _sse({"type": "status", "text": f"Connected via {prov['name']}"})
                    for raw in r.iter_lines():
                        if not raw: continue
                        try:
                            line = raw.decode("utf-8", errors="ignore").strip()
                            if line.startswith("data: "): line = line[6:].strip()
                            if line == "[DONE]" or not line: continue
                            d = json.loads(line)
                            delta = d["choices"][0].get("delta", {})
                            t = delta.get("content", "")
                            if t:
                                full += t
                                yield _sse({"type": "chunk", "text": t})
                        except Exception:
                            continue
                    break
            except Exception as e:
                continue

        if full:
            db.add_message(sid, uid, "assistant", full, tokens=len(full)//4)
        else:
            yield _sse({"type": "error", "error": "Semua provider gagal. Coba lagi nanti."})
        yield _sse({"type": "done", "text": full, "provider": provider_used})

    return Response(stream_with_context(generate()), mimetype="text/event-stream")

# ═══ SESSIONS (protected) ═══
@app.route("/api/sessions", methods=["GET", "POST"])
@require_auth
def api_sessions():
    uid = request.user["uid"]
    if request.method == "POST":
        sid = "s_" + secrets.token_hex(8)
        db.create_session(sid, uid, "New Chat")
        return jsonify({"session_id": sid, "title": "New Chat"})
    return jsonify(db.list_sessions(uid))

@app.route("/api/sessions/<sid>", methods=["GET", "DELETE"])
@require_auth
def api_session(sid):
    uid = request.user["uid"]
    if request.method == "DELETE":
        db.delete_session(sid, uid)
        return jsonify({"ok": True})
    s = db.get_session(sid, uid)
    if not s:
        return jsonify({"error": "Not found"}), 404
    s["messages"] = db.get_messages(sid)
    return jsonify(s)

# ═══ MAIN PAGE (login-protected) ═══
MAIN_HTML = r"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>PegasusMetaSec</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
*{box-sizing:border-box;margin:0;padding:0;font-family:Inter,system-ui,sans-serif}
body{height:100vh;overflow:hidden;background:#040406;color:#f5f5f8}
#app{display:flex;height:100vh}
#sidebar{width:280px;background:rgba(10,10,15,.95);border-right:1px solid #1e1e2a;display:flex;flex-direction:column}
.side-head{padding:20px;border-bottom:1px solid #1e1e2a}
.brand{font-size:18px;font-weight:900;background:linear-gradient(135deg,#ff2244,#00ff9d);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.sub{font-size:10px;color:#6a6a7a;text-transform:uppercase;letter-spacing:2px;margin-top:4px}
button{font-family:inherit;cursor:pointer;border:none}
.btn-new{width:100%;padding:12px;margin-top:14px;background:linear-gradient(135deg,#ff2244,#cc0022);color:#fff;border-radius:10px;font-weight:700;font-size:13px}
.btn-new:hover{transform:translateY(-1px);box-shadow:0 6px 20px rgba(255,34,68,.4)}
.sessions{flex:1;overflow-y:auto;padding:10px}
.session{padding:10px 14px;border-radius:8px;cursor:pointer;color:#b8b8c8;font-size:13px;margin-bottom:4px;transition:all .2s;border-left:3px solid transparent}
.session:hover{background:#16161f;color:#f5f5f8;border-left-color:#00ff9d}
.session.active{background:rgba(255,34,68,.1);border-left-color:#ff2244}
.side-foot{padding:14px;border-top:1px solid #1e1e2a;display:flex;flex-direction:column;gap:6px}
.side-btn{padding:10px;background:#16161f;border:1px solid #2a2a3a;border-radius:8px;color:#b8b8c8;font-size:12px;text-align:left;display:flex;gap:8px;align-items:center}
.side-btn:hover{background:#1c1c28;color:#00ff9d;border-color:#00ff9d}
#main{flex:1;display:flex;flex-direction:column}
#topbar{padding:14px 24px;background:rgba(10,10,15,.85);border-bottom:1px solid #1e1e2a;display:flex;align-items:center;justify-content:space-between}
.user-info{display:flex;align-items:center;gap:12px}
.badge-plan{padding:5px 12px;background:rgba(0,255,157,.15);color:#00ff9d;border:1px solid #00ff9d;border-radius:999px;font-size:11px;font-weight:700}
.badge-plan.expired{background:rgba(255,34,68,.15);color:#ff2244;border-color:#ff2244}
.badge-balance{padding:5px 12px;background:rgba(0,212,255,.15);color:#00d4ff;border:1px solid #00d4ff;border-radius:999px;font-size:11px;font-weight:700}
.logout-btn{padding:8px 14px;background:#16161f;border:1px solid #2a2a3a;border-radius:8px;color:#b8b8c8;font-size:12px}
.logout-btn:hover{background:#ff2244;color:#fff;border-color:#ff2244}
#chat{flex:1;overflow-y:auto;padding:24px}
.msg{max-width:860px;margin:0 auto 20px;display:flex;gap:14px}
.msg.user{flex-direction:row-reverse}
.av{width:36px;height:36px;border-radius:50%;flex-shrink:0;display:flex;align-items:center;justify-content:center;font-weight:800}
.msg.user .av{background:linear-gradient(135deg,#00ff9d,#00cc7a);color:#000}
.msg.assistant .av{background:linear-gradient(135deg,#ff2244,#cc0022);color:#fff}
.bubble{flex:1;padding:14px 18px;border-radius:14px;line-height:1.65;font-size:14px;word-wrap:break-word}
.msg.user .bubble{background:#16161f;border:1px solid #2a2a3a}
.msg.assistant .bubble{background:rgba(255,34,68,.05);border:1px solid #2a2a3a}
.bubble pre{background:#040406;padding:14px;border-radius:8px;overflow-x:auto;margin:10px 0;border-left:3px solid #ff2244}
.bubble code{background:#040406;padding:2px 6px;border-radius:4px;color:#00ff9d;font-family:'Courier New',monospace;font-size:12.5px}
.bubble pre code{background:transparent;padding:0}
#input-wrap{padding:16px 24px 24px;background:linear-gradient(0deg,#040406,transparent)}
.input-box{max-width:860px;margin:0 auto;display:flex;gap:10px;background:#16161f;border:1px solid #2a2a3a;border-radius:14px;padding:10px 14px}
.input-box:focus-within{border-color:#ff2244;box-shadow:0 0 0 3px rgba(255,34,68,.1)}
#input{flex:1;background:transparent;border:none;color:#f5f5f8;font-family:inherit;font-size:14px;resize:none;outline:none;max-height:200px;min-height:24px}
.send{width:40px;height:40px;border-radius:50%;background:linear-gradient(135deg,#ff2244,#cc0022);color:#fff;font-size:18px;flex-shrink:0}
.send:hover{transform:scale(1.05)}
.send:disabled{opacity:.4;cursor:not-allowed}
.modal{position:fixed;inset:0;background:rgba(0,0,0,.88);display:flex;align-items:center;justify-content:center;z-index:1000;padding:20px}
.modal-content{background:#16161f;border:1px solid #2a2a3a;border-radius:16px;padding:28px;max-width:560px;width:100%;max-height:90vh;overflow-y:auto}
.plan-card{padding:18px;background:#0a0a0f;border:1px solid #2a2a3a;border-radius:12px;margin-bottom:12px;cursor:pointer;transition:all .25s}
.plan-card:hover{border-color:#00ff9d;transform:translateY(-2px)}
.plan-card.selected{border-color:#00ff9d;background:rgba(0,255,157,.05)}
.plan-name{font-size:16px;font-weight:800;color:#f5f5f8}
.plan-price{font-size:22px;font-weight:900;color:#00ff9d;margin:6px 0}
.plan-features{font-size:12px;color:#b8b8c8;line-height:1.7}
.qris-box{background:#fff;padding:20px;border-radius:12px;text-align:center;margin:16px 0}
.qris-box img{max-width:280px;border-radius:8px}
.code-box{background:#0a0a0f;border:2px dashed #00ff9d;padding:14px;border-radius:10px;text-align:center;font-family:'Courier New',monospace;font-size:20px;font-weight:900;color:#00ff9d;letter-spacing:2px;margin:14px 0}
.toast{position:fixed;bottom:24px;right:24px;padding:14px 20px;background:#16161f;border:1px solid #00ff9d;border-left:4px solid #00ff9d;border-radius:10px;z-index:2000;font-size:13px;font-weight:600;max-width:360px}
.toast.error{border-color:#ff2244;border-left-color:#ff2244}
.hidden{display:none!important}
</style></head>
<body>
<div id="app">
  <aside id="sidebar">
    <div class="side-head">
      <div class="brand">PegasusMetaSec</div>
      <div class="sub">Cyber AI v5.0</div>
      <button class="btn-new" onclick="newChat()">＋ New Chat</button>
    </div>
    <div class="sessions" id="sessions"></div>
    <div class="side-foot">
      <button class="side-btn" onclick="openPricing()">💳 <span>Berlangganan</span></button>
      <button class="side-btn" onclick="openPayments()">📜 <span>Riwayat Bayar</span></button>
      <div style="text-align:center;font-size:10px;color:#3a3a48;padding-top:8px">v5.0.0</div>
    </div>
  </aside>
  <main id="main">
    <header id="topbar">
      <div id="chatTitle" style="font-weight:700">New Chat</div>
      <div class="user-info">
        <span class="badge-balance" id="balanceBadge">Rp 0</span>
        <span class="badge-plan expired" id="planBadge">Belum Berlangganan</span>
        <button class="logout-btn" onclick="logout()">Logout</button>
      </div>
    </header>
    <div id="chat"></div>
    <div id="input-wrap">
      <div class="input-box">
        <textarea id="input" placeholder="Ask anything..." rows="1"></textarea>
        <button class="send" id="sendBtn" onclick="send()">➤</button>
      </div>
    </div>
  </main>
</div>

<!-- PAYMENT MODAL -->
<div id="paymentModal" class="modal hidden">
  <div class="modal-content">
    <h2 style="margin-bottom:8px">💳 Berlangganan</h2>
    <p style="color:#6a6a7a;font-size:13px;margin-bottom:20px">Pilih paket dan bayar via QRIS</p>
    <div id="planList"></div>
    <div id="paymentDetail" class="hidden">
      <div style="padding:14px;background:rgba(0,255,157,.08);border-radius:10px;margin-bottom:14px;font-size:13px;color:#b8b8c8" id="paymentInstructions"></div>
      <div class="qris-box"><img id="qrisImg" src="" alt="QRIS"></div>
      <div class="code-box" id="uniqueCode"></div>
      <p style="text-align:center;font-size:12px;color:#6a6a7a;margin-bottom:16px">Sertakan kode unik saat bayar. Admin akan verifikasi max 5 menit.</p>
      <button style="width:100%;padding:12px;background:#16161f;border:1px solid #2a2a3a;border-radius:10px;color:#b8b8c8;font-weight:600" onclick="closePayment()">Tutup</button>
    </div>
    <button style="width:100%;padding:12px;background:#16161f;border:1px solid #2a2a3a;border-radius:10px;color:#b8b8c8;font-weight:600;margin-top:12px" onclick="closePayment()" id="closePlanBtn">Tutup</button>
  </div>
</div>

<div id="paymentsModal" class="modal hidden">
  <div class="modal-content">
    <h2 style="margin-bottom:16px">📜 Riwayat Pembayaran</h2>
    <div id="paymentsList"></div>
    <button style="width:100%;padding:12px;background:#16161f;border:1px solid #2a2a3a;border-radius:10px;color:#b8b8c8;font-weight:600;margin-top:12px" onclick="closePayments()">Tutup</button>
  </div>
</div>

<div class="toast hidden" id="toast"></div>

<script>
const TOKEN = localStorage.getItem('token');
if(!TOKEN) window.location = '/login';
const API = (path, opts={}) => fetch('/api' + path, {
  ...opts,
  headers: {...(opts.headers||{}), 'Authorization': 'Bearer ' + TOKEN, 'Content-Type': 'application/json'}
});
let state = {sessionId: null, streaming: false};

function toast(msg, err) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.className = 'toast' + (err ? ' error' : '');
  t.classList.remove('hidden');
  setTimeout(() => t.classList.add('hidden'), 4000);
}

function logout() {
  localStorage.removeItem('token');
  window.location = '/login';
}

async function loadMe() {
  const r = await API('/auth/me');
  const d = await r.json();
  document.getElementById('balanceBadge').textContent = 'Rp ' + (d.balance||0).toLocaleString();
  const pb = document.getElementById('planBadge');
  if(d.plan_active) {
    pb.className = 'badge-plan';
    pb.textContent = d.plan_id + ' · aktif';
  } else {
    pb.className = 'badge-plan expired';
    pb.textContent = 'Belum Berlangganan';
  }
}

async function loadSessions() {
  const r = await API('/sessions');
  const list = await r.json();
  document.getElementById('sessions').innerHTML = list.map(s => `
    <div class="session ${s.session_id===state.sessionId?'active':''}" onclick="loadSession('${s.session_id}')">
      💬 ${escapeHtml(s.title||'New Chat')}
    </div>
  `).join('') || '<div style="color:#6a6a7a;font-size:12px;padding:10px;text-align:center">Belum ada chat</div>';
}

async function newChat() {
  const r = await API('/sessions', {method:'POST'});
  const d = await r.json();
  state.sessionId = d.session_id;
  document.getElementById('chat').innerHTML = '';
  document.getElementById('chatTitle').textContent = 'New Chat';
  await loadSessions();
}

async function loadSession(sid) {
  const r = await API('/sessions/' + sid);
  const d = await r.json();
  state.sessionId = sid;
  document.getElementById('chatTitle').textContent = d.title;
  document.getElementById('chat').innerHTML = '';
  (d.messages||[]).forEach(m => renderMessage(m.role, m.content));
  await loadSessions();
}

function renderMessage(role, content) {
  const div = document.createElement('div');
  div.className = 'msg ' + role;
  div.innerHTML = `
    <div class="av">${role==='user'?'👤':'🦅'}</div>
    <div class="bubble">${renderMd(content)}</div>
  `;
  document.getElementById('chat').appendChild(div);
  document.getElementById('chat').scrollTop = document.getElementById('chat').scrollHeight;
  return div.querySelector('.bubble');
}

function escapeHtml(s) {
  return (s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

function renderMd(t) {
  if(!t) return '';
  const blocks = [];
  t = t.replace(/```(\w*)\n?([\s\S]*?)```/g, (m,l,c) => {
    blocks.push('<pre><code>' + escapeHtml(c.trim()) + '</code></pre>');
    return '__CB' + (blocks.length-1) + '__';
  });
  t = escapeHtml(t);
  t = t.replace(/__CB(\d+)__/g, (m,i) => blocks[parseInt(i)]);
  t = t.replace(/`([^`\n]+)`/g, '<code>$1</code>');
  t = t.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  t = t.replace(/\*([^*\n]+)\*/g, '<em>$1</em>');
  t = t.replace(/\n/g, '<br>');
  return t;
}

async function send() {
  if(state.streaming) return;
  const input = document.getElementById('input');
  const text = input.value.trim();
  if(!text) return;
  if(!state.sessionId) await newChat();
  input.value = '';
  renderMessage('user', text);
  const aiEl = renderMessage('assistant', '<span style="color:#6a6a7a">⏳ thinking...</span>');
  state.streaming = true;
  document.getElementById('sendBtn').disabled = true;
  let full = '';
  try {
    const resp = await fetch('/api/chat', {
      method: 'POST',
      headers: {'Authorization': 'Bearer ' + TOKEN, 'Content-Type': 'application/json'},
      body: JSON.stringify({session_id: state.sessionId, message: text})
    });
    if(resp.status === 402) {
      const d = await resp.json();
      aiEl.innerHTML = '<span style="color:#ff2244">⚠️ ' + escapeHtml(d.error) + '</span>';
      openPricing();
      return;
    }
    if(!resp.ok) throw new Error('HTTP ' + resp.status);
    const reader = resp.body.getReader();
    const dec = new TextDecoder();
    let buf = '';
    while(true) {
      const {done, value} = await reader.read();
      if(done) break;
      buf += dec.decode(value, {stream:true});
      const blocks = buf.split('\n\n');
      buf = blocks.pop();
      for(const b of blocks) {
        if(!b.startsWith('data: ')) continue;
        let d;
        try { d = JSON.parse(b.slice(6)); } catch { continue; }
        if(d.type === 'chunk') {
          full += d.text;
          aiEl.innerHTML = renderMd(full);
          document.getElementById('chat').scrollTop = document.getElementById('chat').scrollHeight;
        } else if(d.type === 'error') {
          aiEl.innerHTML = '<span style="color:#ff2244">❌ ' + escapeHtml(d.error) + '</span>';
        }
      }
    }
  } catch(e) {
    aiEl.innerHTML = '<span style="color:#ff2244">❌ ' + escapeHtml(e.message) + '</span>';
  } finally {
    state.streaming = false;
    document.getElementById('sendBtn').disabled = false;
  }
}

async function openPricing() {
  const r = await fetch('/api/plans');
  const d = await r.json();
  document.getElementById('planList').innerHTML = d.plans.map(p => `
    <div class="plan-card" onclick="choosePlan('${p.id}')">
      <div class="plan-name">${p.name}</div>
      <div class="plan-price">${p.label}</div>
      <div class="plan-features">${p.features.map(f=>'✓ '+f).join('<br>')}</div>
    </div>
  `).join('');
  document.getElementById('paymentDetail').classList.add('hidden');
  document.getElementById('closePlanBtn').classList.remove('hidden');
  document.getElementById('paymentModal').classList.remove('hidden');
}

async function choosePlan(planId) {
  const r = await API('/payments/create', {
    method: 'POST', body: JSON.stringify({plan_id: planId})
  });
  const d = await r.json();
  if(!d.ok) { toast(d.error, true); return; }
  const p = d.payment;
  document.getElementById('paymentInstructions').textContent = p.instructions;
  document.getElementById('qrisImg').src = p.qris_url;
  document.getElementById('uniqueCode').textContent = 'KODE UNIK: ' + p.unique_code;
  document.getElementById('planList').classList.add('hidden');
  document.getElementById('paymentDetail').classList.remove('hidden');
  document.getElementById('closePlanBtn').classList.add('hidden');
}

function closePayment() {
  document.getElementById('paymentModal').classList.add('hidden');
  document.getElementById('planList').classList.remove('hidden');
  loadMe();
}

async function openPayments() {
  const r = await API('/payments/my');
  const list = await r.json();
  document.getElementById('paymentsList').innerHTML = list.map(p => `
    <div style="padding:12px;background:#0a0a0f;border-radius:10px;margin-bottom:8px;border-left:3px solid ${p.status==='paid'?'#00ff9d':p.status==='pending'?'#ffaa00':'#ff2244'}">
      <div style="font-weight:700">${p.plan_id} · Rp ${p.amount.toLocaleString()}</div>
      <div style="font-size:12px;color:#6a6a7a;margin-top:4px">Kode: ${p.unique_code} · Status: <b style="color:${p.status==='paid'?'#00ff9d':p.status==='pending'?'#ffaa00':'#ff2244'}">${p.status}</b></div>
      <div style="font-size:11px;color:#3a3a48;margin-top:4px">${p.created_at}</div>
    </div>
  `).join('') || '<div style="text-align:center;color:#6a6a7a">Belum ada pembayaran</div>';
  document.getElementById('paymentsModal').classList.remove('hidden');
}

function closePayments() {
  document.getElementById('paymentsModal').classList.add('hidden');
}

document.getElementById('input').addEventListener('keydown', e => {
  if(e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send(); }
});

(async () => {
  await loadMe();
  await loadSessions();
  await newChat();
  setInterval(loadMe, 30000);
})();
</script></body></html>"""

@app.route("/")
def index():
    return render_template_string(MAIN_HTML)

# ═══ VERCEL HANDLER ═══
def handler(event, context):
    return app(event, context)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", 5000)), debug=True)