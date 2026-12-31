from flask import Blueprint, request, jsonify, render_template_string
from security import require_admin, get_current_user
from database import db
from payment import verify_and_activate
from config import PLANS

admin_bp = Blueprint("admin", __name__)

ADMIN_HTML = r"""
<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Admin — PegasusMetaSec</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
*{box-sizing:border-box;margin:0;padding:0;font-family:Inter,system-ui,sans-serif}
body{background:#0a0a0f;color:#f5f5f8;padding:24px}
h1{font-size:28px;background:linear-gradient(135deg,#ff2244,#00ff9d);-webkit-background-clip:text;-webkit-text-fill-color:transparent;margin-bottom:8px}
.sub{color:#6a6a7a;margin-bottom:24px}
.tabs{display:flex;gap:8px;margin-bottom:20px;flex-wrap:wrap}
.tab{padding:10px 20px;background:#16161f;border:1px solid #2a2a3a;border-radius:10px;cursor:pointer;color:#b8b8c8;font-weight:600}
.tab.active{background:#ff2244;color:#fff;border-color:#ff2244}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin-bottom:24px}
.card{padding:20px;background:#16161f;border:1px solid #2a2a3a;border-radius:12px}
.card .num{font-size:30px;font-weight:900;color:#00ff9d}
.card .lbl{font-size:11px;color:#6a6a7a;text-transform:uppercase;letter-spacing:1px}
table{width:100%;border-collapse:collapse;background:#16161f;border-radius:12px;overflow:hidden}
th,td{padding:12px;text-align:left;border-bottom:1px solid #2a2a3a;font-size:13px}
th{background:#1c1c28;color:#00ff9d;font-weight:700;text-transform:uppercase;font-size:11px;letter-spacing:1px}
tr:hover{background:#1c1c28}
.badge{padding:4px 10px;border-radius:999px;font-size:11px;font-weight:700}
.badge.pending{background:#ffaa0022;color:#ffaa00;border:1px solid #ffaa00}
.badge.paid{background:#00ff9d22;color:#00ff9d;border:1px solid #00ff9d}
.badge.rejected{background:#ff224422;color:#ff2244;border:1px solid #ff2244}
button{padding:8px 16px;border-radius:8px;border:none;cursor:pointer;font-weight:700;font-size:12px}
.btn-green{background:#00ff9d;color:#000}
.btn-red{background:#ff2244;color:#fff}
.btn-blue{background:#00d4ff;color:#000}
.btn-blue:hover{opacity:.85}
.btn-green:hover{opacity:.85}
.btn-red:hover{opacity:.85}
.hidden{display:none}
.modal{position:fixed;inset:0;background:rgba(0,0,0,.85);display:flex;align-items:center;justify-content:center;z-index:1000;padding:20px}
.modal-content{background:#16161f;border:1px solid #2a2a3a;border-radius:16px;padding:24px;max-width:500px;width:100%}
input,textarea{width:100%;padding:10px;background:#0a0a0f;border:1px solid #2a2a3a;border-radius:8px;color:#f5f5f8;margin-bottom:12px;font-family:inherit}
label{display:block;font-size:11px;color:#00ff9d;text-transform:uppercase;margin-bottom:6px;font-weight:700}
.notice{padding:12px 20px;background:#00ff9d22;border-left:4px solid #00ff9d;border-radius:8px;margin-bottom:16px;font-size:13px}
</style></head>
<body>
<h1>⚡ Admin Dashboard</h1>
<p class="sub">PegasusMetaSec — Panel Verifikasi Pembayaran</p>

<div class="notice" id="notice" style="display:none"></div>

<div class="tabs">
  <div class="tab active" data-tab="stats">📊 Stats</div>
  <div class="tab" data-tab="payments">💰 Payments</div>
  <div class="tab" data-tab="users">👥 Users</div>
  <div class="tab" data-tab="audit">🔍 Audit</div>
</div>

<div id="tab-stats">
  <div class="grid" id="statsGrid"></div>
</div>

<div id="tab-payments" class="hidden">
  <table><thead><tr>
    <th>ID</th><th>User</th><th>Plan</th><th>Amount</th><th>Code</th><th>Status</th><th>Created</th><th>Actions</th>
  </tr></thead><tbody id="paymentsBody"></tbody></table>
</div>

<div id="tab-users" class="hidden">
  <table><thead><tr>
    <th>ID</th><th>Username</th><th>Email</th><th>Balance</th><th>Plan</th><th>Expires</th><th>Admin</th>
  </tr></thead><tbody id="usersBody"></tbody></table>
</div>

<div id="tab-audit" class="hidden">
  <table><thead><tr>
    <th>ID</th><th>User</th><th>Action</th><th>Detail</th><th>IP</th><th>Time</th>
  </tr></thead><tbody id="auditBody"></tbody></table>
</div>

<div id="verifyModal" class="modal hidden">
  <div class="modal-content">
    <h2 style="margin-bottom:16px">✅ Verify Payment</h2>
    <p id="verifyInfo" style="color:#b8b8c8;margin-bottom:16px"></p>
    <label>Admin Note (optional)</label>
    <textarea id="verifyNote" rows="3" placeholder="Verified via bank statement..."></textarea>
    <div style="display:flex;gap:10px;justify-content:flex-end">
      <button class="btn-red" onclick="closeModal()">Cancel</button>
      <button class="btn-green" onclick="confirmVerify()">✅ Confirm Verify</button>
    </div>
  </div>
</div>

<script>
const TOKEN = localStorage.getItem('admin_token') || prompt('Admin token:');
if(TOKEN) localStorage.setItem('admin_token', TOKEN);
const API = (path, opts={}) => fetch('/api' + path, {
  ...opts,
  headers: {...(opts.headers||{}), 'Authorization': 'Bearer ' + TOKEN, 'Content-Type': 'application/json'}
});
let currentPayment = null;

function showNotice(msg, isError) {
  const n = document.getElementById('notice');
  n.textContent = msg;
  n.style.background = isError ? '#ff224422' : '#00ff9d22';
  n.style.borderLeftColor = isError ? '#ff2244' : '#00ff9d';
  n.style.display = 'block';
  setTimeout(() => n.style.display = 'none', 5000);
}

async function loadStats() {
  const r = await API('/admin/stats');
  const d = await r.json();
  document.getElementById('statsGrid').innerHTML = `
    <div class="card"><div class="num">${d.users}</div><div class="lbl">Total Users</div></div>
    <div class="card"><div class="num">${d.sessions}</div><div class="lbl">Sessions</div></div>
    <div class="card"><div class="num">${d.messages}</div><div class="lbl">Messages</div></div>
    <div class="card"><div class="num">${d.paid_payments}</div><div class="lbl">Paid</div></div>
    <div class="card"><div class="num">${d.pending_payments}</div><div class="lbl">Pending</div></div>
    <div class="card"><div class="num">Rp ${(d.revenue||0).toLocaleString()}</div><div class="lbl">Revenue</div></div>
  `;
}

async function loadPayments() {
  const r = await API('/admin/payments');
  const list = await r.json();
  document.getElementById('paymentsBody').innerHTML = list.map(p => `
    <tr>
      <td>#${p.id}</td>
      <td>${p.user_id}</td>
      <td>${p.plan_id}</td>
      <td>Rp ${p.amount.toLocaleString()}</td>
      <td><code>${p.unique_code}</code></td>
      <td><span class="badge ${p.status}">${p.status}</span></td>
      <td>${p.created_at}</td>
      <td>
        ${p.status === 'pending' ? `
          <button class="btn-green" onclick="openVerify(${p.id}, ${p.user_id}, '${p.plan_id}', ${p.amount}, '${p.unique_code}')">✅ Verify</button>
          <button class="btn-red" onclick="rejectPayment(${p.id})">❌ Reject</button>
        ` : '-'}
      </td>
    </tr>
  `).join('') || '<tr><td colspan="8" style="text-align:center;padding:20px;color:#6a6a7a">No payments</td></tr>';
}

async function loadUsers() {
  const r = await API('/admin/users');
  const list = await r.json();
  document.getElementById('usersBody').innerHTML = list.map(u => `
    <tr>
      <td>${u.id}</td>
      <td>${u.username}</td>
      <td>${u.email || '-'}</td>
      <td>Rp ${u.balance.toLocaleString()}</td>
      <td>${u.plan_id || '-'}</td>
      <td>${u.plan_expires_at || '-'}</td>
      <td>${u.is_admin ? '✅' : '-'}</td>
    </tr>
  `).join('');
}

async function loadAudit() {
  const r = await API('/admin/audit');
  const list = await r.json();
  document.getElementById('auditBody').innerHTML = list.map(a => `
    <tr>
      <td>${a.id}</td><td>${a.user_id || '-'}</td><td>${a.action}</td>
      <td>${a.detail}</td><td>${a.ip}</td><td>${a.created_at}</td>
    </tr>
  `).join('');
}

function openVerify(pid, uid, plan, amount, code) {
  currentPayment = pid;
  document.getElementById('verifyInfo').textContent =
    `Payment #${pid} · User ${uid} · Plan ${plan} · Rp ${amount.toLocaleString()} · Code ${code}`;
  document.getElementById('verifyModal').classList.remove('hidden');
}

function closeModal() {
  document.getElementById('verifyModal').classList.add('hidden');
}

async function confirmVerify() {
  const note = document.getElementById('verifyNote').value;
  const r = await API('/admin/payments/' + currentPayment + '/verify', {
    method: 'POST', body: JSON.stringify({note})
  });
  const d = await r.json();
  if(d.ok) {
    showNotice('✅ Payment verified: ' + d.message);
    closeModal();
    loadPayments();
    loadStats();
  } else {
    showNotice('❌ ' + (d.error || 'Failed'), true);
  }
}

async function rejectPayment(pid) {
  if(!confirm('Reject payment #' + pid + '?')) return;
  const r = await API('/admin/payments/' + pid + '/reject', {method: 'POST', body: '{}'});
  const d = await r.json();
  if(d.ok) { showNotice('Payment rejected'); loadPayments(); }
}

document.querySelectorAll('.tab').forEach(t => {
  t.onclick = () => {
    document.querySelectorAll('.tab').forEach(x => x.classList.remove('active'));
    t.classList.add('active');
    document.querySelectorAll('[id^="tab-"]').forEach(x => x.classList.add('hidden'));
    document.getElementById('tab-' + t.dataset.tab).classList.remove('hidden');
    if(t.dataset.tab === 'stats') loadStats();
    if(t.dataset.tab === 'payments') loadPayments();
    if(t.dataset.tab === 'users') loadUsers();
    if(t.dataset.tab === 'audit') loadAudit();
  };
});

loadStats();
setInterval(() => {
  const activeTab = document.querySelector('.tab.active')?.dataset.tab;
  if(activeTab === 'payments') loadPayments();
  if(activeTab === 'stats') loadStats();
}, 10000);
</script>
</body></html>
"""

@admin_bp.route("/admin")
def admin_page():
    return render_template_string(ADMIN_HTML)

@admin_bp.route("/api/admin/stats")
@require_admin
def admin_stats():
    return jsonify(db.get_stats())

@admin_bp.route("/api/admin/payments")
@require_admin
def admin_payments():
    return jsonify(db.list_payments())

@admin_bp.route("/api/admin/users")
@require_admin
def admin_users():
    return jsonify(db.list_users())

@admin_bp.route("/api/admin/audit")
@require_admin
def admin_audit():
    return jsonify(db.list_audit())

@admin_bp.route("/api/admin/payments/<int:pid>/verify", methods=["POST"])
@require_admin
def admin_verify(pid):
    data = request.get_json(silent=True) or {}
    note = data.get("note", "")
    ok, msg = verify_and_activate(pid, request.user["uid"], note)
    if not ok:
        return jsonify({"ok": False, "error": msg}), 400
    db.log_audit(request.user["uid"], "verify_payment", f"pid={pid} note={note}")
    return jsonify({"ok": True, "message": msg})

@admin_bp.route("/api/admin/payments/<int:pid>/reject", methods=["POST"])
@require_admin
def admin_reject(pid):
    db.reject_payment(pid, request.user["uid"])
    db.log_audit(request.user["uid"], "reject_payment", f"pid={pid}")
    return jsonify({"ok": True})