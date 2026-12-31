// ═══ ADMIN LOGIC ═══
const TOKEN = localStorage.getItem('token');
if (!TOKEN) window.location = '/login';

const $ = (s) => document.querySelector(s);
const $$ = (s) => document.querySelectorAll(s);

const API = (path, opts = {}) => fetch('/api' + path, {
  ...opts,
  headers: {
    ...(opts.headers || {}),
    'Authorization': 'Bearer ' + TOKEN,
    'Content-Type': 'application/json'
  }
});

let currentPayment = null;
let currentFilter = 'pending';

function toast(msg, err) {
  const t = $('#toast');
  t.textContent = msg;
  t.className = 'toast' + (err ? ' error' : '');
  setTimeout(() => t.classList.add('hidden'), 4000);
}

function escapeHtml(s) {
  if (s == null) return '';
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;')
    .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

// ═══ CLOCK ═══
setInterval(() => {
  const now = new Date();
  $('#clock').textContent = now.toLocaleTimeString('id-ID');
}, 1000);

// ═══ TABS ═══
$$('.nav-item').forEach((item) => {
  item.addEventListener('click', () => {
    $$('.nav-item').forEach((x) => x.classList.remove('active'));
    item.classList.add('active');
    const tab = item.dataset.tab;
    $$('.tab-content').forEach((x) => x.classList.remove('active'));
    $('#tab-' + tab).classList.add('active');
    const titles = { stats: 'Dashboard', payments: 'Payments', users: 'Users', audit: 'Audit Log' };
    $('#topbarTitle').textContent = titles[tab] || tab;
    if (tab === 'stats') loadStats();
    if (tab === 'payments') loadPayments();
    if (tab === 'users') loadUsers();
    if (tab === 'audit') loadAudit();
  });
});

// ═══ STATS ═══
async function loadStats() {
  try {
    const r = await API('/admin/stats');
    const d = await r.json();
    $('#statUsers').textContent = d.users || 0;
    $('#statSessions').textContent = d.sessions || 0;
    $('#statMessages').textContent = d.messages || 0;
    $('#statPaid').textContent = d.paid_payments || 0;
    $('#statPending').textContent = d.pending_payments || 0;
    $('#statRevenue').textContent = 'Rp ' + (d.revenue || 0).toLocaleString();
    $('#pendingCount').textContent = d.pending_payments || 0;
    if (d.pending_payments > 0) $('#pendingCount').classList.remove('hidden');
    else $('#pendingCount').classList.add('hidden');
  } catch (e) {
    console.error('Stats error:', e);
  }
}

async function loadRecentActivity() {
  try {
    const r = await API('/admin/audit');
    const list = await r.json();
    const recent = list.slice(0, 10);
    $('#recentActivity').innerHTML = recent.map((a) => `
      <div class="activity-item">
        <div>
          <strong>${escapeHtml(a.action)}</strong>
          ${a.detail ? '· ' + escapeHtml(a.detail) : ''}
          ${a.user_id ? ' · user #' + a.user_id : ''}
        </div>
        <div class="time">${new Date(a.created_at).toLocaleString('id-ID')}</div>
      </div>
    `).join('') || '<div class="empty">Belum ada aktivitas</div>';
  } catch (e) { console.error(e); }
}

// ═══ PAYMENTS ═══
async function loadPayments() {
  try {
    const r = await API('/admin/payments');
    const all = await r.json();
    const list = currentFilter === 'all' ? all : all.filter((p) => p.status === currentFilter);
    $('#paymentsBody').innerHTML = list.map((p) => `
      <tr>
        <td>#${p.id}</td>
        <td>User #${p.user_id}</td>
        <td>${escapeHtml(p.plan_id)}</td>
        <td>Rp ${p.amount.toLocaleString()}</td>
        <td><span class="code">${escapeHtml(p.unique_code)}</span></td>
        <td><span class="badge ${p.status}">${p.status}</span></td>
        <td>${new Date(p.created_at).toLocaleString('id-ID')}</td>
        <td>
          ${p.status === 'pending' ? `
            <button class="btn btn-green" data-pid="${p.id}" data-uid="${p.user_id}" data-plan="${escapeHtml(p.plan_id)}" data-amount="${p.amount}" data-code="${escapeHtml(p.unique_code)}" onclick="openVerify(+this.dataset.pid, +this.dataset.uid, this.dataset.plan, +this.dataset.amount, this.dataset.code)">Verify</button>
            <button class="btn btn-red" onclick="rejectPayment(${p.id})">Reject</button>
          ` : '-'}
        </td>
      </tr>
    `).join('') || '<tr><td colspan="8" class="empty">Tidak ada pembayaran</td></tr>';
  } catch (e) {
    $('#paymentsBody').innerHTML = '<tr><td colspan="8" class="empty" style="color:var(--red)">Error: ' + escapeHtml(e.message) + '</td></tr>';
  }
}

$$('.filter').forEach((f) => {
  f.addEventListener('click', () => {
    $$('.filter').forEach((x) => x.classList.remove('active'));
    f.classList.add('active');
    currentFilter = f.dataset.filter;
    loadPayments();
  });
});

function openVerify(pid, uid, plan, amount, code) {
  currentPayment = pid;
  $('#verifyInfo').innerHTML = `
    <strong>Payment #${pid}</strong><br>
    User ID: <strong>${uid}</strong><br>
    Plan: <strong>${escapeHtml(plan)}</strong><br>
    Amount: <strong>Rp ${amount.toLocaleString()}</strong><br>
    Kode Unik: <strong style="color:var(--green);font-family:monospace">${escapeHtml(code)}</strong>
  `;
  $('#verifyNote').value = '';
  $('#verifyModal').classList.remove('hidden');
}

function closeModal() {
  $('#verifyModal').classList.add('hidden');
  currentPayment = null;
}

async function confirmVerify() {
  if (!currentPayment) return;
  const note = $('#verifyNote').value;
  try {
    const r = await API('/admin/payments/' + currentPayment + '/verify', {
      method: 'POST',
      body: JSON.stringify({ note })
    });
    const d = await r.json();
    if (d.ok) {
      toast('✅ ' + (d.message || 'Payment verified'));
      closeModal();
      loadPayments();
      loadStats();
    } else {
      toast('❌ ' + (d.error || 'Failed'), true);
    }
  } catch (e) {
    toast('❌ ' + e.message, true);
  }
}

async function rejectPayment(pid) {
  if (!confirm('Reject payment #' + pid + '?')) return;
  try {
    const r = await API('/admin/payments/' + pid + '/reject', {
      method: 'POST',
      body: '{}'
    });
    const d = await r.json();
    if (d.ok) {
      toast('Payment rejected');
      loadPayments();
      loadStats();
    } else {
      toast('❌ ' + (d.error || 'Failed'), true);
    }
  } catch (e) {
    toast('❌ ' + e.message, true);
  }
}

// ═══ USERS ═══
async function loadUsers() {
  try {
    const r = await API('/admin/users');
    const list = await r.json();
    $('#usersBody').innerHTML = list.map((u) => `
      <tr>
        <td>#${u.id}</td>
        <td><strong>${escapeHtml(u.username)}</strong></td>
        <td>${escapeHtml(u.email || '-')}</td>
        <td>Rp ${(u.balance || 0).toLocaleString()}</td>
        <td>${u.plan_id ? '<span class="badge paid">' + escapeHtml(u.plan_id) + '</span>' : '-'}</td>
        <td>${u.plan_expires_at ? new Date(u.plan_expires_at).toLocaleDateString('id-ID') : '-'}</td>
        <td>${u.is_admin ? '✅' : '-'}</td>
        <td>${new Date(u.created_at).toLocaleDateString('id-ID')}</td>
      </tr>
    `).join('') || '<tr><td colspan="8" class="empty">No users</td></tr>';
  } catch (e) {
    $('#usersBody').innerHTML = '<tr><td colspan="8" class="empty" style="color:var(--red)">Error: ' + escapeHtml(e.message) + '</td></tr>';
  }
}

// ═══ AUDIT ═══
async function loadAudit() {
  try {
    const r = await API('/admin/audit');
    const list = await r.json();
    $('#auditBody').innerHTML = list.map((a) => `
      <tr>
        <td>#${a.id}</td>
        <td>${a.user_id ? '#' + a.user_id : '-'}</td>
        <td><strong>${escapeHtml(a.action)}</strong></td>
        <td>${escapeHtml(a.detail || '-')}</td>
        <td><span class="code">${escapeHtml(a.ip || '-')}</span></td>
        <td>${new Date(a.created_at).toLocaleString('id-ID')}</td>
      </tr>
    `).join('') || '<tr><td colspan="6" class="empty">No audit logs</td></tr>';
  } catch (e) {
    $('#auditBody').innerHTML = '<tr><td colspan="6" class="empty" style="color:var(--red)">Error: ' + escapeHtml(e.message) + '</td></tr>';
  }
}

// ═══ LOGOUT ═══
function logout() {
  if (!confirm('Logout dari admin panel?')) return;
  localStorage.removeItem('token');
  localStorage.removeItem('user');
  window.location = '/login';
}

// ═══ INIT ═══
async function init() {
  try {
    const r = await API('/auth/me');
    const d = await r.json();
    if (!d.is_admin) {
      alert('Access denied. Admin only.');
      window.location = '/';
      return;
    }
    await loadStats();
    await loadRecentActivity();
    setInterval(() => {
      const activeTab = $('.nav-item.active')?.dataset.tab;
      if (activeTab === 'stats') { loadStats(); loadRecentActivity(); }
      if (activeTab === 'payments') loadPayments();
    }, 10000);
  } catch (e) {
    window.location = '/login';
  }
}

init();