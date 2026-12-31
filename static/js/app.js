// ═══ APP LOGIC ═══
const TOKEN = localStorage.getItem('token');
if (!TOKEN) window.location = '/login';

const $ = (s) => document.querySelector(s);
const state = { sessionId: null, streaming: false, abortController: null, user: null };

const API = (path, opts = {}) => fetch('/api' + path, {
  ...opts,
  headers: {
    ...(opts.headers || {}),
    'Authorization': 'Bearer ' + TOKEN,
    'Content-Type': 'application/json'
  }
});

function toast(msg, isError) {
  const t = $('#toast');
  t.textContent = msg;
  t.classList.remove('hidden');
  t.classList.toggle('error', !!isError);
  clearTimeout(t._timer);
  t._timer = setTimeout(() => t.classList.add('hidden'), 4000);
}

function escapeHtml(t) {
  if (t == null) return '';
  return String(t).replace(/&/g, '&amp;').replace(/</g, '&lt;')
    .replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#039;');
}

function renderMarkdown(text) {
  if (!text) return '';
  const cbs = [];
  let html = text.replace(/```(\w*)\n?([\s\S]*?)```/g, (m, l, c) => {
    const i = cbs.length;
    cbs.push('<pre><code>' + escapeHtml(c.trim()) + '</code></pre>');
    return '__CB_' + i + '__';
  });
  html = escapeHtml(html);
  html = html.replace(/__CB_(\d+)__/g, (m, i) => cbs[parseInt(i)]);
  html = html.replace(/`([^`\n]+)`/g, '<code>$1</code>');
  html = html.replace(/^### (.*)$/gm, '<h3>$1</h3>');
  html = html.replace(/^## (.*)$/gm, '<h2>$1</h2>');
  html = html.replace(/^# (.*)$/gm, '<h1>$1</h1>');
  html = html.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  html = html.replace(/\*([^*\n]+)\*/g, '<em>$1</em>');
  html = html.replace(/\[([^\]]+)\]\(([^)]+)\)/g, (m, label, url) => /^(https?:\/\/|mailto:)/i.test(url)
    ? '<a href="' + url + '" target="_blank" rel="noopener noreferrer">' + label + '</a>' : m);
  html = html.split(/\n\n+/).map((p) => {
    p = p.trim();
    if (!p) return '';
    if (/^<(h[1-6]|ul|ol|pre|blockquote|li|table|div)/.test(p)) return p;
    return '<p>' + p.replace(/\n/g, '<br>') + '</p>';
  }).join('\n');
  return html;
}

// ═══ INIT ═══
async function init() {
  if (window.innerWidth <= 900) $('#sidebar').classList.add('collapsed');
  await loadMe();
  await loadSessions();
  await newChat();
  bindEvents();
  setInterval(loadMe, 30000);
}

async function loadMe() {
  try {
    const r = await API('/auth/me');
    if (r.status === 401) { logout(); return; }
    const d = await r.json();
    state.user = d;
    $('#balancePill').textContent = 'Rp ' + (d.balance || 0).toLocaleString();
    const planPill = $('#planPill');
    if (d.plan_active) {
      planPill.className = 'pill plan';
      planPill.textContent = d.plan_id + ' aktif';
      $('#planBanner').classList.add('hidden');
    } else {
      planPill.className = 'pill plan expired';
      planPill.textContent = 'Belum aktif';
      $('#planBanner').classList.remove('hidden');
    }
    const badge = $('#planBadgeSmall');
    if (badge) badge.textContent = d.plan_active ? '✓' : '!';
  } catch (e) { console.error(e); }
}

// ═══ SESSIONS ═══
async function loadSessions() {
  try {
    const r = await API('/sessions');
    const list = await r.json();
    $('#sessionCount').textContent = list.length;
    $('#sessionList').innerHTML = list.map((s) => `
      <div class="session-item ${s.session_id === state.sessionId ? 'active' : ''}">
        <span class="title" onclick="loadSession('${s.session_id}')">${escapeHtml(s.title || 'New Chat')}</span>
        <span class="del" onclick="deleteSession('${s.session_id}', event)">🗑</span>
      </div>
    `).join('') || '<div style="padding:20px;text-align:center;color:var(--text-muted);font-size:12px">No chats yet</div>';
  } catch (e) { console.error(e); }
}

async function newChat() {
  try {
    const r = await API('/sessions', { method: 'POST' });
    const d = await r.json();
    state.sessionId = d.session_id;
    $('#chatTitle').textContent = 'New Chat';
    $('#messages').innerHTML = '';
    $('#welcomeScreen').style.display = 'flex';
    await loadSessions();
    $('#input').focus();
  } catch (e) { toast('Error: ' + e.message, true); }
}

async function loadSession(sid) {
  try {
    const r = await API('/sessions/' + sid);
    const d = await r.json();
    state.sessionId = sid;
    $('#chatTitle').textContent = d.title || 'Chat';
    $('#welcomeScreen').style.display = 'none';
    $('#messages').innerHTML = '';
    (d.messages || []).forEach((m) => addMessage(m.role, m.content, m.created_at, false));
    await loadSessions();
    scrollBottom();
  } catch (e) { toast('Error: ' + e.message, true); }
}

async function deleteSession(sid, e) {
  e.stopPropagation();
  if (!confirm('Delete this chat?')) return;
  try {
    await API('/sessions/' + sid, { method: 'DELETE' });
    if (state.sessionId === sid) await newChat();
    else await loadSessions();
  } catch (err) { toast('Error: ' + err.message, true); }
}

// ═══ MESSAGES ═══
function addMessage(role, content, time, withActions = true) {
  $('#welcomeScreen').style.display = 'none';
  const div = document.createElement('div');
  div.className = 'msg ' + role;
  const ts = time ? new Date(time.replace(' ', 'T') + 'Z').toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' })
    : new Date().toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' });
  const avatar = role === 'assistant'
    ? '<img src="https://c.top4top.io/p_3925lctl51.jpeg" alt="PegasusMetaSec">'
    : '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/></svg>';
  const name = role === 'assistant' ? 'PegasusMetaSec' : 'You';
  const actionsHtml = withActions ? `
    <div class="msg-actions">
      <button class="msg-action" onclick="copyMessage(this)"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h8"/></svg> Copy</button>
    </div>` : '';
  div.innerHTML = `
    <div class="msg-inner">
      <div class="msg-avatar">${avatar}</div>
      <div class="msg-body">
        <div class="msg-header">
          <span class="msg-name">${name}</span>
          <span class="msg-time">${ts}</span>
        </div>
        <div class="msg-content">${renderMarkdown(content)}</div>
        ${actionsHtml}
      </div>
    </div>`;
  div.querySelector('.msg-content').dataset.raw = content;
  $('#messages').appendChild(div);
  scrollBottom();
  return div.querySelector('.msg-content');
}

function copyMessage(btn) {
  const content = btn.closest('.msg-body').querySelector('.msg-content').dataset.raw;
  navigator.clipboard.writeText(content).then(() => toast('✅ Copied!'));
}

function addTyping() {
  const div = document.createElement('div');
  div.className = 'msg assistant';
  div.id = 'typingIndicator';
  div.innerHTML = `
    <div class="msg-inner">
      <div class="msg-avatar"><img src="https://c.top4top.io/p_3925lctl51.jpeg" alt="PegasusMetaSec"></div>
      <div class="msg-body">
        <div class="msg-header">
          <span class="msg-name">PegasusMetaSec</span>
          <span class="msg-time">thinking</span>
        </div>
        <div class="msg-content">
          <div style="display:inline-flex;gap:5px;padding:6px 0">
            <span style="width:8px;height:8px;border-radius:50%;background:var(--red);animation:bounce 1.4s infinite"></span>
            <span style="width:8px;height:8px;border-radius:50%;background:var(--red);animation:bounce 1.4s infinite;animation-delay:.15s"></span>
            <span style="width:8px;height:8px;border-radius:50%;background:var(--red);animation:bounce 1.4s infinite;animation-delay:.3s"></span>
          </div>
        </div>
      </div>
    </div>`;
  $('#messages').appendChild(div);
  scrollBottom();
}

function removeTyping() {
  const e = $('#typingIndicator');
  if (e) e.remove();
}

// ═══ SEND ═══
async function send() {
  if (state.streaming) return;
  const input = $('#input');
  const text = input.value.trim();
  if (!text) return;
  if (!state.sessionId) await newChat();
  input.value = '';
  input.style.height = 'auto';
  addMessage('user', text, null, false);
  addTyping();
  state.streaming = true;
  $('#sendBtn').disabled = true;
  $('#stopBtn').classList.remove('hidden');
  state.abortController = new AbortController();
  let aiEl = null, fullText = '';
  try {
    const resp = await fetch('/api/chat', {
      method: 'POST',
      headers: { 'Authorization': 'Bearer ' + TOKEN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ session_id: state.sessionId, message: text }),
      signal: state.abortController.signal
    });
    if (resp.status === 402) {
      const d = await resp.json();
      removeTyping();
      toast('⚠️ ' + d.error, true);
      $('#planBanner').classList.remove('hidden');
      return;
    }
    if (!resp.ok) throw new Error('HTTP ' + resp.status);
    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const blocks = buffer.split('\n\n');
      buffer = blocks.pop();
      for (const block of blocks) {
        if (!block.startsWith('data: ')) continue;
        let d;
        try { d = JSON.parse(block.slice(6).trim()); } catch { continue; }
        if (d.type === 'chunk') {
          if (!aiEl) { removeTyping(); aiEl = addMessage('assistant', ''); }
          fullText += d.text;
          aiEl.innerHTML = renderMarkdown(fullText);
          aiEl.dataset.raw = fullText;
          scrollBottom();
        } else if (d.type === 'error') {
          removeTyping();
          if (!aiEl) aiEl = addMessage('assistant', '');
          aiEl.innerHTML = '<div style="color:var(--red);padding:14px;background:var(--red-bg);border-radius:8px;border-left:3px solid var(--red)">⚠️ ' + escapeHtml(d.error) + '</div>';
        } else if (d.type === 'status') {
          if (!aiEl) { removeTyping(); aiEl = addMessage('assistant', ''); }
          aiEl.innerHTML = '<div style="color:var(--text-dim);font-style:italic;padding:8px 0">⏳ ' + escapeHtml(d.text || '') + '</div>';
        } else if (d.type === 'done') {
          if (!aiEl) { removeTyping(); aiEl = addMessage('assistant', d.text || ''); }
          else { aiEl.dataset.raw = d.text || fullText; }
        }
      }
    }
  } catch (e) {
    removeTyping();
    if (e.name !== 'AbortError') {
      addMessage('assistant', '❌ Error: ' + e.message);
    }
  } finally {
    removeTyping();
    state.streaming = false;
    $('#sendBtn').disabled = false;
    $('#stopBtn').classList.add('hidden');
    loadSessions();
    loadMe();
  }
}

function stopStreaming() {
  if (state.abortController) { state.abortController.abort(); state.abortController = null; }
}

function scrollBottom() {
  const a = $('#chatArea');
  setTimeout(() => { a.scrollTop = a.scrollHeight; }, 40);
}

function toggleSidebar() {
  $('#sidebar').classList.toggle('collapsed');
}

function logout() {
  localStorage.removeItem('token');
  localStorage.removeItem('user');
  window.location = '/login';
}

function bindEvents() {
  // di HP: ketuk di luar sidebar untuk menutupnya
  document.addEventListener('click', (e) => {
    if (window.innerWidth > 900) return;
    if (e.target.closest('#sidebar .session-item, #sidebar .btn-new') || !e.target.closest('#sidebar, .icon-btn')) {
      $('#sidebar').classList.add('collapsed');
    }
  });
  const input = $('#input');
  input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send(); }
  });
  input.addEventListener('input', () => {
    input.style.height = 'auto';
    input.style.height = Math.min(input.scrollHeight, 220) + 'px';
  });
  document.querySelectorAll('.feat-card').forEach((c) => {
    c.addEventListener('click', () => {
      $('#input').value = c.dataset.prompt;
      send();
    });
  });
  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'k') { e.preventDefault(); newChat(); }
  });
}

// Particle background
(function initBackground() {
  const canvas = document.getElementById('bgCanvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  let w, h, particles = [];
  const COLORS = ['#ff2244', '#00ff9d', '#a855f7', '#00d4ff'];
  function resize() {
    w = canvas.width = window.innerWidth;
    h = canvas.height = window.innerHeight;
  }
  resize();
  window.addEventListener('resize', resize);
  for (let i = 0; i < 60; i++) {
    particles.push({
      x: Math.random() * w,
      y: Math.random() * h,
      vx: (Math.random() - 0.5) * 0.5,
      vy: (Math.random() - 0.5) * 0.5,
      r: Math.random() * 2 + 1,
      color: COLORS[Math.floor(Math.random() * COLORS.length)],
      alpha: Math.random() * 0.5 + 0.2
    });
  }
  function animate() {
    ctx.clearRect(0, 0, w, h);
    particles.forEach((p) => {
      p.x += p.vx; p.y += p.vy;
      if (p.x < 0 || p.x > w) p.vx *= -1;
      if (p.y < 0 || p.y > h) p.vy *= -1;
      ctx.beginPath();
      ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
      ctx.fillStyle = p.color;
      ctx.globalAlpha = p.alpha;
      ctx.fill();
      ctx.globalAlpha = 1;
    });
    for (let i = 0; i < particles.length; i++) {
      for (let j = i + 1; j < particles.length; j++) {
        const dx = particles[i].x - particles[j].x;
        const dy = particles[i].y - particles[j].y;
        const dist = Math.sqrt(dx * dx + dy * dy);
        if (dist < 140) {
          ctx.beginPath();
          ctx.moveTo(particles[i].x, particles[i].y);
          ctx.lineTo(particles[j].x, particles[j].y);
          ctx.strokeStyle = particles[i].color;
          ctx.globalAlpha = (1 - dist / 140) * 0.25;
          ctx.stroke();
          ctx.globalAlpha = 1;
        }
      }
    }
    requestAnimationFrame(animate);
  }
  animate();
})();

init();