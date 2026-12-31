// ═══ AUTH LOGIC ═══
const $ = (s) => document.querySelector(s);

function showError(msg) {
  const box = $('#errorBox');
  box.textContent = msg;
  box.style.display = 'block';
  $('#successBox').style.display = 'none';
  box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  setTimeout(() => { box.style.display = 'none'; }, 5000);
}

function showSuccess(msg) {
  const box = $('#successBox');
  box.textContent = msg;
  box.style.display = 'block';
  $('#errorBox').style.display = 'none';
  box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  setTimeout(() => { box.style.display = 'none'; }, 5000);
}

function togglePassword(id, btn) {
  const input = document.getElementById(id);
  const type = input.type === 'password' ? 'text' : 'password';
  input.type = type;
  btn.style.color = type === 'text' ? 'var(--green)' : '';
  // Toggle SVG eye
  const svg = btn.querySelector('svg');
  if (type === 'text') {
    svg.innerHTML = `
      <path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/>
      <line x1="1" y1="1" x2="23" y2="23"/>
    `;
  } else {
    svg.innerHTML = `
      <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/>
      <circle cx="12" cy="12" r="3"/>
    `;
  }
}

function showRegister() {
  $('#loginForm').classList.add('hidden');
  $('#registerForm').classList.remove('hidden');
  $('#registerForm').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  setTimeout(() => $('#regUsername')?.focus(), 100);
}

function showLogin() {
  $('#registerForm').classList.add('hidden');
  $('#loginForm').classList.remove('hidden');
  $('#loginForm').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  setTimeout(() => $('#loginUsername')?.focus(), 100);
}

// ═══ PASSWORD STRENGTH ═══
document.getElementById('regPassword')?.addEventListener('input', (e) => {
  const pw = e.target.value;
  const strength = document.getElementById('pwStrength');
  const label = document.getElementById('pwStrengthLabel');
  strength.className = 'pw-strength';
  label.className = 'pw-strength-label';
  label.textContent = '';
  if (!pw) return;

  let score = 0;
  if (pw.length >= 6) score++;
  if (pw.length >= 10) score++;
  if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) score++;
  if (/\d/.test(pw) && /[!@#$%^&*(),.?":{}|<>]/.test(pw)) score++;

  if (score <= 1) {
    strength.classList.add('weak');
    label.classList.add('weak');
    label.textContent = 'Password lemah';
  } else if (score === 2) {
    strength.classList.add('medium');
    label.classList.add('medium');
    label.textContent = 'Password sedang';
  } else if (score === 3) {
    strength.classList.add('strong');
    label.classList.add('strong');
    label.textContent = 'Password kuat';
  } else {
    strength.classList.add('very-strong');
    label.classList.add('very-strong');
    label.textContent = 'Password sangat kuat ✨';
  }
});

// ═══ LOGIN ═══
$('#loginForm')?.addEventListener('submit', async (e) => {
  e.preventDefault();
  const btn = $('#loginBtn');
  const btnText = btn.querySelector('.btn-text');
  btn.disabled = true;
  btnText.textContent = 'Signing in...';

  try {
    const r = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: $('#loginUsername').value.trim(),
        password: $('#loginPassword').value
      })
    });
    const d = await r.json();
    if (d.ok) {
      localStorage.setItem('token', d.token);
      localStorage.setItem('user', JSON.stringify(d.user));
      if ($('#rememberMe')?.checked) {
        localStorage.setItem('remember', '1');
      }
      showSuccess('✅ Login berhasil! Redirecting...');
      setTimeout(() => { window.location = '/'; }, 800);
    } else {
      showError(d.error || 'Login gagal');
      btn.disabled = false;
      btnText.textContent = 'Sign In';
    }
  } catch (err) {
    showError('Koneksi error: ' + err.message);
    btn.disabled = false;
    btnText.textContent = 'Sign In';
  }
});

// ═══ REGISTER ═══
$('#registerForm')?.addEventListener('submit', async (e) => {
  e.preventDefault();
  const pw = $('#regPassword').value;
  const pw2 = $('#regPassword2').value;

  if (pw !== pw2) {
    showError('Password tidak cocok');
    return;
  }
  if (pw.length < 6) {
    showError('Password minimal 6 karakter');
    return;
  }
  if (!$('#agreeTerms').checked) {
    showError('Anda harus setuju dengan Syarat & Ketentuan');
    return;
  }

  const btn = $('#registerBtn');
  const btnText = btn.querySelector('.btn-text');
  btn.disabled = true;
  btnText.textContent = 'Creating account...';

  try {
    const r = await fetch('/api/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: $('#regUsername').value.trim(),
        email: $('#regEmail').value.trim(),
        password: pw
      })
    });
    const d = await r.json();
    if (d.ok) {
      localStorage.setItem('token', d.token);
      localStorage.setItem('user', JSON.stringify(d.user));
      showSuccess('✅ Akun dibuat! Redirecting...');
      setTimeout(() => { window.location = '/'; }, 800);
    } else {
      showError(d.error || 'Register gagal');
      btn.disabled = false;
      btnText.textContent = 'Create Account';
    }
  } catch (err) {
    showError('Koneksi error: ' + err.message);
    btn.disabled = false;
    btnText.textContent = 'Create Account';
  }
});

// ═══ AUTO-REDIRECT IF LOGGED IN ═══
if (localStorage.getItem('token')) {
  fetch('/api/auth/me', {
    headers: { 'Authorization': 'Bearer ' + localStorage.getItem('token') }
  }).then(r => {
    if (r.ok) window.location = '/';
  }).catch(() => {});
}

// ═══ PARTICLE BACKGROUND ═══
(function initParticles() {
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

  for (let i = 0; i < 55; i++) {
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
      p.x += p.vx;
      p.y += p.vy;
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
          ctx.globalAlpha = (1 - dist / 140) * 0.22;
          ctx.stroke();
          ctx.globalAlpha = 1;
        }
      }
    }
    requestAnimationFrame(animate);
  }
  animate();
})();