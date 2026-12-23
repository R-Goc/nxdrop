// SPDX-License-Identifier: BSD-3-Clause
(() => {
  'use strict';

  const QTYPE_NAMES = {
    1: 'A',
    2: 'NS',
    5: 'CNAME',
    6: 'SOA',
    12: 'PTR',
    15: 'MX',
    16: 'TXT',
    28: 'AAAA',
    33: 'SRV',
    64: 'SVCB',
    65: 'HTTPS',
    255: 'ANY'
  };

  const VALID_TABS = new Set(['dashboard', 'querylog', 'rules', 'rewrites', 'clients', 'config']);

  const NO_VALUE_REWRITE_TYPES = new Set(['NXDOMAIN', 'NODATA', 'REFUSED']);
  const REWRITE_PLACEHOLDERS = {
    A: '192.168.1.10',
    AAAA: '2001:db8::1',
    CNAME: 'target.example.com',
    TXT: 'v=nxdrop1',
    PTR: 'host.lan',
    MX: '10 mail.example.com',
    HTTPS: '1 . alpn=h2',
    SVCB: '1 target.example.com',
    NXDOMAIN: 'Not used for NXDOMAIN',
    NODATA: 'Not used for NODATA',
    REFUSED: 'Not used for REFUSED'
  };

  const state = {
    tab: 'dashboard',
    auth: 'checking',
    authRequired: false,
    setupRequired: false,
    passwordAuth: false,
    tokenAuth: false,
    authMode: 'password',
    username: '',
    token: localStorage.getItem('nxdrop_token') || '',
    protEnabled: true,
    protIndefinite: false,
    protUntilClientMs: 0,
    protTimer: null,
    qlPaused: false,
    qlOffset: 0,
    qlTotal: 0,
    qlHasMore: false,
    cfgMode: 'form',
    cfgWritable: false,
    cfgLoaded: false,
    cfgRawDirty: false,
    cfgAuthTokenSet: false,
    cfgPasswordConfigured: false,
    catalog: [],
    catalogCategory: 'all',
    catalogPendingIds: new Set(),
    listRemovingNames: new Set(),
    starterInstallProgress: '',
    installedLists: [],
    services: [],
    blockedServices: [],
    serviceSchedules: [],
    safeSearchEnabled: false,
    safeSearchEngines: [],
    safeSearchCatalog: [],
    cfgBlockedServices: [],
    cfgServiceSchedules: [],
    cfgSafeSearchEnabled: false,
    cfgSafeSearchEngines: [],
    cfgFilterLists: [],
    servicesBusy: false,
    clientsData: { clients: [], leases: [] },
    toastTimer: null,
    searchTimer: null
  };

  const $ = (id) => document.getElementById(id);

  function esc(val) {
    return String(val ?? '').replace(/[&<>"']/g, (ch) => ({
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#39;'
    }[ch]));
  }

  function qtypeLabel(code) {
    return QTYPE_NAMES[code] || ('TYPE' + String(code));
  }

  function fmtNum(n) {
    return Number(n || 0).toLocaleString();
  }

  function fmtLatencyUs(us) {
    const v = Number(us || 0);
    if (v >= 1000) return (v / 1000).toFixed(2) + ' ms';
    return Math.round(v) + ' us';
  }

  function showToast(msg, kind = 'ok') {
    const el = $('toast');
    el.textContent = msg;
    el.className = 'toast ' + kind;
    clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => {
      el.classList.add('hidden');
    }, 4500);
  }

  function setConnState(kind, label, meta) {
    const badge = $('connBadge');
    badge.className = 'pill ' + (kind === 'ok' ? 'pill-ok' : kind === 'warn' ? 'pill-warn' : 'pill-err');
    badge.textContent = label;
    if (meta !== undefined) {
      $('metaInfo').textContent = meta;
    }
  }

  // --- Theme ---
  function applyTheme(theme) {
    if (theme === 'dark' || theme === 'light') {
      document.documentElement.setAttribute('data-theme', theme);
    } else {
      document.documentElement.removeAttribute('data-theme');
    }
    const effectiveDark = theme === 'dark' ||
      (!theme && window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
    $('themeToggleBtn').textContent = effectiveDark ? 'Light' : 'Dark';
  }

  function toggleTheme() {
    const cur = document.documentElement.getAttribute('data-theme');
    const prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
    const isDark = cur === 'dark' || (!cur && prefersDark);
    const next = isDark ? 'light' : 'dark';
    localStorage.setItem('nxdrop_theme', next);
    applyTheme(next);
  }

  // --- Auth state machine ---
  function setAuthError(msg) {
    const el = $('authError');
    if (msg) {
      el.textContent = msg;
      el.classList.remove('hidden');
    } else {
      el.textContent = '';
      el.classList.add('hidden');
    }
  }

  function updateAuthControls() {
    const showSignOut = state.auth === 'authenticated' && state.authRequired && !state.setupRequired;
    $('signOutBtn').classList.toggle('hidden', !showSignOut);
    $('signOutBtn').title = state.username ? ('Signed in as ' + state.username) : 'Sign out';
    $('authToggleBtn').classList.toggle('hidden', state.setupRequired || (!state.tokenAuth && state.auth === 'authenticated'));
  }

  function showSetupGate(errorMsg = '') {
    state.auth = 'unauthenticated';
    state.setupRequired = true;
    clearInterval(state.protTimer);
    state.protTimer = null;
    $('protectionBar').classList.add('hidden');
    $('mainTabs').classList.add('hidden');
    $('mainContent').classList.add('hidden');
    setConnState('warn', 'Setup required', 'Create an admin account to continue');
    updateAuthControls();
    $('authTitle').textContent = 'Set up nxdrop admin account';
    $('authReason').textContent = 'Create an administrator username and password to secure the Web UI.';
    $('authModeToggle').classList.add('hidden');
    $('passwordAuthForm').classList.add('hidden');
    $('authForm').classList.add('hidden');
    $('setupAuthForm').classList.remove('hidden');
    setAuthError(errorMsg);
    $('authGate').classList.remove('hidden');
    if (document.activeElement !== $('setupUsernameInput') &&
        document.activeElement !== $('setupPasswordInput') &&
        document.activeElement !== $('setupConfirmInput')) {
      $('setupPasswordInput').focus();
    }
  }

  function setAuthMode(mode) {
    const canPassword = state.passwordAuth;
    const canToken = state.tokenAuth || !canPassword;
    let next = mode;
    if (next === 'password' && !canPassword) next = 'token';
    if (next === 'token' && !canToken) next = 'password';
    state.authMode = next;

    const showToggle = canPassword && state.tokenAuth;
    $('authModeToggle').classList.toggle('hidden', !showToggle);
    $('authModePasswordBtn').classList.toggle('active', next === 'password');
    $('authModeTokenBtn').classList.toggle('active', next === 'token');

    $('setupAuthForm').classList.add('hidden');
    $('passwordAuthForm').classList.toggle('hidden', next !== 'password');
    $('authForm').classList.toggle('hidden', next !== 'token');

    if (next === 'password') {
      $('authReason').innerHTML = 'Sign in with your admin username and password.';
    } else {
      $('authReason').innerHTML =
        'This admin server accepts a Bearer token (<code>admin.auth_token</code> in <code>config.toml</code>).';
    }
  }

  function showAuthGate(errorMsg = '', allowCancel = false) {
    state.setupRequired = false;
    if (!allowCancel) {
      state.auth = 'unauthenticated';
      clearInterval(state.protTimer);
      state.protTimer = null;
      $('protectionBar').classList.add('hidden');
      $('mainTabs').classList.add('hidden');
      $('mainContent').classList.add('hidden');
      const hint = state.passwordAuth ? 'Sign in to connect' : 'Enter admin.auth_token to connect';
      setConnState('warn', 'Sign in required', hint);
    }
    $('authTitle').textContent = 'Sign in to nxdrop';
    updateAuthControls();
    setAuthMode(state.passwordAuth ? state.authMode : 'token');
    $('closeAuthBtn').classList.toggle('hidden', !allowCancel);
    $('closePasswordAuthBtn').classList.toggle('hidden', !allowCancel);
    setAuthError(errorMsg);
    $('authGate').classList.remove('hidden');
    if (state.authMode === 'password') {
      if (document.activeElement !== $('usernameInput') && document.activeElement !== $('passwordInput')) {
        ($('usernameInput').value ? $('passwordInput') : $('usernameInput')).focus();
      }
    } else if (document.activeElement !== $('tokenInput')) {
      $('tokenInput').focus();
    }
  }

  function hideAuthGate() {
    $('authGate').classList.add('hidden');
    $('setupAuthForm').classList.add('hidden');
    setAuthError('');
    $('protectionBar').classList.remove('hidden');
    $('mainTabs').classList.remove('hidden');
    $('mainContent').classList.remove('hidden');
    updateAuthControls();
  }

  async function checkAuthStatus() {
    setAuthError('');
    const headers = state.token ? { Authorization: 'Bearer ' + state.token } : {};
    try {
      const res = await fetch('/api/auth/status', { headers, credentials: 'same-origin' });
      if (!res.ok) {
        return probeAuth(state.token, false);
      }
      const status = await res.json();
      state.authRequired = Boolean(status.auth_required);
      state.setupRequired = Boolean(status.setup_required);
      state.passwordAuth = Boolean(status.password_auth);
      state.tokenAuth = Boolean(status.token_auth);
      state.username = status.username || '';
      if (state.setupRequired) {
        showSetupGate('');
        return false;
      }
      if (state.passwordAuth) {
        state.authMode = 'password';
      } else {
        state.authMode = 'token';
      }

      if (!state.authRequired || status.authenticated) {
        state.auth = 'authenticated';
        hideAuthGate();
        const initialTab = VALID_TABS.has(state.tab) ? state.tab : 'dashboard';
        setTab(initialTab, false);
        return true;
      }

      const staleTokenMsg = (state.token && state.tokenAuth)
        ? 'Saved Bearer token was rejected. Sign in again.'
        : '';
      showAuthGate(staleTokenMsg, false);
      return false;
    } catch (err) {
      setConnState('err', 'Offline', 'Cannot reach admin server');
      showAuthGate('Cannot reach nxdrop admin server: ' + err.message, false);
      return false;
    }
  }

  async function submitInitialSetup(username, password, confirm) {
    const trimmedUser = String(username || '').trim();
    const pw = String(password || '');
    const pwConfirm = String(confirm || '');
    if (!trimmedUser) {
      showSetupGate('Username is required.');
      return false;
    }
    if (pw.length < 8) {
      showSetupGate('Password must be at least 8 characters.');
      return false;
    }
    if (pw !== pwConfirm) {
      showSetupGate('Passwords do not match.');
      return false;
    }
    const submitBtn = $('setupSubmitBtn');
    submitBtn.disabled = true;
    submitBtn.textContent = 'Creating...';
    setAuthError('');
    try {
      const res = await fetch('/api/auth/setup', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: trimmedUser, password: pw })
      });
      let data = null;
      try { data = await res.json(); } catch (_) { data = null; }
      if (!res.ok) {
        const msg = (data && data.error) ? data.error : ('Setup failed (HTTP ' + res.status + ')');
        if (res.status === 409) {
          await checkAuthStatus();
          if (!state.setupRequired) {
            showToast('Initial setup was already completed. Please sign in.', 'warn');
          } else {
            showSetupGate(msg);
          }
          return false;
        }
        showSetupGate(msg);
        return false;
      }
      state.setupRequired = false;
      state.authRequired = true;
      state.passwordAuth = true;
      state.authMode = 'password';
      state.username = (data && data.username) ? data.username : trimmedUser;
      state.auth = 'authenticated';
      state.cfgLoaded = false;
      $('setupPasswordInput').value = '';
      $('setupConfirmInput').value = '';
      hideAuthGate();
      showToast('Admin account created', 'ok');
      const initialTab = VALID_TABS.has(state.tab) ? state.tab : 'dashboard';
      setTab(initialTab, false);
      return true;
    } catch (err) {
      await checkAuthStatus();
      if (state.setupRequired) {
        showSetupGate('Cannot reach nxdrop admin server: ' + err.message);
      }
      return false;
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = 'Create admin account';
    }
  }

  async function loginWithPassword(username, password) {
    const submitBtn = $('passwordSubmitBtn');
    submitBtn.disabled = true;
    submitBtn.textContent = 'Signing in...';
    setAuthError('');
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: String(username || '').trim(), password: String(password || '') })
      });
      let data = null;
      try { data = await res.json(); } catch (_) { data = null; }
      if (!res.ok) {
        const msg = (data && data.error) ? data.error : ('Sign in failed (HTTP ' + res.status + ')');
        showAuthGate(msg, false);
        return false;
      }
      state.username = (data && data.username) ? data.username : String(username || '').trim();
      state.auth = 'authenticated';
      $('passwordInput').value = '';
      hideAuthGate();
      showToast('Signed in as ' + state.username, 'ok');
      const initialTab = VALID_TABS.has(state.tab) ? state.tab : 'dashboard';
      setTab(initialTab, false);
      return true;
    } catch (err) {
      setConnState('err', 'Offline', 'Cannot reach admin server');
      showAuthGate('Cannot reach nxdrop admin server: ' + err.message, false);
      return false;
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = 'Sign in';
    }
  }

  async function signOut() {
    try {
      await fetch('/api/auth/logout', { method: 'POST', credentials: 'same-origin' });
    } catch (_) {
      // Ignore network errors while clearing local state.
    }
    state.token = '';
    state.username = '';
    state.cfgLoaded = false;
    $('tokenInput').value = '';
    $('passwordInput').value = '';
    localStorage.removeItem('nxdrop_token');
    showToast('Signed out', 'ok');
    await checkAuthStatus();
  }

  async function probeAuth(candidateToken, userSubmitted = false) {
    const submitBtn = $('authSubmitBtn');
    submitBtn.disabled = true;
    submitBtn.textContent = 'Signing in...';
    setAuthError('');
    const trimmed = String(candidateToken || '').trim();
    const headers = trimmed ? { Authorization: 'Bearer ' + trimmed } : {};
    try {
      const res = await fetch('/api/stats', { headers, credentials: 'same-origin' });
      if (res.status === 403) {
        let data = null;
        try { data = await res.json(); } catch (_) { data = null; }
        if (data && data.setup_required) {
          showSetupGate('');
          return false;
        }
      }
      if (res.status === 401) {
        state.token = trimmed;
        const msg = userSubmitted
          ? (trimmed
              ? 'Invalid Bearer token (HTTP 401). Check admin.auth_token in config.toml.'
              : 'Please enter the Bearer token configured in admin.auth_token.')
          : (trimmed
              ? 'Saved Bearer token was rejected (HTTP 401). Enter the current admin.auth_token.'
              : '');
        showAuthGate(msg, false);
        return false;
      }
      if (!res.ok) {
        showAuthGate('Server returned HTTP ' + res.status + ' while checking authentication.', false);
        return false;
      }
      state.token = trimmed;
      if (trimmed) localStorage.setItem('nxdrop_token', trimmed);
      else localStorage.removeItem('nxdrop_token');
      state.auth = 'authenticated';
      hideAuthGate();
      if (userSubmitted) showToast('Signed in', 'ok');
      const initialTab = VALID_TABS.has(state.tab) ? state.tab : 'dashboard';
      setTab(initialTab, false);
      return true;
    } catch (err) {
      setConnState('err', 'Offline', 'Cannot reach admin server');
      showAuthGate('Cannot reach nxdrop admin server: ' + err.message, false);
      return false;
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = 'Sign in';
    }
  }

  // --- API helper ---
  async function apiFetch(url, opts = {}) {
    const headers = Object.assign({}, opts.headers || {});
    if (state.token) {
      headers.Authorization = 'Bearer ' + state.token;
    }
    const res = await fetch(url, Object.assign({ credentials: 'same-origin' }, opts, { headers }));
    let data = null;
    const ct = res.headers.get('content-type') || '';
    if (ct.includes('application/json')) {
      try { data = await res.json(); } catch (_) { data = null; }
    }
    if (res.status === 403 && data && data.setup_required) {
      showSetupGate('');
      const err = new Error('Initial admin setup required');
      err.status = 403;
      err.data = data;
      throw err;
    }
    if (res.status === 401) {
      showAuthGate('Session expired or authentication rejected (HTTP 401). Please sign in again.', false);
      const err = new Error('Unauthorized (HTTP 401)');
      err.status = 401;
      err.data = data;
      throw err;
    }
    if (!res.ok) {
      const msg = (data && data.error) ? data.error : ('HTTP ' + res.status);
      const err = new Error(msg);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  async function apiJson(url, method, payload) {
    return apiFetch(url, {
      method,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
  }

  // --- Protection control ---
  function fmtCountdown(totalSecs) {
    const s = Math.max(0, Math.floor(Number(totalSecs || 0)));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const sec = s % 60;
    if (h > 0) return h + 'h ' + m + 'm ' + String(sec).padStart(2, '0') + 's';
    if (m > 0) return m + 'm ' + String(sec).padStart(2, '0') + 's';
    return sec + 's';
  }

  function renderProtection() {
    const bar = $('protectionBar');
    const pill = $('protStatusPill');
    const desc = $('protStatusDesc');
    const resumeBtn = $('protResumeBtn');

    if (state.protEnabled) {
      bar.classList.remove('is-paused');
      pill.className = 'pill pill-ok';
      pill.textContent = 'Protection Active';
      desc.textContent = 'Filtering & rewrites enabled';
      resumeBtn.classList.add('hidden');
      return;
    }

    bar.classList.add('is-paused');
    resumeBtn.classList.remove('hidden');
    if (state.protIndefinite) {
      pill.className = 'pill pill-err';
      pill.textContent = 'Paused';
      desc.textContent = 'Protection paused indefinitely — forwarding all queries directly';
      return;
    }

    const remSecs = Math.max(0, Math.ceil((state.protUntilClientMs - Date.now()) / 1000));
    if (remSecs <= 0) {
      clearInterval(state.protTimer);
      state.protTimer = null;
      refreshProtection();
      return;
    }
    pill.className = 'pill pill-warn';
    pill.textContent = 'Paused (' + fmtCountdown(remSecs) + ')';
    desc.textContent = 'Protection temporarily paused — forwarding all queries directly';
  }

  function applyProtectionData(data) {
    clearInterval(state.protTimer);
    state.protTimer = null;

    state.protEnabled = Boolean(data && data.enabled);
    state.protIndefinite = Boolean(data && data.paused_indefinitely);
    const remSecs = Number((data && data.remaining_secs) || 0);
    state.protUntilClientMs = (!state.protEnabled && !state.protIndefinite && remSecs > 0)
      ? (Date.now() + remSecs * 1000)
      : 0;

    renderProtection();
    if (!state.protEnabled && !state.protIndefinite && state.protUntilClientMs > 0) {
      state.protTimer = setInterval(renderProtection, 1000);
    }
  }

  async function refreshProtection() {
    try {
      const data = await apiFetch('/api/protection');
      applyProtectionData(data);
    } catch (_) {
      // Ignore transient errors; main API calls handle connection status and 401.
    }
  }

  async function setProtection(enabled, durationSecs = 0) {
    try {
      const payload = enabled ? { enabled: true } : { enabled: false, duration_secs: Number(durationSecs || 0) };
      const data = await apiJson('/api/protection', 'POST', payload);
      applyProtectionData(data);
      if (data.enabled) {
        showToast('Protection resumed', 'ok');
      } else if (data.paused_indefinitely) {
        showToast('Protection paused indefinitely', 'warn');
      } else {
        showToast('Protection paused for ' + fmtCountdown(data.remaining_secs), 'warn');
      }
    } catch (err) {
      if (err.status !== 401) showToast('Failed to update protection: ' + err.message, 'err');
    }
  }

  // --- Tabs ---
  function setTab(tabName, pushHash = true) {
    const target = VALID_TABS.has(tabName) ? tabName : 'dashboard';
    state.tab = target;
    document.querySelectorAll('.tab').forEach((btn) => {
      const active = btn.dataset.tab === target;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    document.querySelectorAll('.view').forEach((sec) => {
      sec.classList.toggle('active', sec.dataset.view === target);
    });
    if (pushHash && location.hash !== '#' + target) {
      history.replaceState(null, '', '#' + target);
    }
    if (state.auth !== 'authenticated') return;
    refreshProtection();
    if (target === 'dashboard') refreshDashboard();
    else if (target === 'querylog') refreshQueryLog();
    else if (target === 'rules') refreshRules();
    else if (target === 'rewrites') refreshRewrites();
    else if (target === 'clients') refreshClients();
    else if (target === 'config' && !state.cfgLoaded) loadConfig();
  }

  // --- Dashboard ---
  function formatHourLabel(ms) {
    if (!ms) return '';
    const d = new Date(ms);
    return String(d.getHours()).padStart(2, '0') + ':00';
  }

  function renderTimeline(buckets) {
    const wrap = $('timelineWrap');
    const meta = $('tsSummaryMeta');
    if (!buckets || !buckets.length) {
      if (meta) meta.textContent = 'Last 24 hours';
      wrap.innerHTML = '<div class="empty-state">No query time-series data yet.</div>';
      return;
    }

    const totalQ = buckets.reduce((acc, b) => acc + Number(b.queries !== undefined ? b.queries : (b.total || 0)), 0);
    const totalB = buckets.reduce((acc, b) => acc + Number(b.blocked || 0), 0);
    const blockPct = totalQ > 0 ? ((totalB / totalQ) * 100).toFixed(1) : '0.0';
    if (meta) {
      meta.textContent = fmtNum(totalQ) + ' queries · ' + fmtNum(totalB) + ' blocked (' + blockPct + '%) over ' + buckets.length + 'h';
    }

    const W = 760;
    const H = 176;
    const padL = 42;
    const padR = 12;
    const padT = 12;
    const padB = 24;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;

    const series = buckets.map((b) => ({
      ts: b.hour_ms || b.ts_ms || 0,
      queries: Number(b.queries !== undefined ? b.queries : (b.total || 0)),
      blocked: Number(b.blocked || 0),
      rewritten: Number(b.rewritten || 0),
      cacheHits: Number(b.cache_hits !== undefined ? b.cache_hits : (b.cached || 0)),
      avgLatUs: Number(b.avg_latency_us || 0)
    }));

    const maxVal = Math.max(1, ...series.map((s) => Math.max(s.queries, s.blocked)));
    const step = plotW / series.length;
    const barW = Math.max(4, Math.min(20, step * 0.68));
    const offset = (step - barW) / 2;

    const parts = [];
    parts.push('<svg class="chart-svg" viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="xMidYMid meet" role="img" aria-label="24-hour Queries vs Blocked chart">');
    [0, 0.25, 0.5, 0.75, 1].forEach((f) => {
      const y = (padT + plotH * (1 - f)).toFixed(1);
      const val = Math.round(maxVal * f);
      parts.push('<line class="chart-grid" x1="' + padL + '" y1="' + y + '" x2="' + (W - padR) + '" y2="' + y + '"></line>');
      if (f === 0 || f === 0.5 || f === 1) {
        parts.push('<text class="chart-axis" x="' + (padL - 6) + '" y="' + (Number(y) + 3) + '" text-anchor="end">' + esc(val) + '</text>');
      }
    });

    const qPts = [];
    const bPts = [];

    const tickIndices = new Set();
    const tickCount = Math.min(series.length, 6);
    if (tickCount === 1) {
      tickIndices.add(0);
    } else {
      for (let k = 0; k < tickCount; k++) {
        tickIndices.add(Math.round((k * (series.length - 1)) / (tickCount - 1)));
      }
    }

    series.forEach((s, i) => {
      const cx = padL + i * step + step / 2;
      const x = (padL + i * step + offset).toFixed(1);
      const baseBottom = padT + plotH;

      const qH = s.queries > 0 ? Math.max(1.5, (s.queries / maxVal) * plotH) : 0;
      const bH = s.blocked > 0 ? Math.max(1.5, (s.blocked / maxVal) * plotH) : 0;
      const qY = baseBottom - qH;
      const bY = baseBottom - bH;

      qPts.push(cx.toFixed(1) + ',' + qY.toFixed(1));
      bPts.push(cx.toFixed(1) + ',' + bY.toFixed(1));

      const label = s.ts ? new Date(s.ts).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : ('Hour ' + (i + 1));
      const latTxt = s.avgLatUs > 0 ? ((s.avgLatUs / 1000).toFixed(2) + ' ms avg') : '-';
      const tip = label + ' — Queries: ' + s.queries + ', Blocked: ' + s.blocked + ', Cache hits: ' + s.cacheHits + ', Latency: ' + latTxt;

      parts.push('<g><title>' + esc(tip) + '</title>');
      if (qH > 0) {
        parts.push('<rect class="bar-allow" x="' + x + '" y="' + qY.toFixed(1) + '" width="' + barW.toFixed(1) + '" height="' + qH.toFixed(1) + '" rx="1.5"></rect>');
      }
      if (bH > 0) {
        parts.push('<rect class="bar-block" x="' + x + '" y="' + bY.toFixed(1) + '" width="' + barW.toFixed(1) + '" height="' + bH.toFixed(1) + '" rx="1.5"></rect>');
      }
      parts.push('</g>');

      if (tickIndices.has(i)) {
        const lbl = formatHourLabel(s.ts);
        if (lbl) {
          parts.push('<text class="chart-axis" x="' + cx.toFixed(1) + '" y="' + (H - 6) + '" text-anchor="middle">' + esc(lbl) + '</text>');
        }
      }
    });

    if (series.length > 1) {
      parts.push('<polyline class="ts-line-queries" points="' + qPts.join(' ') + '"></polyline>');
      parts.push('<polyline class="ts-line-blocked" points="' + bPts.join(' ') + '"></polyline>');
    }
    parts.push('</svg>');
    wrap.innerHTML = parts.join('');
  }

  function renderPctCell(count, total, fillClass) {
    const rawPct = total > 0 ? (Number(count || 0) / total) * 100 : 0;
    const widthPct = Math.max(rawPct > 0 ? 2 : 0, Math.min(100, rawPct));
    const label = rawPct >= 10 ? rawPct.toFixed(0) + '%' : rawPct.toFixed(1) + '%';
    return '<div class="pct-cell">' +
      '<div class="pct-bar-bg"><div class="pct-bar-fill ' + fillClass + '" style="width:' + widthPct.toFixed(1) + '%"></div></div>' +
      '<span class="pct-label">' + esc(label) + '</span>' +
    '</div>';
  }

  function renderTopDomainTable(tbodyId, items, actionKind) {
    const tbody = $(tbodyId);
    if (!tbody) return;
    if (!items || !items.length) {
      tbody.innerHTML = '<tr><td colspan="4" class="empty-cell">None yet.</td></tr>';
      return;
    }
    const total = items.reduce((acc, x) => acc + Number(x.count || 0), 0);
    const isAllow = actionKind === 'allow';
    const btnCls = isAllow ? 'btn btn-ok btn-sm' : 'btn btn-danger btn-sm';
    const btnLabel = isAllow ? 'Allow' : 'Block';
    const fillCls = isAllow ? 'danger' : '';

    tbody.innerHTML = items.map((item) => {
      const rule = isAllow ? ('@@||' + item.domain + '^') : ('||' + item.domain + '^');
      return '<tr>' +
        '<td class="rank-domain-cell" title="' + esc(item.domain) + '">' + esc(item.domain) + '</td>' +
        '<td>' + renderPctCell(item.count, total, fillCls) + '</td>' +
        '<td class="num">' + esc(fmtNum(item.count)) + '</td>' +
        '<td class="num"><button type="button" class="' + btnCls + '" data-quick-rule="' + esc(rule) + '">' + btnLabel + '</button></td>' +
      '</tr>';
    }).join('');
  }

  function renderTopClientsTable(items) {
    const tbody = $('topClientsBody');
    if (!tbody) return;
    if (!items || !items.length) {
      tbody.innerHTML = '<tr><td colspan="3" class="empty-cell">None yet.</td></tr>';
      return;
    }
    const total = items.reduce((acc, c) => acc + Number(c.count || 0), 0);
    tbody.innerHTML = items.map((c) => {
      const label = c.client || c.client_ip || '-';
      return '<tr>' +
        '<td class="rank-domain-cell" title="' + esc(label) + '">' + esc(label) + '</td>' +
        '<td>' + renderPctCell(c.count, total, 'client') + '</td>' +
        '<td class="num">' + esc(fmtNum(c.count)) + '</td>' +
      '</tr>';
    }).join('');
  }

  async function refreshDashboard() {
    try {
      const [stats, summary, ts] = await Promise.all([
        apiFetch('/api/stats'),
        apiFetch('/api/stats/summary'),
        apiFetch('/api/stats/timeseries?hours=24&top=10').catch(() => null)
      ]);

      const total = Number(stats.queries_total || 0);
      const blocked = Number(stats.blocked_total || 0);
      const rewritten = Number(stats.rewritten_total || 0);
      const hits = Number(stats.cache_hits_total || 0);
      const stale = Number(stats.stale_hits_total || 0);
      const errs = Number(stats.upstream_errors_total || 0);
      const latSum = Number(stats.latency_us_sum || 0);

      const blockedPct = total > 0 ? ((blocked / total) * 100).toFixed(1) : '0.0';
      const cachePct = total > 0 ? (((hits + stale) / total) * 100).toFixed(1) : '0.0';
      const avgMs = total > 0 ? (latSum / total / 1000).toFixed(2) + ' ms' : '0.00 ms';

      $('kpiQueries').textContent = fmtNum(total);
      $('kpiRewritten').textContent = fmtNum(rewritten) + ' rewritten';
      $('kpiBlocked').textContent = fmtNum(blocked);
      $('kpiBlockedPct').textContent = blockedPct + '% of queries';
      $('kpiCacheRate').textContent = cachePct + '%';
      $('kpiCacheDetail').textContent = fmtNum(hits) + ' hits · ' + fmtNum(stale) + ' stale';
      $('kpiLatency').textContent = avgMs;
      $('kpiRules').textContent = fmtNum(stats.rule_count);
      $('kpiGen').textContent = 'gen #' + (stats.generation || 0);
      $('kpiErrors').textContent = fmtNum(errs);
      $('kpiWindowSub').textContent = fmtNum(summary.window_queries) + ' in log window';

      if (document.activeElement !== $('policySelect')) {
        $('policySelect').value = stats.policy || 'fastest';
      }

      const versionPrefix = stats.version ? ('v' + stats.version + ' · ') : '';
      setConnState('ok', 'Connected', versionPrefix + 'Gen #' + (stats.generation || 0) + ' · Policy: ' + (stats.policy || 'fastest'));

      const pool = stats.pool || {};
      $('poolCreated').textContent = fmtNum(pool.connections_created);
      $('poolReused').textContent = fmtNum(pool.connections_reused);
      $('poolRetries').textContent = fmtNum(pool.reconnect_retries);

      const ups = stats.upstreams || [];
      $('upstreamsBody').innerHTML = ups.length ? ups.map((u) => {
        const samples = Number(u.samples || 0);
        const fails = Number(u.consecutive_failures || 0);
        const idle = samples === 0 && fails === 0;
        const hCls = idle ? 'b-idle' : (u.healthy && fails === 0 ? 'b-healthy' : 'b-degraded');
        const hText = idle ? 'idle' : (u.healthy && fails === 0 ? 'healthy' : 'degraded');
        const ewma = samples > 0 ? (Number(u.ewma_us || 0) / 1000).toFixed(2) + ' ms' : '-';
        return '<tr>' +
          '<td><code>' + esc(u.url) + '</code></td>' +
          '<td><span class="badge b-proto">' + esc(u.proto) + '</span></td>' +
          '<td class="num">' + esc(ewma) + '</td>' +
          '<td class="num">' + esc(fmtNum(samples)) + '</td>' +
          '<td class="num">' + esc(fmtNum(fails)) + '</td>' +
          '<td><span class="badge ' + hCls + '">' + hText + '</span></td>' +
        '</tr>';
      }).join('') : '<tr><td colspan="6" class="empty-cell">No upstreams reported.</td></tr>';

      const useTs = ts && Array.isArray(ts.buckets) && ts.buckets.length > 0;
      renderTimeline(useTs ? ts.buckets : (summary.timeline || []));
      renderTopDomainTable('topBlockedBody', useTs ? (ts.top_blocked || []) : (summary.top_blocked || []), 'allow');
      renderTopDomainTable('topQueriedBody', useTs ? (ts.top_queried || []) : (summary.top_queried || []), 'block');
      renderTopClientsTable(useTs ? (ts.top_clients || []) : (summary.top_clients || []));

      const qtypes = summary.qtypes || [];
      $('qtypesBody').innerHTML = qtypes.length ? qtypes.map((qt) =>
        '<tr><td><strong>' + esc(qtypeLabel(qt.qtype)) + '</strong></td>' +
        '<td class="num">' + esc(qt.qtype) + '</td>' +
        '<td class="num">' + esc(fmtNum(qt.count)) + '</td></tr>'
      ).join('') : '<tr><td colspan="3" class="empty-cell">None yet.</td></tr>';
    } catch (err) {
      if (err.status !== 401) {
        setConnState('err', 'Offline', err.message);
      }
    }
  }

  // --- Query Log ---
  async function refreshQueryLog() {
    const limit = Math.max(1, Number($('qlLimit').value || 100));
    const params = new URLSearchParams();
    params.set('limit', String(limit));
    params.set('offset', String(state.qlOffset));
    const domain = $('qlogDomain').value.trim();
    const client = $('qlogClient').value.trim();
    const action = $('qlAction').value;
    const cache = $('qlCache').value;
    const rangeMs = Number($('qlogRange').value || 0);
    if (domain) params.set('domain', domain);
    if (client) params.set('client', client);
    if (action) params.set('action', action);
    if (cache) params.set('cache', cache);
    if (rangeMs > 0) params.set('since_ms', String(Math.max(1, Date.now() - rangeMs)));

    try {
      const data = await apiFetch('/api/querylog?' + params.toString());
      const entries = Array.isArray(data) ? data : (data && Array.isArray(data.entries) ? data.entries : []);
      const total = Array.isArray(data) ? entries.length : Number((data && data.total) || 0);
      const offset = Array.isArray(data) ? 0 : Number((data && data.offset) || 0);
      const hasMore = Array.isArray(data) ? false : Boolean(data && data.has_more);
      const searchedDisk = Array.isArray(data) ? false : Boolean(data && data.searched_disk);

      state.qlTotal = total;
      state.qlHasMore = hasMore;

      const summaryEl = $('qlSummary');
      if (entries.length > 0) {
        summaryEl.textContent = 'Showing ' + fmtNum(offset + 1) + '–' + fmtNum(offset + entries.length) + ' of ' + fmtNum(total);
      } else {
        summaryEl.textContent = 'Showing 0 of ' + fmtNum(total);
      }
      $('qlDiskBadge').classList.toggle('hidden', !searchedDisk);
      $('qlPrevBtn').disabled = offset <= 0;
      $('qlNextBtn').disabled = !hasMore;

      const rows = entries.map((e) => {
        const ts = e.timestamp_ms ? new Date(e.timestamp_ms).toLocaleString() : '-';
        const actCls = e.action === 'block' ? 'b-block' : (e.action === 'rewrite' ? 'b-rewrite' : 'b-allow');
        const cacheCls = e.cache_status === 'hit' ? 'b-hit' : (e.cache_status === 'stale' ? 'b-stale' : 'b-miss');
        const ruleHtml = e.rule_text ? '<code>' + esc(e.rule_text) + '</code>' : '<span class="meta-text">-</span>';
        const isBlocked = e.action === 'block';
        const quickRule = isBlocked ? ('@@||' + e.qname + '^') : ('||' + e.qname + '^');
        const quickBtn = '<button type="button" class="btn btn-sm ' + (isBlocked ? 'btn-ok' : 'btn-danger') +
          '" data-quick-rule="' + esc(quickRule) + '">' + (isBlocked ? 'Allow' : 'Block') + '</button>';
        return '<tr>' +
          '<td>' + esc(ts) + '</td>' +
          '<td><code>' + esc(e.client_ip) + '</code></td>' +
          '<td><code>' + esc(e.qname) + '</code></td>' +
          '<td>' + esc(qtypeLabel(e.qtype)) + '</td>' +
          '<td><span class="badge ' + actCls + '">' + esc(e.action) + '</span></td>' +
          '<td><span class="badge ' + cacheCls + '">' + esc(e.cache_status) + '</span></td>' +
          '<td class="num">' + esc(fmtLatencyUs(e.latency_us)) + '</td>' +
          '<td>' + ruleHtml + '</td>' +
          '<td class="num">' + quickBtn + '</td>' +
        '</tr>';
      }).join('');
      $('queryLogBody').innerHTML = rows || '<tr><td colspan="9" class="empty-cell">No matching queries.</td></tr>';
    } catch (err) {
      if (err.status !== 401) {
        showToast('Query log failed: ' + err.message, 'err');
      }
    }
  }

  // --- Rules & Lists ---
  function fmtInterval(secs) {
    const n = Number(secs || 0);
    if (n <= 0) return 'Disabled';
    if (n % 86400 === 0) return 'every ' + (n / 86400) + 'd';
    if (n % 3600 === 0) return 'every ' + (n / 3600) + 'h';
    if (n % 60 === 0) return 'every ' + (n / 60) + 'm';
    return 'every ' + n + 's';
  }

  function fmtTimestamp(ms) {
    const n = Number(ms || 0);
    if (n <= 0) return 'Never';
    return new Date(n).toLocaleString();
  }

  function renderUpdateSchedule(data) {
    const intervalSecs = Number(data.update_interval_secs || 0);
    const intervalText = fmtInterval(intervalSecs);
    const lastCheck = fmtTimestamp(data.last_update_check_ms);
    const nextCheck = (intervalSecs > 0 && Number(data.next_update_check_ms || 0) > 0)
      ? fmtTimestamp(data.next_update_check_ms)
      : (intervalSecs > 0 ? 'Pending' : 'Disabled');
    const rawStatus = String(data.last_update_status || '').trim();
    const statusText = rawStatus || 'idle';
    const lower = statusText.toLowerCase();
    const statusCls = (lower.includes('fail') || lower.includes('err'))
      ? 'pill-err'
      : ((lower === 'ok' || lower.startsWith('updated') || lower.startsWith('up to date')) ? 'pill-ok' : 'pill-muted');

    $('updateScheduleMeta').innerHTML =
      '<span>Auto-update: <strong>' + esc(intervalText) + '</strong></span>' +
      '<span>Last check: <strong>' + esc(lastCheck) + '</strong></span>' +
      '<span>Next check: <strong>' + esc(nextCheck) + '</strong></span>' +
      '<span>Status: <span class="pill ' + statusCls + '">' + esc(statusText) + '</span></span>';
  }

  function groupCatalogByCategory(items) {
    const groups = [];
    const byCategory = new Map();
    for (const item of items) {
      const category = item.category || 'General';
      let group = byCategory.get(category);
      if (!group) {
        group = { category, items: [], installedCount: 0 };
        byCategory.set(category, group);
        groups.push(group);
      }
      group.items.push(item);
      if (item.installed) group.installedCount++;
    }
    return groups;
  }

  function renderCatalog(catalog, installedLists) {
    const listEl = $('catalogList');
    const starterBtn = $('installStarterBtn');
    const summaryMeta = $('catalogSummaryMeta');
    const filterBar = $('catalogFilterBar');
    const items = catalog || [];
    const installed = installedLists || [];
    state.installedLists = installed;

    const installedTotal = items.filter((c) => c.installed).length;
    summaryMeta.textContent = items.length
      ? (installedTotal + ' installed · ' + items.length + ' sources')
      : '';

    const pendingStarter = items.filter((c) => c.recommended && !c.installed);
    if (state.starterInstallProgress) {
      starterBtn.textContent = state.starterInstallProgress;
      starterBtn.disabled = true;
      starterBtn.classList.remove('hidden');
    } else if (pendingStarter.length > 0) {
      starterBtn.textContent = 'Install Recommended Starter (' + pendingStarter.length + ')';
      starterBtn.disabled = false;
      starterBtn.classList.remove('hidden');
    } else {
      starterBtn.disabled = true;
      starterBtn.classList.add('hidden');
    }

    if (!items.length) {
      filterBar.innerHTML = '';
      filterBar.classList.add('hidden');
      listEl.innerHTML = '<div class="empty-state">No trusted filter list sources available.</div>';
      return;
    }

    const groups = groupCatalogByCategory(items);
    if (state.catalogCategory !== 'all' && !groups.some((g) => g.category === state.catalogCategory)) {
      state.catalogCategory = 'all';
    }

    const pills = [{ category: 'all', label: 'All', count: items.length }]
      .concat(groups.map((g) => ({ category: g.category, label: g.category, count: g.items.length })));
    filterBar.innerHTML = pills.map((p) => {
      const active = state.catalogCategory === p.category;
      return '<button type="button" class="catalog-pill' + (active ? ' active' : '') + '"' +
        ' data-catalog-category="' + esc(p.category) + '"' +
        ' aria-pressed="' + (active ? 'true' : 'false') + '">' +
        esc(p.label) + '<span class="catalog-pill-count">' + esc(p.count) + '</span>' +
      '</button>';
    }).join('');
    filterBar.classList.remove('hidden');

    const visibleGroups = state.catalogCategory === 'all'
      ? groups
      : groups.filter((g) => g.category === state.catalogCategory);

    listEl.innerHTML = visibleGroups.map((group) => {
      const countText = group.installedCount > 0
        ? (group.installedCount + ' / ' + group.items.length + ' installed')
        : (group.items.length + (group.items.length === 1 ? ' source' : ' sources'));
      const cardsHtml = group.items.map((item) => {
        const matchedList = item.installed
          ? installed.find((l) => l.url && l.url === item.url)
          : null;
        const removeName = matchedList ? (matchedList.name || '') : '';
        const metaHtml = item.recommended
          ? '<div class="catalog-meta"><span class="badge b-recommended">Recommended</span></div>'
          : '';
        const safeHomepage = (item.homepage && String(item.homepage).startsWith('https://'))
          ? String(item.homepage)
          : '';
        const sourceLinkHtml = safeHomepage
          ? '<a class="catalog-source-link" href="' + esc(safeHomepage) +
            '" target="_blank" rel="noopener noreferrer" title="Open source repository for ' +
            esc(item.name) + '">Source ↗</a>'
          : '';
        let actions;
        if (item.installed) {
          actions = '<div class="catalog-left-actions"><span class="badge b-installed">Installed</span>' +
            sourceLinkHtml + '</div>';
          if (removeName) {
            const removing = state.listRemovingNames.has(removeName);
            actions += '<button type="button" class="btn btn-danger btn-sm" data-del-list="' + esc(removeName) + '"' +
              (removing ? ' disabled' : '') + '>' + (removing ? 'Removing...' : 'Remove') + '</button>';
          }
        } else {
          const installing = state.catalogPendingIds.has(item.id);
          actions = '<div class="catalog-left-actions">' + sourceLinkHtml + '</div>' +
            '<button type="button" class="btn btn-pri btn-sm" data-install-catalog="' + esc(item.id) + '"' +
            (installing ? ' disabled' : '') + '>' + (installing ? 'Downloading...' : 'Install') + '</button>';
        }
        return '<article class="catalog-card">' +
          '<div class="catalog-head">' +
            '<div class="catalog-title">' + esc(item.name) + '</div>' +
            metaHtml +
          '</div>' +
          '<p class="catalog-desc">' + esc(item.description) + '</p>' +
          '<span class="catalog-url" title="' + esc(item.url) + '">' + esc(item.url) + '</span>' +
          '<div class="catalog-actions">' + actions + '</div>' +
        '</article>';
      }).join('');
      return '<section class="catalog-category">' +
        '<div class="catalog-category-head">' +
          '<h3>' + esc(group.category) + '</h3>' +
          '<span class="meta-text">' + esc(countText) + '</span>' +
        '</div>' +
        '<div class="catalog-grid">' + cardsHtml + '</div>' +
      '</section>';
    }).join('');
  }

  function renderServices() {
    const grid = $('servicesGrid');
    const items = state.services || [];
    const blockedCount = (state.blockedServices || []).length;
    const schedCount = (state.serviceSchedules || []).length;
    const ssText = state.safeSearchEnabled
      ? (state.safeSearchEngines.length
          ? 'Safe Search: ' + state.safeSearchEngines.length + ' engine' + (state.safeSearchEngines.length === 1 ? '' : 's')
          : 'Safe Search: all engines')
      : 'Safe Search: off';
    $('servicesSummaryMeta').textContent = blockedCount + ' blocked · ' +
      schedCount + ' schedule' + (schedCount === 1 ? '' : 's') + ' · ' + ssText;

    if (!items.length) {
      grid.innerHTML = '<div class="empty-state">No blocked services catalog available.</div>';
    } else {
      grid.innerHTML = items.map((svc) => {
        const checked = Boolean(svc.enabled);
        return '<div class="service-card' + (checked ? ' is-blocked' : '') + '">' +
          '<div class="service-info">' +
            '<span class="service-name">' + esc(svc.name) + '</span>' +
            '<span class="badge b-category">' + esc(svc.category || 'general') + '</span>' +
          '</div>' +
          '<label class="switch" title="' + esc((checked ? 'Unblock ' : 'Block ') + svc.name) + '">' +
            '<input type="checkbox" data-service-id="' + esc(svc.id) + '"' +
              (checked ? ' checked' : '') + (state.servicesBusy ? ' disabled' : '') +
              ' aria-label="Block ' + esc(svc.name) + '">' +
            '<span class="switch-track" aria-hidden="true"></span>' +
          '</label>' +
        '</div>';
      }).join('');
    }

    const ssToggle = $('safeSearchEnabledToggle');
    ssToggle.checked = Boolean(state.safeSearchEnabled);
    ssToggle.disabled = state.servicesBusy;

    const engGrid = $('safeSearchEnginesGrid');
    const engines = state.safeSearchCatalog || [];
    const selected = new Set(state.safeSearchEngines || []);
    engGrid.innerHTML = engines.map((eng) => {
      const checked = selected.has(eng.id);
      return '<label class="engine-check' + (!state.safeSearchEnabled ? ' is-disabled' : '') + '">' +
        '<input type="checkbox" data-safe-engine="' + esc(eng.id) + '"' +
          (checked ? ' checked' : '') + (state.servicesBusy ? ' disabled' : '') + '>' +
        '<span class="engine-meta">' +
          '<span class="engine-name">' + esc(eng.name) + '</span>' +
          '<span class="engine-target" title="' + esc(eng.target) + '">' + esc(eng.target) + '</span>' +
        '</span>' +
      '</label>';
    }).join('');

    renderServiceSchedules();
  }

  function renderServiceSchedules() {
    const schedules = state.serviceSchedules || [];
    $('serviceSchedulesMeta').textContent = schedules.length + ' schedule' + (schedules.length === 1 ? '' : 's');

    const sel = $('schedService');
    const prevVal = sel.value;
    const svcMap = new Map((state.services || []).map((s) => [s.id, s.name]));
    sel.innerHTML = '<option value="">Select service...</option>' +
      (state.services || []).map((svc) =>
        '<option value="' + esc(svc.id) + '">' + esc(svc.name) + '</option>'
      ).join('');
    if (prevVal && svcMap.has(prevVal)) sel.value = prevVal;

    const body = $('serviceSchedulesBody');
    if (!schedules.length) {
      body.innerHTML = '<tr><td colspan="5" class="empty-cell">No service schedules configured.</td></tr>';
      return;
    }
    body.innerHTML = schedules.map((sch, idx) => {
      const svcName = svcMap.get(sch.service_id) || sch.service_id;
      const daysText = (sch.days && sch.days.length) ? sch.days.join(', ') : 'All days';
      const scopeParts = [];
      if (sch.clients && sch.clients.length) scopeParts.push('clients: ' + sch.clients.join(', '));
      if (sch.tags && sch.tags.length) scopeParts.push('tags: ' + sch.tags.join(', '));
      const scopeText = scopeParts.length ? scopeParts.join(' · ') : 'All clients';
      return '<tr>' +
        '<td>' + esc(svcName) + '</td>' +
        '<td>' + esc(daysText) + '</td>' +
        '<td><code>' + esc(sch.start) + '–' + esc(sch.end) + '</code></td>' +
        '<td>' + esc(scopeText) + '</td>' +
        '<td class="num"><button type="button" class="btn btn-danger btn-sm" data-del-schedule="' + idx + '"' +
          (state.servicesBusy ? ' disabled' : '') + '>Remove</button></td>' +
      '</tr>';
    }).join('');
  }

  function applyServicesData(data) {
    state.services = data.services || [];
    state.blockedServices = data.blocked_services || [];
    state.serviceSchedules = Array.isArray(data.service_schedules) ? data.service_schedules : [];
    state.safeSearchEnabled = Boolean(data.safe_search_enabled);
    state.safeSearchEngines = data.safe_search_engines || [];
    state.safeSearchCatalog = data.safe_search_catalog || [];
    if (data.generation !== undefined && data.rule_count !== undefined) {
      $('rulesSummaryMeta').textContent = 'Gen #' + (data.generation || 0) + ' · ' + fmtNum(data.rule_count) + ' total rules';
    }
    renderServices();
  }

  async function saveServices(blockedServices, safeSearchEnabled, safeSearchEngines, toastMsg, serviceSchedules) {
    state.servicesBusy = true;
    renderServices();
    try {
      const payload = {
        blocked_services: blockedServices,
        safe_search_enabled: Boolean(safeSearchEnabled),
        safe_search_engines: safeSearchEngines
      };
      if (serviceSchedules !== undefined) {
        payload.service_schedules = serviceSchedules;
      }
      const data = await apiJson('/api/services', 'POST', payload);
      state.servicesBusy = false;
      state.cfgLoaded = false;
      applyServicesData(data);
      if (toastMsg) showToast(toastMsg, 'ok');
    } catch (err) {
      state.servicesBusy = false;
      renderServices();
      if (err.status !== 401) showToast('Failed to update services: ' + err.message, 'err');
    }
  }

  async function refreshRules() {
    try {
      const [data, catalog, servicesData] = await Promise.all([
        apiFetch('/api/rules'),
        apiFetch('/api/lists/catalog'),
        apiFetch('/api/services')
      ]);
      state.catalog = catalog || [];
      applyServicesData(servicesData || {});
      $('rulesSummaryMeta').textContent = 'Gen #' + (data.generation || 0) + ' · ' + fmtNum(data.rule_count) + ' total rules';
      renderUpdateSchedule(data);

      const lists = data.lists || [];
      $('filterListsBody').innerHTML = lists.length ? lists.map((l) => {
        const badges = [];
        if (l.enabled === false) {
          badges.push('<span class="badge b-idle">Disabled</span>');
        }
        if (l.whitelist === true) {
          badges.push('<span class="badge b-allow">Allowlist</span>');
        }
        (Array.isArray(l.clients) ? l.clients : []).forEach((c) => {
          if (c) badges.push('<span class="badge b-category badge-scope">client: ' + esc(c) + '</span>');
        });
        (Array.isArray(l.tags) ? l.tags : []).forEach((t) => {
          if (t) badges.push('<span class="badge b-category badge-scope">tag: ' + esc(t) + '</span>');
        });
        const nameHtml = badges.length
          ? '<div class="list-name-cell"><span class="list-name-text">' + esc(l.name || '-') + '</span><span class="list-meta-badges">' + badges.join('') + '</span></div>'
          : '<span class="list-name-text">' + esc(l.name || '-') + '</span>';
        return '<tr>' +
          '<td>' + nameHtml + '</td>' +
          '<td class="list-code-cell"><code title="' + esc(l.path) + '">' + esc(l.path) + '</code></td>' +
          '<td class="list-code-cell">' + (l.url ? '<code title="' + esc(l.url) + '">' + esc(l.url) + '</code>' : '<span class="meta-text">-</span>') + '</td>' +
          '<td class="num">' + (l.name
            ? '<button type="button" class="btn btn-danger btn-sm" data-del-list="' + esc(l.name) + '">Remove</button>'
            : '<span class="meta-text">-</span>') + '</td>' +
        '</tr>';
      }).join('') : '<tr><td colspan="4" class="empty-cell">No filter lists configured.</td></tr>';

      renderCatalog(state.catalog, lists);

      const custom = data.custom_rules || [];
      $('customRulesBody').innerHTML = custom.length ? custom.map((r) =>
        '<tr>' +
          '<td><code>' + esc(r) + '</code></td>' +
          '<td class="num"><button type="button" class="btn btn-danger btn-sm" data-del-rule="' + esc(r) + '">Delete</button></td>' +
        '</tr>'
      ).join('') : '<tr><td colspan="2" class="empty-cell">No custom rules configured.</td></tr>';
    } catch (err) {
      if (err.status !== 401) {
        showToast('Failed to load rules: ' + err.message, 'err');
      }
    }
  }

  async function installCatalogList(id) {
    if (state.catalogPendingIds.has(id)) return;
    state.catalogPendingIds.add(id);
    renderCatalog(state.catalog, state.installedLists);
    try {
      const r = await apiJson('/api/lists', 'POST', { id });
      state.cfgLoaded = false;
      showToast('Installed ' + id + ' (gen #' + r.generation + ', ' + fmtNum(r.rule_count) + ' rules)', 'ok');
      await refreshRules();
    } catch (err) {
      if (err.status !== 401) showToast('Install failed: ' + err.message, 'err');
    } finally {
      state.catalogPendingIds.delete(id);
      renderCatalog(state.catalog, state.installedLists);
    }
  }

  async function removeFilterList(name, btn) {
    if (state.listRemovingNames.has(name)) return;
    state.listRemovingNames.add(name);
    const origText = btn ? btn.textContent : '';
    if (btn) {
      btn.disabled = true;
      btn.textContent = 'Removing...';
    }
    renderCatalog(state.catalog, state.installedLists);
    try {
      const r = await apiJson('/api/lists', 'DELETE', { name });
      state.cfgLoaded = false;
      showToast('Removed list ' + name + ' (gen #' + r.generation + ', ' + fmtNum(r.rule_count) + ' rules)', 'ok');
      await refreshRules();
    } catch (err) {
      if (err.status !== 401) showToast('Remove list failed: ' + err.message, 'err');
    } finally {
      state.listRemovingNames.delete(name);
      renderCatalog(state.catalog, state.installedLists);
      if (btn && btn.isConnected) {
        btn.disabled = false;
        btn.textContent = origText;
      }
    }
  }

  // --- DNS Rewrites ---
  function updateRewriteValueInput() {
    const type = $('rewriteType').value;
    const valInput = $('rewriteValue');
    const noVal = NO_VALUE_REWRITE_TYPES.has(type);
    valInput.disabled = noVal;
    valInput.required = !noVal;
    valInput.placeholder = REWRITE_PLACEHOLDERS[type] || '';
    if (noVal) {
      valInput.value = '';
    }
  }

  function parseDnsRewriteRule(rawRule) {
    const rule = String(rawRule || '').trim();
    if (!rule || rule.startsWith('@@') || rule.startsWith('!') || rule.startsWith('#')) {
      return null;
    }
    const dollarIdx = rule.indexOf('$');
    if (dollarIdx < 0) return null;
    const pattern = rule.slice(0, dollarIdx).trim();
    const modPart = rule.slice(dollarIdx + 1);
    const mods = modPart.split(',');
    let rwVal = null;
    for (let i = 0; i < mods.length; i++) {
      const m = mods[i].trim();
      if (m.toLowerCase().startsWith('dnsrewrite=')) {
        rwVal = m.slice('dnsrewrite='.length).trim();
        break;
      }
    }
    if (!rwVal) return null;

    let domain = pattern;
    if (domain.startsWith('||')) domain = domain.slice(2);
    else if (domain.startsWith('|')) domain = domain.slice(1);
    if (domain.endsWith('^')) domain = domain.slice(0, -1);
    if (domain.endsWith('.')) domain = domain.slice(0, -1);

    const parts = rwVal.split(';');
    let type = '';
    let value = '';
    if (parts.length === 1) {
      const upper = parts[0].trim().toUpperCase();
      if (upper === 'NXDOMAIN' || upper === 'NODATA' || upper === 'REFUSED' || upper === 'NOERROR') {
        type = upper === 'NOERROR' ? 'NODATA' : upper;
        value = '-';
      } else if (/^\d{1,3}(\.\d{1,3}){3}$/.test(parts[0].trim())) {
        type = 'A';
        value = parts[0].trim();
      } else if (parts[0].includes(':')) {
        type = 'AAAA';
        value = parts[0].trim();
      } else {
        type = 'CNAME';
        value = parts[0].trim();
      }
    } else if (parts.length >= 3) {
      const rcode = parts[0].trim().toUpperCase();
      const rrtype = parts[1].trim().toUpperCase();
      const ans = parts.slice(2).join(';').trim();
      if (!rrtype && !ans) {
        type = rcode === 'NOERROR' ? 'NODATA' : rcode;
        value = '-';
      } else {
        type = rrtype || rcode;
        value = ans || '-';
      }
    } else {
      type = 'RAW';
      value = rwVal;
    }

    return { domain: domain || pattern, type, value, rule };
  }

  function buildDnsRewriteRule(rawDomain, type, rawValue) {
    let domain = String(rawDomain || '').trim().toLowerCase();
    if (domain.startsWith('||')) domain = domain.slice(2);
    if (domain.endsWith('^')) domain = domain.slice(0, -1);
    while (domain.endsWith('.')) domain = domain.slice(0, -1);
    if (!domain) return '';
    if (NO_VALUE_REWRITE_TYPES.has(type)) {
      return '||' + domain + '^$dnsrewrite=' + type;
    }
    const val = String(rawValue || '').trim();
    if (!val) return '';
    return '||' + domain + '^$dnsrewrite=NOERROR;' + type + ';' + val;
  }

  async function refreshRewrites() {
    try {
      const data = await apiFetch('/api/rules');
      const custom = data.custom_rules || [];
      const rewrites = custom.map(parseDnsRewriteRule).filter(Boolean);
      $('rewritesSummaryMeta').textContent = fmtNum(rewrites.length) + ' active rewrite' + (rewrites.length === 1 ? '' : 's');
      $('rewritesBody').innerHTML = rewrites.length ? rewrites.map((rw) => {
        const badgeCls = NO_VALUE_REWRITE_TYPES.has(rw.type) ? 'b-block' : 'b-rewrite';
        return '<tr>' +
          '<td><code>' + esc(rw.domain) + '</code></td>' +
          '<td><span class="badge ' + badgeCls + '">' + esc(rw.type) + '</span></td>' +
          '<td>' + (rw.value === '-' ? '<span class="meta-text">-</span>' : '<code>' + esc(rw.value) + '</code>') + '</td>' +
          '<td class="num"><button type="button" class="btn btn-danger btn-sm" data-del-rule="' + esc(rw.rule) + '">Remove</button></td>' +
        '</tr>';
      }).join('') : '<tr><td colspan="4" class="empty-cell">No DNS rewrites configured.</td></tr>';
    } catch (err) {
      if (err.status !== 401) {
        showToast('Failed to load DNS rewrites: ' + err.message, 'err');
      }
    }
  }

  async function addQuickRule(rule) {
    try {
      const r = await apiJson('/api/rules', 'POST', { rule });
      showToast('Added rule ' + rule + ' (gen #' + r.generation + ')', 'ok');
      if (state.tab === 'dashboard') refreshDashboard();
      else if (state.tab === 'querylog') refreshQueryLog();
      else if (state.tab === 'rules') refreshRules();
      else if (state.tab === 'rewrites') refreshRewrites();
    } catch (err) {
      if (err.status !== 401) showToast('Add rule failed: ' + err.message, 'err');
    }
  }

  async function deleteCustomRule(rule) {
    try {
      const r = await apiJson('/api/rules', 'DELETE', { rule });
      showToast('Removed rule (gen #' + r.generation + ')', 'ok');
      if (state.tab === 'rewrites') refreshRewrites();
      else refreshRules();
    } catch (err) {
      if (err.status !== 401) showToast('Delete rule failed: ' + err.message, 'err');
    }
  }

  // --- Clients ---
  function resetClientForm() {
    $('clientFormTitle').textContent = 'Add Static Client Override';
    const nameInp = $('clientName');
    nameInp.value = '';
    nameInp.readOnly = false;
    $('clientIps').value = '';
    $('clientCidrs').value = '';
    $('clientTags').value = '';
    $('clientUpstreams').value = '';
    $('clientFilteringEnabled').checked = true;
    $('clientCancelEditBtn').classList.add('hidden');
  }

  function fillClientForm(client, isEdit = true) {
    $('clientFormTitle').textContent = isEdit
      ? ('Edit Static Client: ' + client.name)
      : 'Add Static Client Override';
    const nameInp = $('clientName');
    nameInp.value = client.name || '';
    nameInp.readOnly = Boolean(isEdit);
    $('clientIps').value = (client.ips || []).join(', ');
    $('clientCidrs').value = (client.cidrs || []).join(', ');
    $('clientTags').value = (client.tags || []).join(', ');
    $('clientUpstreams').value = (client.upstreams || []).join(', ');
    $('clientFilteringEnabled').checked = client.filtering_enabled !== false;
    $('clientCancelEditBtn').classList.toggle('hidden', !isEdit);
    (isEdit ? $('clientIps') : nameInp).focus();
  }

  function renderClients(data) {
    const clients = (data && Array.isArray(data.clients)) ? data.clients : [];
    const leases = (data && Array.isArray(data.leases)) ? data.leases : [];
    state.clientsData = { clients, leases };

    $('staticClientsMeta').textContent = fmtNum(clients.length) + ' client' + (clients.length === 1 ? '' : 's');
    $('staticClientsBody').innerHTML = clients.length ? clients.map((cl, idx) => {
      const ipsHtml = (cl.ips && cl.ips.length)
        ? cl.ips.map((ip) => '<code>' + esc(ip) + '</code>').join(' ')
        : '<span class="meta-text">-</span>';
      const cidrsHtml = (cl.cidrs && cl.cidrs.length)
        ? cl.cidrs.map((c) => '<code>' + esc(c) + '</code>').join(' ')
        : '<span class="meta-text">-</span>';
      const tagsHtml = (cl.tags && cl.tags.length)
        ? cl.tags.map((t) => '<span class="badge b-category">' + esc(t) + '</span>').join(' ')
        : '<span class="meta-text">-</span>';
      const upstreamsHtml = (cl.upstreams && cl.upstreams.length)
        ? cl.upstreams.map((u) => '<code>' + esc(u) + '</code>').join(' ')
        : '<span class="meta-text">-</span>';
      const filtOn = cl.filtering_enabled !== false;
      const filtBadge = filtOn
        ? '<span class="badge b-allow">Enabled</span>'
        : '<span class="badge b-rewrite">Bypass</span>';
      return '<tr>' +
        '<td><strong>' + esc(cl.name) + '</strong></td>' +
        '<td>' + ipsHtml + '</td>' +
        '<td>' + cidrsHtml + '</td>' +
        '<td>' + tagsHtml + '</td>' +
        '<td>' + upstreamsHtml + '</td>' +
        '<td>' + filtBadge + '</td>' +
        '<td class="num"><span class="row-actions">' +
          '<button type="button" class="btn btn-sec btn-sm" data-edit-client-idx="' + idx + '">Edit</button>' +
          '<button type="button" class="btn btn-danger btn-sm" data-del-client="' + esc(cl.name) + '">Remove</button>' +
        '</span></td>' +
      '</tr>';
    }).join('') : '<tr><td colspan="7" class="empty-cell">No static client overrides configured.</td></tr>';

    $('dhcpLeasesMeta').textContent = fmtNum(leases.length) + ' lease' + (leases.length === 1 ? '' : 's');
    $('dhcpLeasesBody').innerHTML = leases.length ? leases.map((lease, idx) =>
      '<tr>' +
        '<td><strong>' + esc(lease.name || '-') + '</strong></td>' +
        '<td><code>' + esc(lease.ip) + '</code></td>' +
        '<td class="num"><button type="button" class="btn btn-sec btn-sm" data-override-lease-idx="' + idx + '">Override</button></td>' +
      '</tr>'
    ).join('') : '<tr><td colspan="3" class="empty-cell">No DHCP leases discovered.</td></tr>';
  }

  async function refreshClients() {
    try {
      const data = await apiFetch('/api/clients');
      renderClients(data);
    } catch (err) {
      if (err.status !== 401) {
        showToast('Failed to load clients: ' + err.message, 'err');
      }
    }
  }

  async function removeClient(name, btn) {
    const origText = btn ? btn.textContent : '';
    if (btn) {
      btn.disabled = true;
      btn.textContent = 'Removing...';
    }
    try {
      const data = await apiJson('/api/clients', 'DELETE', { name });
      state.cfgLoaded = false;
      renderClients(data);
      showToast('Removed client ' + name, 'ok');
    } catch (err) {
      if (btn) {
        btn.disabled = false;
        btn.textContent = origText;
      }
      if (err.status !== 401) showToast('Remove client failed: ' + err.message, 'err');
    }
  }

  // --- Configuration ---
  function setCfgBanner(msg, kind) {
    const el = $('cfgBanner');
    if (!msg) {
      el.classList.add('hidden');
      return;
    }
    el.textContent = msg;
    el.className = 'banner ' + kind;
  }

  function tomlQuote(str) {
    let out = '"';
    for (let i = 0; i < str.length; i++) {
      const ch = str[i];
      const code = str.charCodeAt(i);
      if (ch === '"') out += '\\"';
      else if (ch === '\\') out += '\\\\';
      else if (ch === '\b') out += '\\b';
      else if (ch === '\f') out += '\\f';
      else if (ch === '\n') out += '\\n';
      else if (ch === '\r') out += '\\r';
      else if (ch === '\t') out += '\\t';
      else if (code < 0x20 || code === 0x7f) out += '\\u' + code.toString(16).padStart(4, '0');
      else out += ch;
    }
    return out + '"';
  }

  function tomlStrArray(arr) {
    return '[' + (arr || []).map((s) => tomlQuote(String(s))).join(', ') + ']';
  }

  function buildTomlFromConfig(cfg) {
    const lines = [];
    const s = cfg.server || {};
    lines.push('[server]');
    lines.push('listen_udp = ' + tomlQuote(s.listen_udp || '0.0.0.0:53'));
    lines.push('workers = ' + Math.max(0, Number(s.workers || 0)));
    lines.push('reuse_port = ' + (s.reuse_port ? 'true' : 'false'));
    lines.push('io_backend = ' + tomlQuote(s.io_backend || 'auto'));
    lines.push('block_mode = ' + tomlQuote(s.block_mode || 'null_ip'));
    if (s.block_ipv4) lines.push('block_ipv4 = ' + tomlQuote(s.block_ipv4));
    if (s.block_ipv6) lines.push('block_ipv6 = ' + tomlQuote(s.block_ipv6));
    const blockedTtl = (s.blocked_response_ttl === undefined || s.blocked_response_ttl === null)
      ? 60
      : Math.max(0, Number(s.blocked_response_ttl));
    lines.push('blocked_response_ttl = ' + blockedTtl);
    lines.push('ratelimit_qps = ' + Math.max(0, Number(s.ratelimit_qps || 0)));
    if (s.allowed_clients && s.allowed_clients.length) {
      lines.push('allowed_clients = ' + tomlStrArray(s.allowed_clients));
    }
    if (s.disallowed_clients && s.disallowed_clients.length) {
      lines.push('disallowed_clients = ' + tomlStrArray(s.disallowed_clients));
    }
    if (s.disallowed_domains && s.disallowed_domains.length) {
      lines.push('disallowed_domains = ' + tomlStrArray(s.disallowed_domains));
    }
    if (s.tls_cert) lines.push('tls_cert = ' + tomlQuote(s.tls_cert));
    if (s.tls_key) lines.push('tls_key = ' + tomlQuote(s.tls_key));
    if (s.listen_tcp) lines.push('listen_tcp = ' + tomlQuote(s.listen_tcp));
    if (s.listen_dot) lines.push('listen_dot = ' + tomlQuote(s.listen_dot));
    if (s.listen_doh) lines.push('listen_doh = ' + tomlQuote(s.listen_doh));
    if (s.listen_doq) lines.push('listen_doq = ' + tomlQuote(s.listen_doq));
    if (s.listen_doh3) lines.push('listen_doh3 = ' + tomlQuote(s.listen_doh3));

    const u = cfg.upstreams || {};
    lines.push('');
    lines.push('[upstreams]');
    lines.push('policy = ' + tomlQuote(u.policy || 'fastest'));
    lines.push('timeout_ms = ' + Math.max(1, Number(u.timeout_ms || 2000)));
    lines.push('servers = ' + tomlStrArray(u.servers || []));
    if (u.fallbacks && u.fallbacks.length) {
      lines.push('fallbacks = ' + tomlStrArray(u.fallbacks));
    }
    if (u.bootstrap && u.bootstrap.length) {
      lines.push('bootstrap = ' + tomlStrArray(u.bootstrap));
    }
    lines.push('use_private_rdns = ' + (u.use_private_rdns === false ? 'false' : 'true'));
    if (u.private_rdns && u.private_rdns.length) {
      lines.push('private_rdns = ' + tomlStrArray(u.private_rdns));
    }
    lines.push('edns_client_subnet = ' + (u.edns_client_subnet ? 'true' : 'false'));
    const ecsV4 = (u.ecs_ipv4_prefix === undefined || u.ecs_ipv4_prefix === null)
      ? 24
      : Math.max(0, Math.min(32, Number(u.ecs_ipv4_prefix)));
    const ecsV6 = (u.ecs_ipv6_prefix === undefined || u.ecs_ipv6_prefix === null)
      ? 56
      : Math.max(0, Math.min(128, Number(u.ecs_ipv6_prefix)));
    lines.push('ecs_ipv4_prefix = ' + ecsV4);
    lines.push('ecs_ipv6_prefix = ' + ecsV6);
    if (u.ecs_custom_ip) {
      lines.push('ecs_custom_ip = ' + tomlQuote(u.ecs_custom_ip));
    }
    (u.conditional || []).forEach((c) => {
      if (!c.domain) return;
      lines.push('');
      lines.push('[[upstreams.conditional]]');
      lines.push('domain = ' + tomlQuote(c.domain));
      lines.push('servers = ' + tomlStrArray(c.servers || []));
    });

    const ca = cfg.cache || {};
    lines.push('');
    lines.push('[cache]');
    lines.push('shard_count = ' + Math.max(1, Number(ca.shard_count || 16)));
    lines.push('max_entries_per_shard = ' + Math.max(1, Number(ca.max_entries_per_shard || 1024)));
    lines.push('stale_grace_secs = ' + Math.max(0, Number(ca.stale_grace_secs || 0)));
    lines.push('stale_reply_ttl_secs = ' + Math.max(0, Number(ca.stale_reply_ttl_secs || 0)));
    lines.push('min_ttl_secs = ' + Math.max(0, Number(ca.min_ttl_secs || 0)));
    lines.push('max_ttl_secs = ' + Math.max(1, Number(ca.max_ttl_secs || 86400)));
    lines.push('optimistic = ' + (ca.optimistic ? 'true' : 'false'));
    const optMaxAge = (ca.optimistic_max_age_secs === undefined || ca.optimistic_max_age_secs === null)
      ? 86400
      : Math.max(0, Number(ca.optimistic_max_age_secs));
    lines.push('optimistic_max_age_secs = ' + optMaxAge);

    const r = cfg.rules || {};
    lines.push('');
    lines.push('[rules]');
    const updateInterval = (r.update_interval_secs === undefined || r.update_interval_secs === null)
      ? 3600
      : Math.max(0, Number(r.update_interval_secs));
    lines.push('update_interval_secs = ' + updateInterval);
    if (r.lists_dir) lines.push('lists_dir = ' + tomlQuote(r.lists_dir));
    if (r.dhcp_leases_path) lines.push('dhcp_leases_path = ' + tomlQuote(r.dhcp_leases_path));
    lines.push('custom_rules = ' + tomlStrArray(r.custom_rules || []));
    if (r.blocked_services && r.blocked_services.length) {
      lines.push('blocked_services = ' + tomlStrArray(r.blocked_services));
    }
    lines.push('safe_search_enabled = ' + (r.safe_search_enabled ? 'true' : 'false'));
    if (r.safe_search_engines && r.safe_search_engines.length) {
      lines.push('safe_search_engines = ' + tomlStrArray(r.safe_search_engines));
    }
    (r.service_schedules || []).forEach((sch) => {
      if (!sch.service_id || !sch.start || !sch.end) return;
      lines.push('');
      lines.push('[[rules.service_schedules]]');
      lines.push('service_id = ' + tomlQuote(sch.service_id));
      if (sch.days && sch.days.length) lines.push('days = ' + tomlStrArray(sch.days));
      lines.push('start = ' + tomlQuote(sch.start));
      lines.push('end = ' + tomlQuote(sch.end));
      if (sch.clients && sch.clients.length) lines.push('clients = ' + tomlStrArray(sch.clients));
      if (sch.tags && sch.tags.length) lines.push('tags = ' + tomlStrArray(sch.tags));
    });
    (r.lists || []).forEach((fl) => {
      if (!fl.path) return;
      lines.push('');
      lines.push('[[rules.lists]]');
      if (fl.name) lines.push('name = ' + tomlQuote(fl.name));
      lines.push('path = ' + tomlQuote(fl.path));
      if (fl.url) lines.push('url = ' + tomlQuote(fl.url));
      if (fl.enabled === false) lines.push('enabled = false');
      if (fl.whitelist === true) lines.push('whitelist = true');
      if (fl.clients && fl.clients.length) lines.push('clients = ' + tomlStrArray(fl.clients));
      if (fl.tags && fl.tags.length) lines.push('tags = ' + tomlStrArray(fl.tags));
    });

    (cfg.clients || []).forEach((cl) => {
      if (!cl.name) return;
      lines.push('');
      lines.push('[[clients]]');
      lines.push('name = ' + tomlQuote(cl.name));
      if (cl.ips && cl.ips.length) lines.push('ips = ' + tomlStrArray(cl.ips));
      if (cl.cidrs && cl.cidrs.length) lines.push('cidrs = ' + tomlStrArray(cl.cidrs));
      if (cl.tags && cl.tags.length) lines.push('tags = ' + tomlStrArray(cl.tags));
      if (cl.upstreams && cl.upstreams.length) lines.push('upstreams = ' + tomlStrArray(cl.upstreams));
      if (cl.filtering_enabled === false) lines.push('filtering_enabled = false');
    });

    const a = cfg.admin || {};
    lines.push('');
    lines.push('[admin]');
    lines.push('enabled = ' + (a.enabled ? 'true' : 'false'));
    lines.push('listen = ' + tomlQuote(a.listen || '127.0.0.1:8080'));
    if (a.auth_token) {
      lines.push('auth_token = ' + tomlQuote(a.auth_token));
    }
    if (a.tls_cert) {
      lines.push('tls_cert = ' + tomlQuote(a.tls_cert));
    }
    if (a.tls_key) {
      lines.push('tls_key = ' + tomlQuote(a.tls_key));
    }
    const sessionTtl = (a.session_ttl_secs === undefined || a.session_ttl_secs === null)
      ? 86400
      : Math.max(60, Number(a.session_ttl_secs));
    lines.push('session_ttl_secs = ' + sessionTtl);
    if (a.query_log_path) {
      lines.push('query_log_path = ' + tomlQuote(a.query_log_path));
    }
    const flushSecs = (a.query_log_flush_secs === undefined || a.query_log_flush_secs === null)
      ? 60
      : Math.max(0, Number(a.query_log_flush_secs));
    lines.push('query_log_flush_secs = ' + flushSecs);
    lines.push('query_log_compress = ' + (a.query_log_compress === false ? 'false' : 'true'));
    lines.push('query_log_max_bytes = ' + Math.max(0, Number(a.query_log_max_bytes || 0)));
    const retentionDays = (a.query_log_retention_days === undefined || a.query_log_retention_days === null)
      ? 30
      : Math.max(0, Number(a.query_log_retention_days));
    lines.push('query_log_retention_days = ' + retentionDays);
    if (a.stats_path) {
      lines.push('stats_path = ' + tomlQuote(a.stats_path));
    }
    return lines.join('\n') + '\n';
  }

  function makeDynRow(fields, removeLabel = 'Remove') {
    const row = document.createElement('div');
    row.className = 'dyn-row';
    fields.forEach((f) => {
      if (f.type === 'checkbox') {
        const lbl = document.createElement('label');
        lbl.className = 'dyn-check';
        const inp = document.createElement('input');
        inp.type = 'checkbox';
        inp.checked = Boolean(f.checked);
        inp.dataset.field = f.name;
        const txt = document.createElement('span');
        txt.textContent = f.label || f.name;
        lbl.appendChild(inp);
        lbl.appendChild(txt);
        row.appendChild(lbl);
      } else {
        const inp = document.createElement('input');
        inp.type = 'text';
        inp.placeholder = f.placeholder || '';
        inp.value = f.value || '';
        inp.dataset.field = f.name;
        row.appendChild(inp);
      }
    });
    const del = document.createElement('button');
    del.type = 'button';
    del.className = 'btn btn-danger btn-sm';
    del.textContent = removeLabel;
    del.addEventListener('click', () => row.remove());
    row.appendChild(del);
    return row;
  }

  function addUpstreamRow(url = '') {
    $('cfgUpstreamsList').appendChild(makeDynRow([
      { name: 'url', placeholder: 'udp://1.1.1.1:53 or tls://9.9.9.9:853', value: url }
    ]));
  }

  function addCondRow(domain = '', servers = []) {
    $('cfgCondList').appendChild(makeDynRow([
      { name: 'domain', placeholder: 'Domain suffix (e.g. lan)', value: domain },
      { name: 'servers', placeholder: 'Comma-separated upstreams', value: (servers || []).join(', ') }
    ]));
  }

  function cloneFilterLists(lists) {
    if (!Array.isArray(lists)) return [];
    return lists
      .filter((fl) => fl && typeof fl === 'object')
      .map((fl) => ({
        name: String(fl.name || '').trim(),
        path: String(fl.path || '').trim(),
        url: String(fl.url || '').trim(),
        enabled: fl.enabled !== false,
        whitelist: fl.whitelist === true,
        clients: Array.isArray(fl.clients) ? fl.clients.map((c) => String(c)) : [],
        tags: Array.isArray(fl.tags) ? fl.tags.map((t) => String(t)) : []
      }))
      .filter((fl) => fl.path);
  }

  function addClientRow(name = '', ips = [], cidrs = [], tags = [], upstreams = [], filteringEnabled = true) {
    $('cfgClientsWrap').appendChild(makeDynRow([
      { name: 'name', placeholder: 'Client name', value: name },
      { name: 'ips', placeholder: 'IPs (comma-sep)', value: (ips || []).join(', ') },
      { name: 'cidrs', placeholder: 'CIDRs (comma-sep)', value: (cidrs || []).join(', ') },
      { name: 'tags', placeholder: 'Tags (comma-sep)', value: (tags || []).join(', ') },
      { name: 'upstreams', placeholder: 'Custom upstreams (comma-sep)', value: (upstreams || []).join(', ') },
      { name: 'filtering_enabled', type: 'checkbox', label: 'Filter', checked: filteringEnabled !== false }
    ]));
  }

  function splitCsv(str) {
    return String(str || '').split(',').map((s) => s.trim()).filter(Boolean);
  }

  function populateConfigForm(data) {
    const s = data.server || {};
    $('cfg_listen_udp').value = s.listen_udp || '';
    $('cfg_listen_tcp').value = s.listen_tcp || '';
    $('cfg_workers').value = s.workers ?? 0;
    $('cfg_reuse_port').checked = Boolean(s.reuse_port);
    $('cfg_io_backend').value = s.io_backend || 'auto';
    $('cfg_block_mode').value = s.block_mode || 'null_ip';
    $('cfg_block_ipv4').value = s.block_ipv4 || '';
    $('cfg_block_ipv6').value = s.block_ipv6 || '';
    $('cfg_blocked_response_ttl').value = s.blocked_response_ttl ?? 60;
    $('cfg_ratelimit_qps').value = s.ratelimit_qps ?? 0;
    $('cfg_allowed_clients').value = (s.allowed_clients || []).join(', ');
    $('cfg_disallowed_clients').value = (s.disallowed_clients || []).join(', ');
    $('cfg_disallowed_domains').value = (s.disallowed_domains || []).join(', ');
    $('cfg_tls_cert').value = s.tls_cert || '';
    $('cfg_tls_key').value = s.tls_key || '';
    $('cfg_listen_dot').value = s.listen_dot || '';
    $('cfg_listen_doh').value = s.listen_doh || '';
    $('cfg_listen_doq').value = s.listen_doq || '';
    $('cfg_listen_doh3').value = s.listen_doh3 || '';

    const u = data.upstreams || {};
    $('cfg_up_policy').value = u.policy || 'fastest';
    $('cfg_up_timeout').value = u.timeout_ms ?? 2000;
    $('cfg_up_fallbacks').value = (u.fallbacks || []).join(', ');
    $('cfg_up_bootstrap').value = (u.bootstrap || []).join(', ');
    $('cfg_up_use_private_rdns').checked = u.use_private_rdns !== false;
    $('cfg_up_private_rdns').value = (u.private_rdns || []).join(', ');
    $('cfg_up_ecs_enabled').checked = Boolean(u.edns_client_subnet);
    $('cfg_up_ecs_ipv4_prefix').value = u.ecs_ipv4_prefix ?? 24;
    $('cfg_up_ecs_ipv6_prefix').value = u.ecs_ipv6_prefix ?? 56;
    $('cfg_up_ecs_custom_ip').value = u.ecs_custom_ip || '';
    $('cfgUpstreamsList').innerHTML = '';
    (u.servers || []).forEach((srv) => addUpstreamRow(srv));
    $('cfgCondList').innerHTML = '';
    (u.conditional || []).forEach((c) => addCondRow(c.domain, c.servers));

    const ca = data.cache || {};
    $('cfg_cache_shards').value = ca.shard_count ?? 16;
    $('cfg_cache_entries').value = ca.max_entries_per_shard ?? 1024;
    $('cfg_cache_stale_grace').value = ca.stale_grace_secs ?? 30;
    $('cfg_cache_stale_ttl').value = ca.stale_reply_ttl_secs ?? 5;
    $('cfg_cache_min_ttl').value = ca.min_ttl_secs ?? 0;
    $('cfg_cache_max_ttl').value = ca.max_ttl_secs ?? 86400;
    $('cfg_cache_optimistic').checked = Boolean(ca.optimistic);
    $('cfg_cache_optimistic_max_age').value = ca.optimistic_max_age_secs ?? 86400;

    const r = data.rules || {};
    $('cfg_rules_update_interval').value = r.update_interval_secs ?? 3600;
    $('cfg_rules_lists_dir').value = r.lists_dir || '';
    $('cfg_dhcp_leases').value = r.dhcp_leases_path || '';
    state.cfgFilterLists = cloneFilterLists(r.lists);
    $('cfg_custom_rules').value = (r.custom_rules || []).join('\n');
    state.cfgBlockedServices = Array.isArray(r.blocked_services) ? r.blocked_services.slice() : [];
    state.cfgServiceSchedules = Array.isArray(r.service_schedules)
      ? r.service_schedules.map((sch) => ({
          service_id: sch.service_id || '',
          days: Array.isArray(sch.days) ? sch.days.slice() : [],
          start: sch.start || '',
          end: sch.end || '',
          clients: Array.isArray(sch.clients) ? sch.clients.slice() : [],
          tags: Array.isArray(sch.tags) ? sch.tags.slice() : []
        }))
      : [];
    state.cfgSafeSearchEnabled = Boolean(r.safe_search_enabled);
    state.cfgSafeSearchEngines = Array.isArray(r.safe_search_engines) ? r.safe_search_engines.slice() : [];

    $('cfgClientsWrap').innerHTML = '';
    (data.clients || []).forEach((cl) => addClientRow(cl.name, cl.ips, cl.cidrs, cl.tags, cl.upstreams, cl.filtering_enabled));

    const a = data.admin || {};
    $('cfg_admin_enabled').checked = Boolean(a.enabled);
    $('cfg_admin_listen').value = a.listen || '';
    $('cfg_admin_token').value = '';
    $('cfg_admin_auth_username').value = a.auth_username || '';
    $('cfgPasswordAuthHint').textContent = a.auth_password_configured ? '(password configured)' : '(not configured)';
    state.cfgPasswordConfigured = Boolean(a.auth_password_configured);
    $('cfg_pw_username').value = a.auth_username || state.username || 'admin';
    $('cfg_pw_current').value = '';
    $('cfg_pw_new').value = '';
    $('cfg_pw_confirm').value = '';
    $('cfgPwCurrentWrap').classList.toggle('hidden', !state.cfgPasswordConfigured);
    $('cfg_pw_current').required = state.cfgPasswordConfigured && !state.token;
    $('cfg_admin_tls_cert').value = a.tls_cert || '';
    $('cfg_admin_tls_key').value = a.tls_key || '';
    $('cfg_admin_session_ttl').value = a.session_ttl_secs ?? 86400;
    $('cfg_admin_qlog_path').value = a.query_log_path || '';
    $('cfg_admin_qlog_flush_secs').value = a.query_log_flush_secs ?? 60;
    $('cfg_admin_qlog_compress').checked = a.query_log_compress !== false;
    $('cfg_admin_qlog_max_bytes').value = a.query_log_max_bytes ?? 0;
    $('cfg_admin_qlog_retention_days').value = a.query_log_retention_days ?? 30;
    $('cfg_admin_stats_path').value = a.stats_path || '';
    state.cfgAuthTokenSet = Boolean(a.auth_token_set);
    $('cfgTokenHint').textContent = state.cfgAuthTokenSet ? '(currently set)' : '(not set)';

    $('cfgTomlEditor').value = data.toml || buildTomlFromConfig(readConfigForm());
    state.cfgRawDirty = false;
  }

  function readConfigForm() {
    const upServers = Array.from($('cfgUpstreamsList').querySelectorAll('.dyn-row'))
      .map((row) => row.querySelector('[data-field="url"]').value.trim())
      .filter(Boolean);

    const conditional = Array.from($('cfgCondList').querySelectorAll('.dyn-row'))
      .map((row) => ({
        domain: row.querySelector('[data-field="domain"]').value.trim(),
        servers: splitCsv(row.querySelector('[data-field="servers"]').value)
      }))
      .filter((c) => c.domain);

    const custom_rules = $('cfg_custom_rules').value
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);

    const clients = Array.from($('cfgClientsWrap').querySelectorAll('.dyn-row'))
      .map((row) => ({
        name: row.querySelector('[data-field="name"]').value.trim(),
        ips: splitCsv(row.querySelector('[data-field="ips"]').value),
        cidrs: splitCsv(row.querySelector('[data-field="cidrs"]').value),
        tags: splitCsv(row.querySelector('[data-field="tags"]').value),
        upstreams: splitCsv(row.querySelector('[data-field="upstreams"]').value),
        filtering_enabled: row.querySelector('[data-field="filtering_enabled"]').checked
      }))
      .filter((cl) => cl.name);

    return {
      server: {
        listen_udp: $('cfg_listen_udp').value.trim(),
        listen_tcp: $('cfg_listen_tcp').value.trim(),
        workers: Number($('cfg_workers').value || 0),
        reuse_port: $('cfg_reuse_port').checked,
        io_backend: $('cfg_io_backend').value || 'auto',
        block_mode: $('cfg_block_mode').value,
        block_ipv4: $('cfg_block_ipv4').value.trim(),
        block_ipv6: $('cfg_block_ipv6').value.trim(),
        blocked_response_ttl: $('cfg_blocked_response_ttl').value === ''
          ? 60
          : Math.max(0, Number($('cfg_blocked_response_ttl').value)),
        ratelimit_qps: Math.max(0, Number($('cfg_ratelimit_qps').value || 0)),
        allowed_clients: splitCsv($('cfg_allowed_clients').value),
        disallowed_clients: splitCsv($('cfg_disallowed_clients').value),
        disallowed_domains: splitCsv($('cfg_disallowed_domains').value),
        tls_cert: $('cfg_tls_cert').value.trim(),
        tls_key: $('cfg_tls_key').value.trim(),
        listen_dot: $('cfg_listen_dot').value.trim(),
        listen_doh: $('cfg_listen_doh').value.trim(),
        listen_doq: $('cfg_listen_doq').value.trim(),
        listen_doh3: $('cfg_listen_doh3').value.trim()
      },
      upstreams: {
        policy: $('cfg_up_policy').value,
        timeout_ms: Number($('cfg_up_timeout').value || 2000),
        servers: upServers,
        fallbacks: splitCsv($('cfg_up_fallbacks').value),
        bootstrap: splitCsv($('cfg_up_bootstrap').value),
        use_private_rdns: $('cfg_up_use_private_rdns').checked,
        private_rdns: splitCsv($('cfg_up_private_rdns').value),
        conditional,
        edns_client_subnet: $('cfg_up_ecs_enabled').checked,
        ecs_ipv4_prefix: $('cfg_up_ecs_ipv4_prefix').value === ''
          ? 24
          : Math.max(0, Math.min(32, Number($('cfg_up_ecs_ipv4_prefix').value))),
        ecs_ipv6_prefix: $('cfg_up_ecs_ipv6_prefix').value === ''
          ? 56
          : Math.max(0, Math.min(128, Number($('cfg_up_ecs_ipv6_prefix').value))),
        ecs_custom_ip: $('cfg_up_ecs_custom_ip').value.trim()
      },
      cache: {
        shard_count: Number($('cfg_cache_shards').value || 16),
        max_entries_per_shard: Number($('cfg_cache_entries').value || 1024),
        stale_grace_secs: Number($('cfg_cache_stale_grace').value || 0),
        stale_reply_ttl_secs: Number($('cfg_cache_stale_ttl').value || 0),
        min_ttl_secs: Math.max(0, Number($('cfg_cache_min_ttl').value || 0)),
        max_ttl_secs: Number($('cfg_cache_max_ttl').value || 86400),
        optimistic: $('cfg_cache_optimistic').checked,
        optimistic_max_age_secs: $('cfg_cache_optimistic_max_age').value === ''
          ? 86400
          : Math.max(0, Number($('cfg_cache_optimistic_max_age').value))
      },
      rules: {
        update_interval_secs: $('cfg_rules_update_interval').value === ''
          ? 3600
          : Math.max(0, Number($('cfg_rules_update_interval').value)),
        lists_dir: $('cfg_rules_lists_dir').value.trim(),
        dhcp_leases_path: $('cfg_dhcp_leases').value.trim(),
        lists: cloneFilterLists(state.cfgFilterLists),
        custom_rules,
        blocked_services: state.cfgBlockedServices.slice(),
        service_schedules: state.cfgServiceSchedules.map((sch) => ({
          service_id: sch.service_id,
          days: (sch.days || []).slice(),
          start: sch.start,
          end: sch.end,
          clients: (sch.clients || []).slice(),
          tags: (sch.tags || []).slice()
        })),
        safe_search_enabled: state.cfgSafeSearchEnabled,
        safe_search_engines: state.cfgSafeSearchEngines.slice()
      },
      clients,
      admin: {
        enabled: $('cfg_admin_enabled').checked,
        listen: $('cfg_admin_listen').value.trim(),
        auth_token: $('cfg_admin_token').value,
        tls_cert: $('cfg_admin_tls_cert').value.trim(),
        tls_key: $('cfg_admin_tls_key').value.trim(),
        session_ttl_secs: $('cfg_admin_session_ttl').value === ''
          ? 86400
          : Math.max(60, Number($('cfg_admin_session_ttl').value)),
        query_log_path: $('cfg_admin_qlog_path').value.trim(),
        query_log_flush_secs: $('cfg_admin_qlog_flush_secs').value === ''
          ? 60
          : Math.max(0, Number($('cfg_admin_qlog_flush_secs').value)),
        query_log_compress: $('cfg_admin_qlog_compress').checked,
        query_log_max_bytes: Math.max(0, Number($('cfg_admin_qlog_max_bytes').value || 0)),
        query_log_retention_days: $('cfg_admin_qlog_retention_days').value === ''
          ? 30
          : Math.max(0, Number($('cfg_admin_qlog_retention_days').value)),
        stats_path: $('cfg_admin_stats_path').value.trim()
      }
    };
  }

  function currentTomlText() {
    if (state.cfgMode === 'toml') {
      return $('cfgTomlEditor').value;
    }
    return buildTomlFromConfig(readConfigForm());
  }

  function setConfigMode(mode) {
    if (mode === state.cfgMode) return;
    if (mode === 'toml') {
      $('cfgTomlEditor').value = buildTomlFromConfig(readConfigForm());
      state.cfgRawDirty = false;
    } else if (state.cfgRawDirty) {
      setCfgBanner('Warning: Unsaved Raw TOML edits are not loaded into the structured form and will be discarded if you save from Structured Form.', 'warn');
    }
    state.cfgMode = mode;
    $('modeFormBtn').classList.toggle('active', mode === 'form');
    $('modeTomlBtn').classList.toggle('active', mode === 'toml');
    $('cfgFormWrap').classList.toggle('hidden', mode !== 'form');
    $('cfgTomlWrap').classList.toggle('hidden', mode !== 'toml');
  }

  async function loadConfig() {
    setCfgBanner('', '');
    try {
      const data = await apiFetch('/api/config');
      state.cfgLoaded = true;
      state.cfgWritable = Boolean(data.writable);
      $('cfgPath').textContent = data.config_path || '(in-memory / no config file)';
      const badge = $('cfgWritableBadge');
      badge.className = 'pill ' + (state.cfgWritable ? 'pill-ok' : 'pill-warn');
      badge.textContent = state.cfgWritable ? 'Writable' : 'Read-only';
      $('cfgSaveBtn').disabled = !state.cfgWritable;
      populateConfigForm(data);
    } catch (err) {
      if (err.status !== 401) {
        setCfgBanner('Failed to load configuration: ' + err.message, 'err');
      }
    }
  }

  async function validateConfig() {
    const toml = currentTomlText();
    try {
      await apiJson('/api/config/validate', 'POST', { toml });
      setCfgBanner('Configuration TOML is valid.', 'ok');
    } catch (err) {
      if (err.status !== 401) {
        setCfgBanner('Validation error: ' + err.message, 'err');
      }
    }
  }

  async function updateAdminPassword() {
    const username = $('cfg_pw_username').value.trim();
    const currentPassword = $('cfg_pw_current').value;
    const newPassword = $('cfg_pw_new').value;
    const confirmPassword = $('cfg_pw_confirm').value;
    if (!username) {
      showToast('Username is required', 'err');
      return;
    }
    if (newPassword.length < 8) {
      showToast('New password must be at least 8 characters', 'err');
      return;
    }
    if (newPassword !== confirmPassword) {
      showToast('New passwords do not match', 'err');
      return;
    }
    const payload = { username, password: newPassword };
    if (state.cfgPasswordConfigured) {
      payload.current_password = currentPassword;
    }
    const btn = $('cfgUpdatePasswordBtn');
    const origText = btn.textContent;
    btn.disabled = true;
    btn.textContent = 'Updating...';
    try {
      const res = await fetch('/api/auth/password', {
        method: 'POST',
        credentials: 'same-origin',
        headers: Object.assign(
          { 'Content-Type': 'application/json' },
          state.token ? { Authorization: 'Bearer ' + state.token } : {}
        ),
        body: JSON.stringify(payload)
      });
      let data = null;
      try { data = await res.json(); } catch (_) { data = null; }
      if (!res.ok) {
        const msg = (data && data.error) ? data.error : ('HTTP ' + res.status);
        showToast('Password update failed: ' + msg, 'err');
        return;
      }
      state.username = (data && data.username) ? data.username : username;
      state.authRequired = true;
      state.passwordAuth = true;
      state.cfgPasswordConfigured = true;
      $('cfg_admin_auth_username').value = state.username;
      $('cfgPasswordAuthHint').textContent = '(password configured)';
      $('cfg_pw_username').value = state.username;
      $('cfg_pw_current').value = '';
      $('cfg_pw_new').value = '';
      $('cfg_pw_confirm').value = '';
      $('cfgPwCurrentWrap').classList.remove('hidden');
      $('cfg_pw_current').required = !state.token;
      updateAuthControls();
      showToast('Admin password updated', 'ok');
    } catch (err) {
      showToast('Password update failed: ' + err.message, 'err');
    } finally {
      btn.disabled = false;
      btn.textContent = origText;
    }
  }

  async function saveConfig() {
    const toml = currentTomlText();
    try {
      const r = await apiJson('/api/config', 'PUT', { toml });
      const notes = ['Configuration saved.'];
      if (r.reloaded_rules) {
        notes.push('Rules reloaded (gen #' + r.generation + ', ' + fmtNum(r.rule_count) + ' rules).');
      }
      if (r.restart_required) {
        notes.push('Restart required for listener/worker/cache changes to take effect.');
      }
      setCfgBanner(notes.join(' '), r.restart_required ? 'warn' : 'ok');
      showToast('Configuration saved', 'ok');
      await loadConfig();
    } catch (err) {
      if (err.status !== 401) {
        setCfgBanner('Save failed: ' + err.message, 'err');
      }
    }
  }

  async function clearCache(btn) {
    const origText = btn ? btn.textContent : '';
    if (btn) {
      btn.disabled = true;
      btn.textContent = 'Clearing...';
    }
    try {
      const r = await apiJson('/api/cache/clear', 'POST', {});
      const removed = Number(r.entries_removed || 0);
      showToast('Cleared DNS cache (' + fmtNum(removed) + ' entries removed)', 'ok');
      if (state.tab === 'dashboard') refreshDashboard();
    } catch (err) {
      if (err.status !== 401) showToast('Clear cache failed: ' + err.message, 'err');
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = origText;
      }
    }
  }

  // --- Event wiring ---
  function initEvents() {
    $('themeToggleBtn').addEventListener('click', toggleTheme);

    $('signOutBtn').addEventListener('click', () => {
      signOut();
    });
    $('toggleSetupPasswordVisBtn').addEventListener('click', () => {
      const inp = $('setupPasswordInput');
      const showing = inp.type === 'text';
      inp.type = showing ? 'password' : 'text';
      $('toggleSetupPasswordVisBtn').textContent = showing ? 'Show' : 'Hide';
    });
    $('setupAuthForm').addEventListener('submit', (ev) => {
      ev.preventDefault();
      submitInitialSetup($('setupUsernameInput').value, $('setupPasswordInput').value, $('setupConfirmInput').value);
    });
    $('authModePasswordBtn').addEventListener('click', () => setAuthMode('password'));
    $('authModeTokenBtn').addEventListener('click', () => setAuthMode('token'));
    $('togglePasswordVisBtn').addEventListener('click', () => {
      const inp = $('passwordInput');
      const showing = inp.type === 'text';
      inp.type = showing ? 'password' : 'text';
      $('togglePasswordVisBtn').textContent = showing ? 'Show' : 'Hide';
    });
    $('closePasswordAuthBtn').addEventListener('click', () => {
      if (state.auth === 'authenticated') hideAuthGate();
    });
    $('passwordAuthForm').addEventListener('submit', (ev) => {
      ev.preventDefault();
      loginWithPassword($('usernameInput').value, $('passwordInput').value);
    });

    $('authToggleBtn').addEventListener('click', () => {
      if ($('authGate').classList.contains('hidden')) {
        $('tokenInput').value = state.token;
        showAuthGate('', state.auth === 'authenticated');
      } else if (state.auth === 'authenticated') {
        hideAuthGate();
      }
    });
    $('closeAuthBtn').addEventListener('click', () => {
      if (state.auth === 'authenticated') hideAuthGate();
    });
    $('toggleTokenVisBtn').addEventListener('click', () => {
      const inp = $('tokenInput');
      const showing = inp.type === 'text';
      inp.type = showing ? 'password' : 'text';
      $('toggleTokenVisBtn').textContent = showing ? 'Show' : 'Hide';
    });
    $('clearTokenBtn').addEventListener('click', () => {
      state.token = '';
      $('tokenInput').value = '';
      localStorage.removeItem('nxdrop_token');
      state.cfgLoaded = false;
      setAuthError('');
      showToast('Auth token cleared', 'warn');
      checkAuthStatus();
    });
    $('authForm').addEventListener('submit', (ev) => {
      ev.preventDefault();
      probeAuth($('tokenInput').value, true);
    });

    $('refreshBtn').addEventListener('click', () => {
      if (state.auth === 'authenticated') refreshActive();
      else checkAuthStatus();
    });

    document.querySelectorAll('.tab').forEach((btn) => {
      btn.addEventListener('click', () => setTab(btn.dataset.tab));
    });
    window.addEventListener('hashchange', () => {
      const h = location.hash.replace(/^#/, '');
      if (VALID_TABS.has(h) && h !== state.tab) setTab(h, false);
    });

    $('applyPolicyBtn').addEventListener('click', async () => {
      const mode = $('policySelect').value;
      try {
        await apiJson('/api/upstream-mode', 'POST', { mode });
        showToast('Upstream policy set to ' + mode, 'ok');
        refreshDashboard();
      } catch (err) {
        if (err.status !== 401) showToast('Failed to set policy: ' + err.message, 'err');
      }
    });

    $('clearCacheBtn').addEventListener('click', () => clearCache($('clearCacheBtn')));
    $('cfgClearCacheBtn').addEventListener('click', () => clearCache($('cfgClearCacheBtn')));

    // Protection pause / resume controls
    $('protResumeBtn').addEventListener('click', () => setProtection(true, 0));
    document.querySelectorAll('[data-pause-secs]').forEach((btn) => {
      btn.addEventListener('click', () => {
        setProtection(false, Number(btn.dataset.pauseSecs || 0));
      });
    });

    // DNS Rewrites controls
    $('rewriteType').addEventListener('change', updateRewriteValueInput);
    updateRewriteValueInput();
    $('addRewriteForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const domain = $('rewriteDomain').value.trim();
      const type = $('rewriteType').value;
      const val = $('rewriteValue').value.trim();
      const rule = buildDnsRewriteRule(domain, type, val);
      if (!rule) {
        showToast('Enter a valid domain and value', 'warn');
        return;
      }
      const btn = $('addRewriteBtn');
      btn.disabled = true;
      try {
        const r = await apiJson('/api/rules', 'POST', { rule });
        $('rewriteDomain').value = '';
        if (!NO_VALUE_REWRITE_TYPES.has(type)) {
          $('rewriteValue').value = '';
        }
        state.cfgLoaded = false;
        showToast('Added DNS rewrite ' + domain + ' (' + type + ', gen #' + r.generation + ')', 'ok');
        await refreshRewrites();
      } catch (err) {
        if (err.status !== 401) showToast('Add rewrite failed: ' + err.message, 'err');
      } finally {
        btn.disabled = false;
      }
    });

    // Delegated quick block/allow, custom rule delete, and filter list install/remove
    document.addEventListener('click', (ev) => {
      const quickBtn = ev.target.closest('[data-quick-rule]');
      if (quickBtn) {
        addQuickRule(quickBtn.dataset.quickRule);
        return;
      }
      const delBtn = ev.target.closest('[data-del-rule]');
      if (delBtn) {
        deleteCustomRule(delBtn.dataset.delRule);
        return;
      }
      const catBtn = ev.target.closest('[data-catalog-category]');
      if (catBtn) {
        state.catalogCategory = catBtn.dataset.catalogCategory || 'all';
        renderCatalog(state.catalog, state.installedLists);
        return;
      }
      const installBtn = ev.target.closest('[data-install-catalog]');
      if (installBtn) {
        installCatalogList(installBtn.dataset.installCatalog);
        return;
      }
      const delListBtn = ev.target.closest('[data-del-list]');
      if (delListBtn) {
        removeFilterList(delListBtn.dataset.delList, delListBtn);
        return;
      }
      const editClientBtn = ev.target.closest('[data-edit-client-idx]');
      if (editClientBtn) {
        const cl = state.clientsData.clients[Number(editClientBtn.dataset.editClientIdx)];
        if (cl) fillClientForm(cl, true);
        return;
      }
      const delClientBtn = ev.target.closest('[data-del-client]');
      if (delClientBtn) {
        removeClient(delClientBtn.dataset.delClient, delClientBtn);
        return;
      }
      const overrideBtn = ev.target.closest('[data-override-lease-idx]');
      if (overrideBtn) {
        const lease = state.clientsData.leases[Number(overrideBtn.dataset.overrideLeaseIdx)];
        if (lease) {
          fillClientForm({
            name: lease.name || lease.ip,
            ips: lease.ip ? [lease.ip] : [],
            cidrs: [],
            tags: [],
            filtering_enabled: true
          }, false);
        }
      }
    });

    // Query log controls
    const triggerQueryLogSearch = () => {
      state.qlOffset = 0;
      refreshQueryLog();
    };
    $('qlogFilterForm').addEventListener('submit', (ev) => {
      ev.preventDefault();
      triggerQueryLogSearch();
    });
    ['qlogDomain', 'qlogClient'].forEach((id) => {
      $(id).addEventListener('input', () => {
        clearTimeout(state.searchTimer);
        state.searchTimer = setTimeout(triggerQueryLogSearch, 250);
      });
    });
    ['qlAction', 'qlCache', 'qlogRange', 'qlLimit'].forEach((id) => {
      $(id).addEventListener('change', triggerQueryLogSearch);
    });
    $('qlClearBtn').addEventListener('click', () => {
      $('qlogDomain').value = '';
      $('qlogClient').value = '';
      $('qlAction').value = '';
      $('qlCache').value = '';
      $('qlogRange').value = '';
      triggerQueryLogSearch();
    });
    $('qlPrevBtn').addEventListener('click', () => {
      const limit = Math.max(1, Number($('qlLimit').value || 100));
      state.qlOffset = Math.max(0, state.qlOffset - limit);
      refreshQueryLog();
    });
    $('qlNextBtn').addEventListener('click', () => {
      if (!state.qlHasMore) return;
      const limit = Math.max(1, Number($('qlLimit').value || 100));
      state.qlOffset += limit;
      refreshQueryLog();
    });
    $('qlPauseBtn').addEventListener('click', () => {
      state.qlPaused = !state.qlPaused;
      $('qlPauseBtn').textContent = state.qlPaused ? 'Resume' : 'Pause';
    });

    // Blocked Services & Safe Search controls
    $('servicesGrid').addEventListener('change', (ev) => {
      const inp = ev.target.closest('[data-service-id]');
      if (!inp) return;
      const id = inp.dataset.serviceId;
      const next = new Set(state.blockedServices || []);
      if (inp.checked) next.add(id);
      else next.delete(id);
      saveServices(Array.from(next), state.safeSearchEnabled, state.safeSearchEngines,
        (inp.checked ? 'Blocked ' : 'Unblocked ') + id);
    });
    $('safeSearchEnabledToggle').addEventListener('change', (ev) => {
      const enabled = Boolean(ev.target.checked);
      saveServices(state.blockedServices, enabled, state.safeSearchEngines,
        enabled ? 'Safe Search enabled' : 'Safe Search disabled');
    });
    $('safeSearchEnginesGrid').addEventListener('change', (ev) => {
      const inp = ev.target.closest('[data-safe-engine]');
      if (!inp) return;
      const id = inp.dataset.safeEngine;
      const next = new Set(state.safeSearchEngines || []);
      if (inp.checked) next.add(id);
      else next.delete(id);
      saveServices(state.blockedServices, state.safeSearchEnabled, Array.from(next),
        'Updated Safe Search engines');
    });
    $('addScheduleForm').addEventListener('submit', (ev) => {
      ev.preventDefault();
      const serviceId = $('schedService').value;
      const start = $('schedStart').value;
      const end = $('schedEnd').value;
      if (!serviceId || !start || !end) return;
      if (start === end) {
        showToast('Schedule start and end times must differ', 'err');
        return;
      }
      const checkedDays = Array.from($('schedDaysGroup').querySelectorAll('input[type="checkbox"]:checked'))
        .map((el) => el.value);
      const days = (checkedDays.length === 0 || checkedDays.length === 7) ? [] : checkedDays;
      const nextSched = {
        service_id: serviceId,
        days,
        start,
        end,
        clients: splitCsv($('schedClients').value),
        tags: splitCsv($('schedTags').value)
      };
      const next = (state.serviceSchedules || []).concat([nextSched]);
      $('schedClients').value = '';
      $('schedTags').value = '';
      saveServices(state.blockedServices, state.safeSearchEnabled, state.safeSearchEngines,
        'Added schedule for ' + serviceId, next);
    });
    $('serviceSchedulesBody').addEventListener('click', (ev) => {
      const btn = ev.target.closest('[data-del-schedule]');
      if (!btn) return;
      const idx = Number(btn.dataset.delSchedule);
      if (!Number.isInteger(idx) || idx < 0 || idx >= (state.serviceSchedules || []).length) return;
      const next = state.serviceSchedules.filter((_, i) => i !== idx);
      saveServices(state.blockedServices, state.safeSearchEnabled, state.safeSearchEngines,
        'Removed service schedule', next);
    });

    // Rules controls
    $('ruleTestForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const domain = $('testDomain').value.trim();
      if (!domain) return;
      const params = new URLSearchParams({ domain, qtype: $('testQtype').value });
      const client = $('testClient').value.trim();
      if (client) params.set('client', client);
      try {
        const r = await apiFetch('/api/rules/test?' + params.toString());
        const box = $('ruleTestResult');
        const cls = r.action === 'block' ? 'b-block' : (r.action === 'rewrite' ? 'b-rewrite' : 'b-allow');
        const qtypeText = r.qtype ? qtypeLabel(r.qtype) : $('testQtype').value;
        const listPart = r.has_rule_loc
          ? '<span class="badge b-category">List #' + esc(r.list_idx ?? 0) +
            (r.list_name ? ' (' + esc(r.list_name) + ')' : '') + '</span>'
          : '';
        const matched = r.has_rule_loc
          ? (r.rule_text ? 'Rule: <code>' + esc(r.rule_text) + '</code>' : '<span class="meta-text">Matched compiled rule</span>')
          : '<span class="meta-text">No matching rule (default allow)</span>';
        box.innerHTML = '<code>' + esc(r.domain) + '</code>' +
          '<span class="badge b-proto">' + esc(qtypeText) + '</span>' +
          '<span class="badge ' + cls + '">' + esc(r.action) + '</span>' +
          listPart +
          '<span>' + matched + '</span>';
        box.classList.remove('hidden');
      } catch (err) {
        if (err.status !== 401) showToast('Rule test failed: ' + err.message, 'err');
      }
    });

    $('checkUpdatesBtn').addEventListener('click', async () => {
      const btn = $('checkUpdatesBtn');
      const origText = btn.textContent;
      btn.disabled = true;
      btn.textContent = 'Checking...';
      try {
        const r = await apiJson('/api/lists/check-updates', 'POST', {});
        const checked = Number(r.checked || 0);
        const updated = Number(r.updated || 0);
        const unchanged = Number(r.not_modified || 0);
        const failed = Number(r.failed || 0);
        const summary = checked === 0
          ? 'No remote filter lists to check'
          : 'Checked ' + checked + ' list' + (checked === 1 ? '' : 's') + ': ' +
            updated + ' updated, ' + unchanged + ' unchanged' +
            (failed > 0 ? ', ' + failed + ' failed' : '');
        showToast(summary, failed > 0 ? 'warn' : 'ok');
        await refreshRules();
      } catch (err) {
        if (err.status !== 401) showToast('Update check failed: ' + err.message, 'err');
      } finally {
        btn.disabled = false;
        btn.textContent = origText;
      }
    });

    $('reloadListsBtn').addEventListener('click', async () => {
      try {
        const r = await apiJson('/api/reload', 'POST', {});
        showToast('Reloaded filter lists (gen #' + r.generation + ', ' + fmtNum(r.rule_count) + ' rules)', 'ok');
        refreshRules();
      } catch (err) {
        if (err.status !== 401) showToast('Reload failed: ' + err.message, 'err');
      }
    });

    $('addListForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const name = $('newListName').value.trim();
      const url = $('newListUrl').value.trim();
      if (!name || !url) return;
      const btn = $('addListSubmitBtn');
      const origText = btn.textContent;
      btn.disabled = true;
      btn.textContent = 'Downloading...';
      try {
        const r = await apiJson('/api/lists', 'POST', { name, url });
        $('newListName').value = '';
        $('newListUrl').value = '';
        state.cfgLoaded = false;
        showToast('Added list ' + name + ' (gen #' + r.generation + ', ' + fmtNum(r.rule_count) + ' rules)', 'ok');
        await refreshRules();
      } catch (err) {
        if (err.status !== 401) showToast('Add list failed: ' + err.message, 'err');
      } finally {
        btn.disabled = false;
        btn.textContent = origText;
      }
    });

    $('installStarterBtn').addEventListener('click', async () => {
      if (state.starterInstallProgress) return;
      const pending = (state.catalog || []).filter((c) => c.recommended && !c.installed && !state.catalogPendingIds.has(c.id));
      if (!pending.length) return;
      let installedCount = 0;
      let failedCount = 0;
      let lastErr = '';
      try {
        for (let i = 0; i < pending.length; i++) {
          const itemId = pending[i].id;
          if (state.catalogPendingIds.has(itemId)) continue;
          state.starterInstallProgress = 'Installing ' + (i + 1) + '/' + pending.length + '...';
          state.catalogPendingIds.add(itemId);
          renderCatalog(state.catalog, state.installedLists);
          try {
            await apiJson('/api/lists', 'POST', { id: itemId });
            installedCount++;
          } catch (err) {
            if (err.status === 401) return;
            failedCount++;
            lastErr = err.message;
          } finally {
            state.catalogPendingIds.delete(itemId);
          }
        }
        state.cfgLoaded = false;
        if (failedCount === 0) {
          showToast('Installed ' + installedCount + ' recommended list' + (installedCount === 1 ? '' : 's'), 'ok');
        } else {
          showToast('Installed ' + installedCount + ', ' + failedCount + ' failed (' + lastErr + ')', 'warn');
        }
        await refreshRules();
      } finally {
        state.starterInstallProgress = '';
        renderCatalog(state.catalog, state.installedLists);
      }
    });

    $('addRuleForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const rule = $('newRuleInput').value.trim();
      if (!rule) return;
      $('newRuleInput').value = '';
      await addQuickRule(rule);
    });

    // Clients controls
    $('clientCancelEditBtn').addEventListener('click', resetClientForm);
    $('clientForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const name = $('clientName').value.trim();
      if (!name) return;
      const payload = {
        name,
        ips: splitCsv($('clientIps').value),
        cidrs: splitCsv($('clientCidrs').value),
        tags: splitCsv($('clientTags').value),
        upstreams: splitCsv($('clientUpstreams').value),
        filtering_enabled: $('clientFilteringEnabled').checked
      };
      const btn = $('clientSaveBtn');
      const origText = btn.textContent;
      btn.disabled = true;
      btn.textContent = 'Saving...';
      try {
        const data = await apiJson('/api/clients', 'POST', payload);
        state.cfgLoaded = false;
        renderClients(data);
        resetClientForm();
        showToast('Saved client ' + name, 'ok');
      } catch (err) {
        if (err.status !== 401) showToast('Save client failed: ' + err.message, 'err');
      } finally {
        btn.disabled = false;
        btn.textContent = origText;
      }
    });

    // Config controls
    $('modeFormBtn').addEventListener('click', () => setConfigMode('form'));
    $('modeTomlBtn').addEventListener('click', () => setConfigMode('toml'));
    $('cfgTomlEditor').addEventListener('input', () => { state.cfgRawDirty = true; });
    $('addUpstreamBtn').addEventListener('click', () => addUpstreamRow(''));
    $('addCondBtn').addEventListener('click', () => addCondRow('', []));
    $('addClientBtn').addEventListener('click', () => addClientRow('', [], [], []));
    $('cfgValidateBtn').addEventListener('click', validateConfig);
    $('cfgPasswordForm').addEventListener('submit', (ev) => {
      ev.preventDefault();
      updateAdminPassword();
    });
    $('cfgSaveBtn').addEventListener('click', saveConfig);
  }

  function refreshActive() {
    refreshProtection();
    if (state.tab === 'dashboard') refreshDashboard();
    else if (state.tab === 'querylog') refreshQueryLog();
    else if (state.tab === 'rules') refreshRules();
    else if (state.tab === 'rewrites') refreshRewrites();
    else if (state.tab === 'clients') refreshClients();
    else if (state.tab === 'config') loadConfig();
  }

  // --- Boot ---
  applyTheme(localStorage.getItem('nxdrop_theme'));
  $('tokenInput').value = state.token;
  initEvents();

  const initialTab = location.hash.replace(/^#/, '');
  state.tab = VALID_TABS.has(initialTab) ? initialTab : 'dashboard';
  checkAuthStatus();

  setInterval(() => {
    if (document.hidden || state.auth !== 'authenticated') return;
    refreshProtection();
    if (state.tab === 'dashboard') refreshDashboard();
    else if (state.tab === 'querylog' && !state.qlPaused && state.qlOffset === 0) refreshQueryLog();
  }, 5000);
})();
