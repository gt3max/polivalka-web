/**
 * API Adapter - универсальный для Local и Cloud
 * С поддержкой JWT авторизации для Cloud mode
 *
 * Использование:
 * <script src="api-adapter.js"></script>
 * <script>
 *   // Все API вызовы автоматически роутятся
 *   const data = await API.get('/status');
 * </script>
 */

// Определяем режим работы (Local или Cloud)
const urlParams = new URLSearchParams(window.location.search);
const DEVICE_ID = urlParams.get('device');
const IS_CLOUD = window.location.hostname === 'gt3max.github.io' ||
                 window.location.hostname === 'plantapp.pro' ||
                 window.location.hostname === 'www.plantapp.pro' ||
                 window.location.hostname === 'localhost';

// Pages that don't require authentication (match with or without .html)
const publicPages = ['login', 'index', 'login.html', 'index.html', ''];
// Pages that require device ID
const deviceRequiredPages = ['home', 'sensor', 'timer', 'settings', 'calibration', 'update', 'trends', 'online', 'ota'];

const currentPage = window.location.pathname.split('/').pop().replace('.html', '') || 'index';

// ============ Auth Functions ============

const Auth = {
  // Get stored access token
  getToken: function() {
    return localStorage.getItem('access_token');
  },

  // Get refresh token
  getRefreshToken: function() {
    return localStorage.getItem('refresh_token');
  },

  // Check if token is expired (with 5 min buffer)
  isTokenExpired: function() {
    const expires = parseInt(localStorage.getItem('token_expires') || '0');
    return Date.now() > (expires - 300000); // 5 min buffer
  },

  // Check if user is logged in
  isLoggedIn: function() {
    return this.getToken() && !this.isTokenExpired();
  },

  // Get user email
  getUserEmail: function() {
    return localStorage.getItem('user_email');
  },

  // Clear all auth data (logout).
  // 🔴 04.12.2026: the reason is written down — the next «why did the admin panel log me out» is read, not guessed.
  clear: function(why) {
    try {
      localStorage.setItem('auth_cleared', JSON.stringify({
        at: new Date().toISOString(), why: why || 'logout', page: window.location.pathname }));
    } catch (e) { /* storage full or blocked — clearing still goes on */ }
    localStorage.removeItem('access_token');
    localStorage.removeItem('refresh_token');
    localStorage.removeItem('user_email');
    localStorage.removeItem('token_expires');
    localStorage.removeItem('admin_role');   // 10.12.2026: ответ сервера «админ ли» — только для вошедшего
  },

  // Redirect to login page
  redirectToLogin: function() {
    const returnUrl = window.location.href;
    window.location.href = `/login?return=${encodeURIComponent(returnUrl)}`;
  },

  // 🔴 04.12.2026 (plantapp documentation/Fable/2026-12-04_admin_login_wallet_review.md): the admin panel left open
  // overnight showed 401 everywhere by morning. The server never refused (its log: no denials); the SITE erased the
  // login: any non-2xx of /auth/refresh — and any 401 in API.fetch of a sibling tab (storage is shared) — cleared it.
  // Now: only a definitive server refusal erases the login; a hiccup (network on wake, 5xx, 429, gateway 401 without
  // `code`) keeps it and is retried by the next request. And the login slides (`rotate: true`) — it no longer dies
  // after 30 days.
  // Definitive refusals — `auth_handler._refresh_denied` codes.
  FINAL_CODES: ['expired', 'bad_signature', 'wrong_type', 'no_user', 'revoked', 'reused'],
  // {ok, final, why} of the last refresh: `final` — the login is gone, go to the login page.
  lastRefresh: { ok: null, final: false, why: '' },
  _flight: null,

  // One refresh per tab at a time, and one across tabs (navigator.locks): two tabs sending the same old refresh token
  // after the server rotated it would look like token reuse to the server and kill the session.
  refresh: function() {
    if (this._flight) return this._flight;
    const before = this.getToken();
    const run = () => this._refreshOnce(before);
    const locks = (typeof navigator !== 'undefined' && navigator.locks) ? navigator.locks : null;
    this._flight = Promise.resolve(locks ? locks.request('auth-refresh', run) : run())
      .then(r => { this._flight = null; return r; }, e => { this._flight = null; throw e; });
    return this._flight;
  },

  _refreshOnce: async function(before) {
    // Another tab refreshed while we waited for the lock — use its token, no network.
    if (this.getToken() && this.getToken() !== before && !this.isTokenExpired()) {
      this.lastRefresh = { ok: true, final: false, why: 'another tab refreshed' };
      return true;
    }
    const refreshToken = this.getRefreshToken();
    if (!refreshToken) {
      this.lastRefresh = { ok: false, final: true, why: 'no refresh token' };
      this._goLoginSoon();
      return false;
    }
    let res;
    try {
      res = await fetch(`${API.cloudBase}/auth/refresh`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ refresh_token: refreshToken, rotate: true })
      });
    } catch (err) {
      this.lastRefresh = { ok: false, final: false, why: 'network' };
      return false;
    }
    let data = null;
    try { data = await res.json(); } catch (e) { data = null; }
    if (res.ok && data && data.access_token) {
      localStorage.setItem('access_token', data.access_token);
      localStorage.setItem('token_expires', Date.now() + (data.expires_in * 1000));
      // The server sends a new refresh token about once a week; keep the old one otherwise (never write "undefined").
      if (typeof data.refresh_token === 'string' && data.refresh_token) {
        localStorage.setItem('refresh_token', data.refresh_token);
      }
      this.lastRefresh = { ok: true, final: false, why: 'refreshed' };
      return true;
    }
    if (res.status === 401 && data && this.FINAL_CODES.includes(data.code)) {
      this.clear('refresh ' + data.code);
      this.lastRefresh = { ok: false, final: true, why: 'refresh ' + data.code };
      this._goLoginSoon();
      return false;
    }
    this.lastRefresh = { ok: false, final: false, why: 'refresh HTTP ' + res.status };
    return false;
  },

  // To the login page once per tab, never from a public page (login.html sends a live token on to /fleet — a loop).
  _goLoginSoon: function() {
    if (this._leaving || !IS_CLOUD || publicPages.includes(currentPage)) return;
    this._leaving = true;
    this.redirectToLogin();
  },

  // Logout (call API and clear local)
  logout: async function() {
    const token = this.getToken();
    if (token) {
      try {
        await fetch(`${API.cloudBase}/auth/logout`, {
          method: 'POST',
          headers: { 'Authorization': `Bearer ${token}` }
        });
      } catch (err) {
        // Ignore logout errors
      }
    }
    this.clear('logout');
    window.location.href = '/login';
  }
};

// ============ API Adapter ============

const API = {
  // Cloud API (AWS Lambda) - EU region (Frankfurt)
  cloudBase: 'https://p0833p2v29.execute-api.eu-central-1.amazonaws.com',

  // Local API (ESP32 WebServer)
  localBase: '',

  // Current device ID
  deviceId: DEVICE_ID,

  // Get full endpoint URL
  getEndpoint: function(path) {
    if (IS_CLOUD && DEVICE_ID) {
      return `${this.cloudBase}/device/${DEVICE_ID}${path}`;
    } else if (IS_CLOUD && !DEVICE_ID) {
      return `${this.cloudBase}${path}`;
    } else {
      return `/api${path}`;
    }
  },

  // Get auth headers for Cloud mode
  getAuthHeaders: function() {
    if (!IS_CLOUD) return {};

    const token = Auth.getToken();
    if (token) {
      return { 'Authorization': `Bearer ${token}` };
    }
    return {};
  },

  // Wrapper для fetch с автоматическим роутингом и авторизацией
  fetch: async function(path, options = {}) {
    // In Cloud mode, ensure we're logged in (except for auth endpoints)
    if (IS_CLOUD && !path.startsWith('/auth') && Auth.isTokenExpired()) {
      // A hiccup keeps the login and goes on with the old token; only a definitive refusal leaves (refresh does it).
      await Auth.refresh();
      if (Auth.lastRefresh.final) throw new Error('Session expired. Please login again.');
    }

    const send = () => fetch(this.getEndpoint(path), {
      ...options,
      headers: { ...this.getAuthHeaders(), ...(options.headers || {}) },
      cache: 'no-store'
    });
    let response = await send();

    // 401: refresh once and repeat; never erase the login here (04.12.2026 — a sibling tab's 401 erased it)
    if (response.status === 401 && IS_CLOUD && !path.startsWith('/auth')) {
      if (await Auth.refresh()) response = await send();
      if (response.status === 401) {
        throw new Error(Auth.lastRefresh.final ? 'Session expired. Please login again.'
                                               : 'Server did not accept the request — try again.');
      }
    }

    if (!response.ok) {
      const error = await response.json().catch(() => ({}));
      throw new Error(error.error || `API error: ${response.status}`);
    }

    return response;
  },

  // F8: send a device command and wait (up to ~5 s) for the DEVICE's answer via the
  // existing GET /device/{id}/command/{command_id}. Returns {status:'success'|'error'|'pending',
  // message, result} — pages show "Saved" only on success, the device's text on error.
  commandAndWait: async function(command, params, deviceId) {
    const dev = deviceId || DEVICE_ID;
    const sent = await this.fetchGlobal(`/device/${dev}/command`, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({command: command, params: params || {}})
    }).then(r => r.json());
    if (!sent || !sent.command_id) return {status: 'error', message: (sent && sent.error) || 'Not sent'};
    for (let i = 0; i < 10; i++) {
      await new Promise(r => setTimeout(r, 500));
      try {
        const c = await this.fetchGlobal(`/device/${dev}/command/${sent.command_id}`).then(r => r.json());
        if (c.status === 'success' || c.status === 'completed') return {status: 'success', message: c.message, result: c.result};
        if (c.status === 'error') return {status: 'error', message: c.message || 'Device refused'};
      } catch (e) { /* keep waiting */ }
    }
    return {status: 'pending', message: 'Sent, device has not answered yet'};
  },

  // Fetch global endpoint (no /device/{id} prefix, e.g. /plants/*)
  fetchGlobal: async function(path, options = {}) {
    if (IS_CLOUD && !path.startsWith('/auth') && Auth.isTokenExpired()) {
      await Auth.refresh();
      if (Auth.lastRefresh.final) throw new Error('Session expired. Please login again.');
    }
    const url = IS_CLOUD ? `${this.cloudBase}${path}` : `/api${path}`;
    const send = () => fetch(url, { ...options, headers: { ...this.getAuthHeaders(), ...(options.headers || {}) },
                                    cache: 'no-store' });
    let response = await send();
    // 401: refresh once and repeat; the login is erased only by a definitive refusal inside Auth.refresh (04.12.2026)
    if (response.status === 401 && IS_CLOUD && !path.startsWith('/auth')) {
      if (await Auth.refresh()) response = await send();
      if (response.status === 401) {
        throw new Error(Auth.lastRefresh.final ? 'Session expired. Please login again.'
                                               : 'Server did not accept the request — try again.');
      }
    }
    if (!response.ok) {
      const error = await response.json().catch(() => ({}));
      throw new Error(error.error || `API error: ${response.status}`);
    }
    return response;
  },

  // GET request with response normalization
  get: async function(path) {
    const data = await this.fetch(path).then(r => r.json());
    return this.normalize(data, path);
  },

  // Normalize Cloud response to match Local API format for consistency
  normalize: function(data, path) {
    if (!IS_CLOUD || !data) return data;

    // /status endpoint normalization
    if (path === '/status') {
      // Cloud uses 'online', Local uses 'wifi_connected' - provide both
      if (data.online !== undefined && data.wifi_connected === undefined) {
        data.wifi_connected = data.online;
      }
    }

    return data;
  },

  // POST request
  post: async function(path, data) {
    return this.fetch(path, {
      method: 'POST',
      headers: data ? {'Content-Type': 'application/json'} : {},
      body: data ? JSON.stringify(data) : undefined
    }).then(r => r.json());
  }
};

// ============ Initialization ============

// Cloud mode auth check
if (IS_CLOUD && !publicPages.includes(currentPage)) {
  // Check if logged in
  if (!Auth.getToken()) {
    console.warn('[API Adapter] Not logged in, redirecting to login');
    Auth.redirectToLogin();
  } else if (Auth.isTokenExpired()) {
    // Refresh; a definitive refusal leads to the login page inside Auth.refresh, a hiccup is retried later (04.12.2026)
    Auth.refresh().then(success => {
      if (!success) console.warn('[API Adapter] Token refresh did not go through: ' + Auth.lastRefresh.why);
    });
  }
  // Another tab erased the login (definitive refusal or logout) — leave this one too, once.
  if (typeof window.addEventListener === 'function') {
    window.addEventListener('storage', e => {
      if (e && e.key === 'refresh_token' && !e.newValue) Auth._goLoginSoon();
    });
  }
}

// Redirect to fleet if Cloud mode without device ID (on device pages)
if (IS_CLOUD && !DEVICE_ID && deviceRequiredPages.includes(currentPage)) {
  console.warn('[API Adapter] No device ID in Cloud mode, redirecting to fleet');
  window.location.href = '/fleet';
}

// В Cloud mode: добавить ?device=XX ко всем внутренним ссылкам (кроме fleet, login)
if (IS_CLOUD && DEVICE_ID) {
  document.addEventListener('DOMContentLoaded', function() {
    document.querySelectorAll('a[href]').forEach(link => {
      const href = link.getAttribute('href');
      // Только локальные ссылки (не fleet, login, внешние)
      if (href && !href.includes('?') && !href.includes('fleet') &&
          !href.includes('login') && !href.startsWith('http') && href.startsWith('/')) {
        link.setAttribute('href', `${href}?device=${DEVICE_ID}`);
      }
      // Ссылки с якорем (/calibration#pump)
      if (href && href.includes('#') && !href.includes('?') && !href.startsWith('http') && href.startsWith('/')) {
        const [page, anchor] = href.split('#');
        link.setAttribute('href', `${page}?device=${DEVICE_ID}#${anchor}`);
      }
    });
  });
}

console.log('[API Adapter] Mode:', IS_CLOUD ? 'Cloud' : 'Local',
            '| Device:', DEVICE_ID || 'N/A',
            '| Auth:', IS_CLOUD ? (Auth.isLoggedIn() ? 'OK' : 'Required') : 'N/A');
