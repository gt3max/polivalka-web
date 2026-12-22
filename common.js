/**
 * Common Utilities for PlantApp Web Interface
 * Shared across all pages to avoid code duplication
 *
 * Usage: <script src="common.js"></script> (after api-adapter.js)
 */

// ============ Clean URLs ============
// Remove .html from browser address bar (keep file loading via GitHub Pages)
if (window.location.pathname.endsWith('.html') && window.location.pathname !== '/index.html') {
  const clean = window.location.pathname.replace('.html', '') + window.location.search + window.location.hash;
  history.replaceState(null, '', clean);
}

// ============ Admin ============
// 10.12.2026: почт админов на сайте нет (публичный репо). Кто админ — говорит сервер (GET /user/role, тот же
// account_role, что решает доступ к /admin/*). Ответ хранится вместе с почтой, для которой он получен: вошёл другой
// человек — флаг не его. isAdmin() синхронна (Fleet зовёт её при отрисовке); флаг влияет только на вид — данные
// админки сервер отдаёт только админу.
function isAdmin() {
  const email = (localStorage.getItem('user_email') || '').toLowerCase();
  try {
    const r = JSON.parse(localStorage.getItem('admin_role') || 'null');
    return !!(r && email && r.email === email && r.is_admin === true);
  } catch (e) { return false; }
}

function adminRoleKnown() {
  const email = (localStorage.getItem('user_email') || '').toLowerCase();
  try { const r = JSON.parse(localStorage.getItem('admin_role') || 'null'); return !!(r && r.email === email); }
  catch (e) { return false; }
}

// Спросить сервер и запомнить. Вернёт true/false (админ ли), null — не удалось спросить (флаг не трогаем).
async function refreshAdminRole() {
  const email = (localStorage.getItem('user_email') || '').toLowerCase();
  if (!email || !localStorage.getItem('access_token') || typeof API === 'undefined') return null;
  try {
    const res = await fetch(`${API.cloudBase}/user/role`, { headers: API.getAuthHeaders(), cache: 'no-store' });
    if (!res.ok) return null;
    const d = await res.json();
    const было = isAdmin();
    localStorage.setItem('admin_role', JSON.stringify({ email, is_admin: d.is_admin === true }));
    const стало = isAdmin();
    if (было !== стало) {
      showAdminOnly();
      // Fleet рисует вид админа при загрузке — один раз перерисовать заново (пометка на сессию от цикла)
      if (/\/fleet(\.html)?$/.test(location.pathname) && !sessionStorage.getItem('admin_role_reload')) {
        sessionStorage.setItem('admin_role_reload', '1');
        location.reload();
      }
    }
    return стало;
  } catch (e) { return null; }
}

// 20.12.2026 (owner): the admin / user boundary — ONE mark. Everything only the admin may see carries `data-admin`
// and starts `hidden`; it opens only when the server said this account is the admin, and closes again when it said
// not. The list of such things is Polivalka documentation/admin_boundary.json, kept by scripts/admin_boundary_check.py.
// The look only: the server refuses every admin action to anyone else by itself (account_role).
function showAdminOnly() {
  const on = isAdmin();
  document.querySelectorAll('[data-admin]').forEach(el => { el.hidden = !on; });
}
// The door of an admin-only page (Polivalka admin_boundary.json "pages"): asks the server fresh, every time.
// true → open; false → this account is not the admin: leave for the board's home page; null → the server did not
// answer: the page stays shut (nothing admin opens on a guess).
async function adminPageGate() {
  const r = await refreshAdminRole();
  if (r === false) {
    const dev = new URLSearchParams(location.search).get('device');
    location.replace('/home?device=' + encodeURIComponent(dev || ''));   // no board → the adapter sends to /fleet
  }
  return r;
}
if (typeof document !== 'undefined' && document.head) {
  // pages without the design kit's [hidden] rule (their own `.nav a { display }` would win over the attribute)
  const st = document.createElement('style');
  st.textContent = '[data-admin][hidden]{display:none!important}';
  document.head.appendChild(st);
}

// При каждой загрузке страницы — свежий ответ сервера (роль могли снять или дать)
if (typeof document !== 'undefined') {
  document.addEventListener('DOMContentLoaded', function () { refreshAdminRole(); });
}

// ============ Universal Clock ============
/**
 * Start a universal clock that updates header-time element every second.
 * Shows current browser time, NOT device telemetry timestamp.
 * Call this from any page that has <div id="header-time">
 */
function startHeaderClock() {
  const timeEl = document.getElementById('header-time');
  if (!timeEl) return;

  function updateClock() {
    const now = new Date();
    const timeStr = now.toLocaleTimeString('en-US', {
      hour: '2-digit',
      minute: '2-digit',
      hour12: false
    });
    timeEl.textContent = timeStr;
    timeEl.className = 'mono';
  }

  updateClock(); // Initial update
  setInterval(updateClock, 1000); // Update every second
}

// Auto-start clock when DOM is ready
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', startHeaderClock);
} else {
  startHeaderClock();
}

// ============ State Display ============
/**
 * Map internal controller states to user-friendly display
 * Internal: DISABLED, LAUNCH, ACTIVE, STANDBY, PULSE, SETTLE, CHECK, WATERING, COOLDOWN, EMERGENCY
 * User-friendly: Standby 💤, Watering 💧, Emergency ⚠️
 */
function mapStateToDisplay(state, pumpRunning = false) {
  if (pumpRunning) {
    return { text: 'Watering', emoji: '💧', color: 'var(--c-stat-water, #1976d2)', bg: 'var(--c-surface-alt, #e3f2fd)' };
  }

  const s = (state || '').toUpperCase();

  if (s === 'EMERGENCY' || s.includes('ERROR')) {
    return { text: 'Emergency', emoji: '⚠️', color: 'var(--c-tox-title, #c62828)', bg: 'var(--c-tox-bg, #ffebee)' };
  }

  if (['WATERING', 'PULSE', 'SETTLE', 'CHECK'].includes(s)) {
    return { text: 'Watering', emoji: '💧', color: 'var(--c-stat-water, #1976d2)', bg: 'var(--c-surface-alt, #e3f2fd)' };
  }

  if (!s) return { text: '—', emoji: '', color: 'var(--c-text-secondary, #666)', bg: 'var(--c-track, #f5f5f5)' };   // no state from the board: no data, not "Standby" (tail 3)
  return { text: 'Standby', emoji: '💤', color: 'var(--c-text-secondary, #666)', bg: 'var(--c-track, #f5f5f5)' };
}

// ============ Time Formatting ============
/**
 * Format timestamp to relative time (e.g., "5m ago", "2h ago")
 * @param {number} timestamp - Unix timestamp (seconds or milliseconds)
 */
function timeAgo(timestamp) {
  if (!timestamp) return 'never';

  // Convert seconds to milliseconds if needed
  const ms = timestamp < 10000000000 ? timestamp * 1000 : timestamp;
  const seconds = Math.floor((Date.now() - ms) / 1000);

  if (seconds < 0) return 'just now';
  if (seconds < 60) return `${seconds}s ago`;

  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;

  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;

  const days = Math.floor(hours / 24);
  return `${days}d ago`;
}

/**
 * Format time as HH:MM from Date or timestamp
 */
function formatTime(dateOrTimestamp) {
  const date = typeof dateOrTimestamp === 'number'
    ? new Date(dateOrTimestamp < 10000000000 ? dateOrTimestamp * 1000 : dateOrTimestamp)
    : dateOrTimestamp;
  return date.toTimeString().substring(0, 5);
}

// ============ Battery Display ============
/**
 * Format battery status for display
 * РАЗДЕЛ 3 — ЕДИНОЕ правило отображения заряда (единственное место на этот репо).
 * Заряд показываем в ПРОЦЕНТАХ; порог AC — по SOC%.
 *   percent==null   → onPower ? "⚡ AC" : "🔋 —"
 *   !onPower        → "🔋 XX%"          (на батарее: всегда %)
 *   onPower & <85%  → "🔋 XX% ⚡"        (на питании, ещё заряжается → число + молния)
 *   onPower & ≥85%  → "⚡ AC"           (на питании, заряжен)
 * Порог 85% по SOC, а НЕ по напряжению: под зарядкой напряжение упирается в плато
 * ~4.18В уже к ~78% (логи EBB339), поэтому воль-порог не даёт AC при высоком заряде.
 * 85% выбран по 6-мес логам: "полный на питании" проседает до 88.5% (BC67E9) —
 * 85% даёт запас 3.5%, чтобы полный аккум всегда был AC, без мигания. Унифицирует
 * платы с аккумулятором (≥85%→AC) и без (фантом ~99%→AC).
 * @param {number|null} percent  SOC %
 * @param {number|null} voltage  battery voltage (V) — больше не в решении, оставлен для совместимости
 * @param {boolean} onPower      on external power (N_PG/IO12)
 */
function formatBattery(percent, voltage, onPower) {
  // The rule lives in device_parts.js (one copy for board and site, owner 29.11.2026)
  return DP.powerShort({ac: !!onPower, pct: percent, v: voltage});
}
// Helper: extract on_power from a battery object (fallback to charging for old fw).
function batteryOnPower(b) {
  if (!b) return false;
  return (b.on_power !== undefined && b.on_power !== null) ? b.on_power : !!b.charging;
}

// ============ Toast Notifications ============
/**
 * Show toast notification
 * @param {string} message - Message to display
 * @param {string} type - 'success', 'error', 'info', 'warning'
 */
// Her message (SnackBar, 16.12): one box for every page message — showToast() and alert() both land in the click guard's
// #ui-toast below (floating at the bottom, her primary green, red for a failure, 4 s, 250 ms in — kit/design_rules.md).
function showToast(message, type = 'info') {
  window.__uiMessage(canonBoardText(message), type, 4000);
}

// ============ Utilities ============
/**
 * ===== Timezone helpers (correct per-device local time) =====
 * The device runs on POSIX TZ strings; the browser reports IANA. This maps the
 * browser's IANA zone to the POSIX strings used by the settings.html dropdown, so we
 * can auto-set a device's timezone at claim and prompt the user when it's unset.
 * Without this, every device stays on the firmware default CET/CEST regardless of
 * where it physically is (Timer fires at the wrong hour, pump can run at night).
 */
const IANA_TO_POSIX = {
  'Europe/London':'GMT0BST,M3.5.0,M10.5.0','Europe/Dublin':'GMT0BST,M3.5.0,M10.5.0',
  'Europe/Lisbon':'WET0WEST,M3.5.0,M10.5.0',
  'Europe/Berlin':'CET-1CEST,M3.5.0,M10.5.0/3','Europe/Paris':'CET-1CEST,M3.5.0,M10.5.0/3',
  'Europe/Madrid':'CET-1CEST,M3.5.0,M10.5.0/3','Europe/Rome':'CET-1CEST,M3.5.0,M10.5.0/3',
  'Europe/Amsterdam':'CET-1CEST,M3.5.0,M10.5.0/3','Europe/Brussels':'CET-1CEST,M3.5.0,M10.5.0/3',
  'Europe/Vienna':'CET-1CEST,M3.5.0,M10.5.0/3','Europe/Prague':'CET-1CEST,M3.5.0,M10.5.0/3',
  'Europe/Warsaw':'CET-1CEST,M3.5.0,M10.5.0/3','Europe/Zurich':'CET-1CEST,M3.5.0,M10.5.0/3',
  'Europe/Stockholm':'CET-1CEST,M3.5.0,M10.5.0/3','Europe/Oslo':'CET-1CEST,M3.5.0,M10.5.0/3',
  'Europe/Copenhagen':'CET-1CEST,M3.5.0,M10.5.0/3','Europe/Budapest':'CET-1CEST,M3.5.0,M10.5.0/3',
  'Europe/Kiev':'EET-2EEST,M3.5.0,M10.5.0/3','Europe/Kyiv':'EET-2EEST,M3.5.0,M10.5.0/3',
  'Europe/Athens':'EET-2EEST,M3.5.0,M10.5.0/3','Europe/Bucharest':'EET-2EEST,M3.5.0,M10.5.0/3',
  'Europe/Helsinki':'EET-2EEST,M3.5.0,M10.5.0/3','Europe/Riga':'EET-2EEST,M3.5.0,M10.5.0/3',
  'Europe/Moscow':'MSK-3','Europe/Istanbul':'<TRT>-3',
  'America/Anchorage':'AKST9AKDT,M3.2.0,M11.1.0',
  'America/Los_Angeles':'PST8PDT,M3.2.0,M11.1.0','America/Vancouver':'PST8PDT,M3.2.0,M11.1.0',
  'America/Tijuana':'PST8PDT,M3.2.0,M11.1.0',
  'America/Denver':'MST7MDT,M3.2.0,M11.1.0','America/Edmonton':'MST7MDT,M3.2.0,M11.1.0',
  'America/Phoenix':'MST7',
  'America/Chicago':'CST6CDT,M3.2.0,M11.1.0','America/Mexico_City':'CST6CDT,M3.2.0,M11.1.0',
  'America/Winnipeg':'CST6CDT,M3.2.0,M11.1.0',
  'America/New_York':'EST5EDT,M3.2.0,M11.1.0','America/Toronto':'EST5EDT,M3.2.0,M11.1.0',
  'America/Puerto_Rico':'AST4','America/St_Johns':'NST3:30NDT,M3.2.0,M11.1.0',
  'Pacific/Honolulu':'HST10',
  'America/Sao_Paulo':'<-03>3','America/Argentina/Buenos_Aires':'<-03>3','America/Montevideo':'<-03>3',
  'America/Caracas':'<-04>4','America/Lima':'<-05>5','America/Bogota':'<-05>5',
  'America/Santiago':'<CLT>4<CLST>,M9.1.6/24,M4.1.6/24',
  'Asia/Tokyo':'JST-9','Asia/Seoul':'KST-9',
  'Asia/Shanghai':'CST-8','Asia/Hong_Kong':'CST-8','Asia/Taipei':'CST-8',
  'Asia/Bangkok':'<+07>-7','Asia/Jakarta':'<+07>-7','Asia/Ho_Chi_Minh':'<+07>-7',
  'Asia/Kathmandu':'<+0545>-5:45',
  'Asia/Kolkata':'IST-5:30','Asia/Colombo':'IST-5:30',
  'Asia/Dubai':'<+04>-4','Asia/Riyadh':'<+03>-3','Asia/Kuwait':'<+03>-3','Asia/Qatar':'<+03>-3',
  'Asia/Jerusalem':'IST-2IDT,M3.4.4/26,M10.5.0',
  'Asia/Almaty':'<+06>-6','Asia/Karachi':'<+05>-5','Asia/Kabul':'<+045>-4:30',
  'Africa/Cairo':'EET-2','Africa/Johannesburg':'CAT-2','Africa/Nairobi':'EAT-3','Africa/Lagos':'WAT-1',
  'Australia/Sydney':'AEST-10AEDT,M10.1.0,M4.1.0','Australia/Melbourne':'AEST-10AEDT,M10.1.0,M4.1.0',
  'Australia/Adelaide':'ACST-9:30ACDT,M10.1.0,M4.1.0','Australia/Perth':'AWST-8',
  'Pacific/Auckland':'NZST-12NZDT,M9.5.0,M4.1.0','Pacific/Fiji':'<+11>-11',
  'Pacific/Port_Moresby':'<+10>-10','Pacific/Pago_Pago':'<-11>11'
};

function browserIanaTimezone() {
  try { return Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (e) { return ''; }
}

// Browser's zone as a POSIX TZ string the device understands, or null if the zone
// isn't in our curated map (we intentionally do NOT guess a malformed POSIX string;
// the Settings prompt lets the user pick manually instead).
function browserPosixTimezone() {
  return IANA_TO_POSIX[browserIanaTimezone()] || null;
}

// The cloud returns the IANA default 'Europe/Warsaw' when no timezone was ever stored.
// A real selection is always a POSIX string from the dropdown, never this value — so
// this reliably means "timezone never set on this device".
function isTimezoneUnset(tz) {
  return !tz || tz === 'Europe/Warsaw';
}

// Push the browser's timezone to a specific device. Reuses the existing, tested
// POST /device/{id}/time/timezone (saves to DynamoDB + sends set_timezone MQTT).
// Non-fatal: the claim/whatever succeeds regardless.
async function setDeviceTimezoneFromBrowser(deviceId) {
  const posix = browserPosixTimezone();
  if (!posix || !deviceId) return false;
  try {
    await API.fetchGlobal('/device/' + deviceId + '/time/timezone', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ timezone: posix })
    });
    return true;
  } catch (e) {
    console.warn('[TZ] auto-set failed for', deviceId, e);
    return false;
  }
}

/**
 * Promise-based sleep
 */
function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

/**
 * Navigate to page preserving device_id in Cloud mode
 */
function navigateTo(page) {
  if (typeof IS_CLOUD !== 'undefined' && IS_CLOUD && typeof DEVICE_ID !== 'undefined' && DEVICE_ID) {
    if (page.includes('#')) {
      const [path, anchor] = page.split('#');
      location.href = path + '?device=' + DEVICE_ID + '#' + anchor;
    } else {
      location.href = page + '?device=' + DEVICE_ID;
    }
  } else {
    location.href = page;
  }
}

// ============ Header Updates ============
/**
 * Update common header elements (time, battery, state, mode, connection)
 * Call this from page-specific updateStatus() functions
 */
// One rule for a board's shown name (owner 02.12.2026): its own name, or "Device" when it has none —
// empty, "Polivalka" or "Polivalka-XXXXXX" (the product word and the board's own number / network are not names;
// "Plant" is the plant). Every page and Fleet call this; the contracts guard checks the result on every screen.
function deviceDisplayName(name) {
  const n = (name || '').trim();
  return (!n || n === 'Polivalka' || n.toLowerCase().startsWith('polivalka-')) ? 'Device' : n;
}

// A board value (name, place, room, version, warnings) is TEXT: never let it run as HTML (review 03.12).
function escapeHtml(v) {
  return String(v == null ? '' : v).replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'})[c]);
}

// A value passed to an onclick handler: a JSON string, HTML-escaped for the attribute (review 03.12: '…' + id + '…'
// broke out of the JS string — the browser decodes &#39; before the script runs).
function jsArg(v) {
  return escapeHtml(JSON.stringify(v == null ? '' : String(v)));
}

function updateHeaderFromStatus(status) {
  // Time
  const timeEl = document.getElementById('header-time');
  if (timeEl && status.timestamp) {
    timeEl.textContent = formatTime(status.timestamp);
    timeEl.className = 'mono';
  }

  // Battery
  const batteryEl = document.getElementById('battery-status');
  if (batteryEl) {
    if (status.battery) {
      batteryEl.textContent = formatBattery(status.battery.percent, status.battery.voltage, batteryOnPower(status.battery));
    } else {
      batteryEl.textContent = '🔋 —';
    }
  }

  // State
  const headerStateEl = document.getElementById('header-state');
  if (headerStateEl) {
    const rawState = status.system_state?.state || '';
    const displayState = mapStateToDisplay(rawState, status.pump_running);
    headerStateEl.textContent = `${displayState.emoji} ${displayState.text}`;
  }

  // Mode
  const modeBadge = document.getElementById('mode-badge');
  if (modeBadge && status.system_state?.mode) {
    const mode = status.system_state.mode;
    modeBadge.textContent = mode.charAt(0).toUpperCase() + mode.slice(1);
    modeBadge.className = 'status-badge status-' + mode;
  }

  // Connection
  const connText = document.getElementById('conn-text');
  if (connText) {
    if (status.wifi_connected) {
      connText.textContent = 'Online';
      connText.style.color = 'var(--conn-online, #fff)';   // a themed page names it (home.html: her accent)
    } else {
      connText.textContent = 'Offline';
      connText.style.color = 'var(--conn-offline, #999)';
    }
  }

  // Location/Room/CustomName
  if (status.system_state) {
    const el = document.getElementById('location-text');
    if (el) el.textContent = status.system_state.location || '—';
  }
  if (status.system_state) {
    const el = document.getElementById('room-text');
    if (el) el.textContent = status.system_state.room || '—';
  }
  const customNameEl = document.getElementById('custom-name-suffix');
  if (customNameEl) {
    customNameEl.textContent = deviceDisplayName(status.system_state?.device_name);
  }
}

// ============ WiFi Mode Monitor ============
let _lastWiFiMode = null;
let _lastStaIp = null;

/**
 * Monitor WiFi mode changes and redirect accordingly
 * Only used in local (AP) mode, not Cloud mode
 */
async function monitorWiFiMode() {
  // Skip in Cloud mode
  if (typeof IS_CLOUD !== 'undefined' && IS_CLOUD) return;

  try {
    const response = await fetch('/api/wifi/status', {
      method: 'POST',
      cache: 'no-store'
    });
    const result = await response.json();
    const currentMode = result.mode;
    const currentStaIp = result.sta_ip || null;

    // Initialize
    if (_lastWiFiMode === null) {
      _lastWiFiMode = currentMode;
      _lastStaIp = currentStaIp;
      return;
    }

    // New STA connection - redirect
    if (!_lastStaIp && currentStaIp) {
      console.log('Connected to router, redirecting to ' + currentStaIp);
      window.location.href = 'http://' + currentStaIp + window.location.pathname;
      return;
    }

    // Transition to AP mode - redirect
    if ((_lastWiFiMode === 'sta' || _lastWiFiMode === 'apsta') && currentMode === 'ap') {
      console.log('WiFi disconnected, redirecting to AP mode...');
      window.location.href = 'http://192.168.4.1' + window.location.pathname;
      return;
    }

    _lastWiFiMode = currentMode;
    _lastStaIp = currentStaIp;
  } catch(e) {
    // Try AP fallback
    try {
      await fetch('http://192.168.4.1/api/wifi/status', { method: 'POST', cache: 'no-store' });
      window.location.href = 'http://192.168.4.1' + window.location.pathname;
    } catch(e2) {
      // Will retry on next poll
    }
  }
}

// ============ Device ID Persistence ============
/**
 * Save device_id to localStorage (with user email for security)
 * and update navigation links IMMEDIATELY (not deferred)
 *
 * Security: Device ID stored per-user to prevent cross-user access
 * Performance: Links updated synchronously to prevent race condition
 */
function initDevicePersistence() {
  const params = new URLSearchParams(window.location.search);
  const deviceFromUrl = params.get('device');
  const userEmail = localStorage.getItem('user_email') || 'anonymous';

  // Security: Store device ID per user (prevents BUG #10 - device collision)
  const storageKey = `selected_device_${userEmail}`;

  // Save to localStorage if present in URL
  if (deviceFromUrl) {
    localStorage.setItem(storageKey, deviceFromUrl);
    // Also keep legacy key for backwards compatibility
    localStorage.setItem('selected_device_id', deviceFromUrl);
    console.log('[Common] Saved device to localStorage:', deviceFromUrl, 'for user:', userEmail);
  }

  // Get current device - URL takes priority, then user-specific, then legacy
  const currentDevice = deviceFromUrl ||
                        localStorage.getItem(storageKey) ||
                        localStorage.getItem('selected_device_id');

  // Update navigation links to include device parameter
  if (currentDevice) {
    updateNavLinksWithDevice(currentDevice);
  }
}

/**
 * Update all navigation links with device parameter
 * Called immediately AND on DOMContentLoaded (for dynamic content)
 */
function updateNavLinksWithDevice(deviceId) {
  if (!deviceId) return;

  document.querySelectorAll('.nav a, a[href]').forEach(link => {
    const href = link.getAttribute('href');
    if (href && !href.startsWith('http') && !href.includes('fleet') && !href.includes('login') && href !== '/') {
      // Don't add device to fleet or root (Fleet page shows all devices)
      try {
        const url = new URL(href, window.location.origin);
        url.searchParams.set('device', deviceId);  // Always set (not just if missing)
        link.setAttribute('href', url.pathname + url.search);
      } catch (e) {
        // Invalid URL, skip
      }
    }
  });
  console.log('[Common] Updated nav links with device:', deviceId);
}

// ============ Init ============
// CRITICAL: Initialize device persistence IMMEDIATELY (not deferred!)
// This prevents BUG #1 where user clicks nav before DOMContentLoaded
(function() {
  try {
    initDevicePersistence();
  } catch (e) {
    console.error('[Common] initDevicePersistence failed:', e);
  }
})();

// Also run on DOMContentLoaded for dynamically added links
document.addEventListener('DOMContentLoaded', function() {
  showAdminOnly();
  initDevicePersistence();  // Re-run for any dynamic content
});

// Set device ID in header for Cloud mode
if (typeof IS_CLOUD !== 'undefined' && IS_CLOUD && typeof DEVICE_ID !== 'undefined' && DEVICE_ID) {
  document.addEventListener('DOMContentLoaded', function() {
    const deviceHeader = document.getElementById('device-id-header');
    if (deviceHeader) {
      deviceHeader.textContent = '🌱 ' + DEVICE_ID;
    }
  });
}

console.log('[Common] Utilities loaded');

/* ui_guard — one click = one command; messages hide by themselves (item 4, 02.11.2026).
 * Same logic on the board pages (appended to every page by send_html_with_init) and on the
 * site (polivalka-web/common.js). Fable review: documentation/Fable/2026-11-02_item4_double_press_review.md
 * - A clicked button stays busy until 700 ms pass with none of the requests it started in flight
 *   (covers GET -> POST and the cloud's 500 ms device polls). Fuse 20 s. `disabled` is never touched.
 * - Stop controls are never blocked: explicit handler list, not the substring "stop"
 *   (onclick="event.stopPropagation();..." must stay guarded).
 * - alert() becomes a toast that hides by itself and survives a page reload for its time.
 *   confirm() and prompt() are untouched. */
(function () {
  if (window.__uiGuard) return;
  window.__uiGuard = 1;
  var QUIET = 700, FUSE = 20000, KEY = 'uiToast';
  var busy = [];

  function isStop(el) {
    if (el.hasAttribute('data-nobusy')) return true;
    if (/(^|-)stop(-|$)/i.test(el.id || '')) return true;
    return /\b(stopPump|pump2Stop|stopDevice|stopAllDevices)\s*\(/.test(el.getAttribute('onclick') || '');
  }
  function find(el) {
    for (var i = 0; i < busy.length; i++) if (busy[i].el === el) return busy[i];
    return null;
  }
  function release(b) {
    var i = busy.indexOf(b);
    if (i >= 0) busy.splice(i, 1);
    b.el.classList.remove('ui-busy');
    b.el.removeAttribute('aria-busy');
  }
  function check(b) {
    if (busy.indexOf(b) < 0) return;
    var now = Date.now();
    if (now - b.start > FUSE || (b.n <= 0 && now - b.last >= QUIET)) { release(b); return; }
    setTimeout(function () { check(b); }, b.n > 0 ? 200 : Math.max(50, QUIET - (now - b.last)));
  }

  document.addEventListener('click', function (e) {
    var t = e.target;
    if (!t || !t.closest || t.closest('input,select,textarea,label,.msel')) return;   // .msel = a list in her look (motion.js, 16.12): skipped as a native select
    var el = t.closest('button,[onclick]');
    if (!el || el.disabled || isStop(el)) return;
    if (find(el)) { e.preventDefault(); e.stopImmediatePropagation(); return; }
    var now = Date.now();
    var b = { el: el, n: 0, last: now, start: now };
    busy.push(b);
    el.classList.add('ui-busy');
    el.setAttribute('aria-busy', 'true');
    setTimeout(function () { check(b); }, QUIET);
  }, true);

  // Requests started while an element is busy belong to it.
  function own() {
    var owners = busy.slice(), now = Date.now();
    for (var i = 0; i < owners.length; i++) { owners[i].n++; owners[i].last = now; }
    var done = false;
    return function () {
      if (done) return;
      done = true;
      var t = Date.now();
      for (var j = 0; j < owners.length; j++) { owners[j].n--; owners[j].last = t; }
    };
  }
  var origFetch = window.fetch;
  if (origFetch) {
    window.fetch = function () {
      var end = own(), p;
      try { p = origFetch.apply(window, arguments); } catch (x) { end(); throw x; }
      p.then(end, end);
      return p;
    };
  }
  if (window.XMLHttpRequest) {
    var origSend = XMLHttpRequest.prototype.send;
    XMLHttpRequest.prototype.send = function () {
      var end = own();
      this.addEventListener('loadend', end);
      try { return origSend.apply(this, arguments); } catch (x) { end(); throw x; }
    };
  }

  // Toast instead of alert() — her message (16.12): bottom centre, floating, radius 12, primary green (a failure in her
  // destructive red, a warning in her gold), 14 px text, elevation shadow; a click closes it
  var box = null, timer = null;
  var BG = {error: 'var(--c-destructive, #c62828)', warning: 'var(--c-gold, #e6a23c)', info: 'var(--c-primary, #2e7d32)',
            success: 'var(--c-primary, #2e7d32)'};
  function show(msg, kind, ms) {
    if (kind === true) kind = 'error'; else if (kind === false || !BG[kind]) kind = 'info';   // stored by an older page
    if (!document.body) {
      document.addEventListener('DOMContentLoaded', function () { show(msg, kind, ms); });
      return;
    }
    if (!box) {
      box = document.createElement('div');
      box.id = 'ui-toast';
      box.setAttribute('role', 'status');
      box.style.cssText = 'position:fixed;bottom:16px;left:50%;transform:translateX(-50%);max-width:min(560px,92vw);' +
        'box-sizing:border-box;z-index:100000;padding:12px 16px;border-radius:12px;color:var(--ob-on-primary,#fff);' +
        'font-family:inherit;font-size:14px;letter-spacing:.25px;line-height:1.4;white-space:pre-line;' +
        'box-shadow:var(--ob-surface-shadow,0 4px 12px rgba(0,0,0,.3));cursor:pointer;transition:opacity .25s';
      box.onclick = function () { hide(); };
      document.body.appendChild(box);
    }
    box.textContent = msg;
    box.style.background = BG[kind];
    box.style.color = kind === 'warning' ? 'var(--c-heading, #000)' : 'var(--ob-on-primary, #fff)';
    box.style.display = 'none'; void box.offsetWidth;   // replay her rise for a new message
    box.style.opacity = '1';
    box.style.display = 'block';
    clearTimeout(timer);
    timer = setTimeout(hide, ms);
  }
  window.__uiMessage = function (msg, kind, ms) { show(String(msg == null ? '' : msg), kind, ms || 4000); };
  function hide() {
    clearTimeout(timer);
    try { sessionStorage.removeItem(KEY); } catch (x) {}
    if (!box) return;
    box.style.opacity = '0';
    setTimeout(function () { if (box.style.opacity === '0') box.style.display = 'none'; }, 300);
  }
  window.alert = function (m) {
    var msg = String(m == null ? '' : m);
    var err = /error|fail|invalid|maximum|please|cannot|can't|denied|refused|wrong|❌|⚠/i.test(msg);
    var ms = Math.min(8000, Math.max(3000, msg.length * 60)) + (err ? 2000 : 0);
    try { sessionStorage.setItem(KEY, JSON.stringify({ m: msg, e: err, t: Date.now() + ms })); } catch (x) {}
    show(msg, err ? 'error' : 'info', ms);
  };
  try {
    var s = JSON.parse(sessionStorage.getItem(KEY) || 'null');
    if (s && s.t > Date.now()) show(s.m, s.e, Math.max(1500, s.t - Date.now()));
    else sessionStorage.removeItem(KEY);
  } catch (x) {}

  var st = document.createElement('style');
  st.textContent = '.ui-busy{opacity:.6;cursor:progress!important}';
  (document.head || document.documentElement).appendChild(st);
})();


// Owner 29.11.2026: one name everywhere. Boards on older firmware still send "Tank: no liquid …" / "LEVEL: …";
// they are shown in the current words (Polivalka documentation/device_contracts.json legacy forms).
function canonBoardText(t) {
  if (typeof t !== 'string') return t;
  // Probe names before sub-plan A (09.12.2026; firmware ≤ v1.1.18) → the numbered names
  t = t.replace(/^Capacitive Sensor \(J7\): readings do not change — check probe$/,
                'Capacitive Sensor 1 (J7): readings not changing — check probe')
       .replace(/^Capacitive Sensor \(J7\):/, 'Capacitive Sensor 1 (J7):')
       .replace(/^Capacitive Sensor \(J6\):/, 'Capacitive Sensor 2 (J6):')
       .replace(/^Sensor not connected \(J7\)$/, 'Capacitive Sensor 1 (J7): not connected')
       .replace(/^High moisture \(J7 (\d+)%, J6 (\d+)%\) - watering by timer$/, 'Wet: Moisture 1 (J7) $1%, Moisture 2 (J6) $2% — watered')
       .replace(/^High moisture \(J7 (\d+)%\) - watering by timer$/, 'Wet: Moisture 1 (J7) $1% — watered')
       .replace(/^High moisture \(J6 (\d+)%\) - watering by timer$/, 'Wet: Moisture 2 (J6) $1% — watered');
  // Sensor warning texts of firmware before tail 7 (05.12.2026) → the exact texts the new firmware sends
  // (registry names, no raw numbers)
  t = t.replace(/^J7 sensor not detected \(mean=\d+, span=\d+\)$/, 'Capacitive Sensor 1 (J7): not connected — Sensor mode off')
       .replace(/^Sensor may be faulty \(low variation: span=\d+\)$/, 'Capacitive Sensor 1 (J7): readings not changing — check probe')
       .replace(/^Sensor readings out of range \(mean=\d+\)$/, 'Capacitive Sensor 1 (J7): readings out of range — check probe')
       .replace(/^Sensor readings too noisy \(stdev=\d+, span=\d+\)$/, 'Capacitive Sensor 1 (J7): readings unstable — check the cable')
       .replace(/^J6 sensor may be faulty \(disconnected\/shorted\)$/, 'Capacitive Sensor 2 (J6): not connected or shorted (reference)')
       .replace(/^Sensor may be disconnected! \(ADC=\d+\)$/, 'Capacitive Sensor 1 (J7): not connected — check the connector')
       .replace(/^Sensor disconnected! Check J7 connector\.$/, 'Capacitive Sensor 1 (J7): not connected — check the connector')
       .replace(/^Sensor reading suspicious \(ADC=\d+\)$/, 'Capacitive Sensor 1 (J7): readings out of range — check probe')
       .replace(/^Sensor disconnected during watering!$/, 'Capacitive Sensor 1 (J7): not connected — watering paused');
  return t.replace(/^Tank:\s*no liquid/i, 'Level Switch (J8): no water')
          .replace(/^LEVEL_BLOCK:\s*Pump (\d+) (\S+) \(no liquid\)/, 'Level Switch (J8): Pump $1 $2 blocked (no water)')
          .replace(/^LEVEL:\s*/, 'Level Switch (J8): ')
          .replace(/\bliquid back\b/g, 'water back').replace(/\bno liquid\b/g, 'no water')
          .replace(/\(liquid at the switch\)/, '(water at the switch)').replace(/\(liquid = /, '(water = ')
          // owner 14.12.2026: a board on older firmware answers "Unknown command" to what it does not know yet
          .replace(/\bUnknown command$/, "the board's firmware does not know this command — update it (OTA)");
}

// ── What the board can do and what it is doing — one copy for Fleet and the Device page (owner 14.12.2026) ─────
// Firmware version text ("v1.0.199", "1.1.19") at least `want` ("1.0.207").
function fwAtLeast(v, want) {
  // parseInt: "1.0.210-dirty" / "v1.0.207-3-gabc" read by their numbers (Fable 15.12 #5)
  const a = String(v || '').replace(/^v/, '').split('.').map(x => parseInt(x, 10) || 0), b = want.split('.').map(Number);
  for (let i = 0; i < 3; i++) { if ((a[i] || 0) !== b[i]) return (a[i] || 0) > b[i]; }
  return true;
}
// The cloud Pump 2 commands (start_pump2 / stop_pump2 / …) came in firmware 1.0.207 (Polivalka 9159bac): an older
// board answers "Unknown command" (BC67E9 on v1.0.199, 14.12). Version unknown → the controls stay.
const PUMP2_CLOUD_FW = '1.0.207';
// J5 named by its type, as everywhere (j5DisplayName, device_parts.js)
function pump2OldFwText(type) { return j5DisplayName(type) + ' control needs firmware ' + PUMP2_CLOUD_FW + '+ — update via OTA'; }
// Version unknown or not a version ("unknown", "—") → the controls stay
function boardRunsPump2(fw) { return !/^\s*v?\d/.test(String(fw || '')) || fwAtLeast(fw, PUMP2_CLOUD_FW); }

// A pump the page started is "running" only while the board says so. Every 3 s the board's own state
// (/device/{id}/status: pump_running / pump2_running, from the start/stop events the board sends); "stopped" counts
// once the board has said "running", or 4 s after the start (the board sends its start event before the cloud answers "started"; the margin is for its way). The board may
// stop a pump itself: Pump 1 wins over Pump 2, no water (J8), its own limit, a Stop from another page or the board.
const BOARD_PUMP_WATCH = {};
function boardPumpUnwatch(deviceId, pump) {
  const k = deviceId + '#' + pump;
  if (BOARD_PUMP_WATCH[k]) { clearInterval(BOARD_PUMP_WATCH[k]); delete BOARD_PUMP_WATCH[k]; }
}
// onStopped(early): early = more than 5 s were left of the page's own count — the board stopped it, not its normal end
// (the page's count starts after the cloud's answer, so it ends a little after the board's own; Fable 15.12 #3).
function boardPumpWatch(deviceId, pump, onStopped, endsAt) {
  boardPumpUnwatch(deviceId, pump);
  const k = deviceId + '#' + pump, t0 = Date.now();
  let seen = false, busy = false, id = null;
  id = BOARD_PUMP_WATCH[k] = setInterval(async () => {
    if (busy) return;
    busy = true;
    try {
      const s = await API.fetchGlobal('/device/' + encodeURIComponent(deviceId) + '/status').then(r => r.json());
      if (BOARD_PUMP_WATCH[k] !== id) return;   // stopped, or a newer start's watch, while asking (Fable 15.12 #2)
      const run = s ? (pump === 2 ? s.pump2_running : s.pump_running) : undefined;
      if (run === true) seen = true;
      else if (run === false && (seen || Date.now() - t0 >= 4000)) {
        boardPumpUnwatch(deviceId, pump);
        onStopped(!endsAt || Date.now() < endsAt - 5000);
      }
    } catch (e) { /* no answer: ask again in 3 s */ } finally { busy = false; }
  }, 3000);
}

// Auto-watering BLOCKED by a latched Sensor fault (probe out of soil / water not reaching the sensor) — no machine
// flag exists at any layer, so it is read from the board's warning text. One copy for Fleet and the Device page, and
// it reads the text in the CURRENT words (canonBoardText): before tail 7's review the raw text was tested, and
// older firmware texts ("…may be faulty (disconnected/shorted)", "…(low variation…)") read as BLOCKED.
function boardBlocked(msg) {
  return typeof msg === 'string' && /fault|probe out of soil|not reaching sensor|blocked/i.test(canonBoardText(msg));
}


// ── OTA truth (Polivalka sub-plan 9, tail 8) — one copy for Fleet "Update All Online" and the OTA page ──────────
// The target version is read from the image itself (ESP-IDF app header: image magic 0xE9 at 0, app magic
// 0xABCD5432 at 32, version text at 48–80) — the same text the board reports as firmware_version. Not the file
// name. The board's own Update page keeps a copy of this reader (components/website/update.html; a test holds both).
async function otaImageVersion(file) {
  const b = new Uint8Array(await file.slice(0, 80).arrayBuffer());
  if (b.length < 80 || b[0] !== 0xE9 || b[32] !== 0x32 || b[33] !== 0x54 || b[34] !== 0xCD || b[35] !== 0xAB) return null;
  let v = '';
  for (let i = 48; i < 80 && b[i]; i++) v += String.fromCharCode(b[i]);
  return /^v?\d+\.\d+\.\d+/.test(v) ? v : '';   // '' = a firmware image without a number inside (≤ v1.0.213)
}

// The version the board will report after the update: from the image; an older image (≤ v1.0.213 carried the git
// text, not the number — review 8 #2) → from a firmware_vX.Y.Z.bin name, said so. → {version, fromName} | {error}.
async function otaTarget(file) {
  const v = await otaImageVersion(file);
  if (v === null) return {error: 'Not a Polivalka firmware file: ' + file.name};
  if (v) return {version: v, fromName: false};
  const m = file.name.match(/(v\d+\.\d+\.\d+)\.bin$/i);
  return m ? {version: m[1], fromName: true}
           : {error: 'This firmware image carries no version number — name the file firmware_vX.Y.Z.bin'};
}

// One verdict from what the board reports: its version now (device record) and its command row (the board writes
// "success" when it STARTS, later "error … OTA failed" into the same row). `final` = the watch window is over.
// → {v:'updated'|'failed'|'not_updated'|'no_answer', text} or null (still waiting).
function otaVerdict(target, before, now, cmd, final) {
  if (now && now === target) return {v: 'updated', text: target};
  if (cmd && cmd.status === 'error') return {v: 'failed', text: cmd.message || 'error'};
  if (!final) return null;
  if (cmd && (cmd.status === 'success' || cmd.status === 'completed'))
    return {v: 'not_updated', text: now || before || 'unknown'};
  return {v: 'no_answer', text: now || before || 'unknown'};
}

// At most `limit` requests at a time (a fleet of any size never sends N at once).
async function runPool(items, limit, fn) {
  let next = 0;
  const worker = async () => { while (next < items.length) { const i = next++; await fn(items[i], i); } };
  await Promise.all(Array.from({length: Math.min(limit, items.length)}, worker));
}

// A page's window closes even when the motion layer (motion.js) did not load: at once, without her fade. motion.js sets
// the real uiCloseModal; whichever of the two files loads first, hers wins (Fable 22.12 #5).
window.uiCloseModal = window.uiCloseModal || function (m, done) { if (m) { m.classList.remove('closing'); done(); } };
// 22.12 (Admin): her windows (uiConfirm, uiPrompt) live in motion.js too; a page that lost it asks with the browser's own
// windows — the same answers (true / false; the text or null), never a page that cannot ask at all
window.uiConfirm = window.uiConfirm || function (o) { o = o || {}; return Promise.resolve(confirm([o.title, o.body].filter(Boolean).join('\n\n'))); };
window.uiPrompt = window.uiPrompt || function (o) {
  o = o || {};
  var q = [o.title, o.body, o.label].filter(Boolean).join('\n\n');
  if (o.choices) q += '\n\n' + o.choices.map(function (c) { return c.value; }).join('\n');
  var v = prompt(q, '');
  if (v === null) return Promise.resolve(null);
  v = v.trim();
  // with must: the typed text goes back as it is — the caller compares and says «does not match» (her window keeps its
  // main button off until it matches, so it never returns a wrong text)
  if (o.choices && !o.choices.some(function (c) { return c.value === v; })) return Promise.resolve(null);
  return Promise.resolve(v);
};
