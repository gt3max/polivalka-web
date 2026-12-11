/* device_parts.js — the ONE place where a board's values become the text, icon and colour people see.
 * Owner 29.11.2026: one thing = one name and one value on every surface. Site only: the board does not serve this
 *   file (owner 30.11: load first) — the Hub has its own short form (hub.html hubText / hubColour), the Device cards
 *   of the board and the site render themselves.
 * Used by: Fleet (row, details, Cards); every site page through common.js (the battery rule).
 * Checked by Polivalka scripts/device_contracts_check.py: every screen against texts it computes from the registry
 *   state (documentation/device_display_sheet.txt is its dump, never a page's output).
 *
 * Model (each page only converts its own data into this; nothing below reads an API):
 *   d.online   true | false | null
 *   d.j7, d.j6 { on: bool, pct: number|null (float), adc: number|null } | null (no data at all)
 *   d.j8       { state: 'absent'|'none'|'unknown'|'uncal'|'water'|'empty', lastRead: bool }
 *              uncal (firmware 1.1.12+): connected - not calibrated, dry-run protection off
 *   d.pump1    { running: bool|null }   (no dose in the details: sub-plan C)
 *   d.pump2    { type: 'None'|'Pump'|'Valve'|'Fan'|…|null, running: bool|null }   ('None' = Not connected, sub-plan D)
 *   d.power    { ac: bool|null, pct: number|null, v: number|null }
 */
(function (root) {
  'use strict';
  var PROBE_MIN = 100, PROBE_MAX = 4000;                   // board sensor.c SENSOR_DISCONNECT_LOW/HIGH
  var RED = '#c62828', GREEN = '#2e7d32', GREY = '#666';
  var ICON = { j7: '💧', j6: '💧', j8: '🫙', pump: '🚰' };   // J5's icon: j5DisplayIcon
  var NOT_CONNECTED = '—';   // "—" alone; Fleet's description says it means not connected (owner 09.12, sub-plan B)

  function num(x) { return typeof x === 'number' && isFinite(x); }
  function probeOn(adc) { return num(adc) && adc >= PROBE_MIN && adc <= PROBE_MAX; }
  function pct1(p) { return p.toFixed(1); }
  function pctInt(p) { return Math.round(p); }

  // ── names ──
  function j5Type(d) { return (d.pump2 && d.pump2.type) || 'Pump'; }
  // J5's name — ONE copy for the site, byte-equal to the board's components/website/ui_guard.js (checked by
  // Polivalka scripts/device_contracts_check.py); j5ShowName fills every .p2-name of a page (tail 2c).
  function j5DisplayName(t) { return !t || t === 'Pump' || t === 'None' ? 'Pump 2' : t === 'Other' ? 'Output 2' : String(t); }
  function j5ShowName(t) { document.querySelectorAll('.p2-name').forEach(function (e) { e.textContent = j5DisplayName(t); }); return j5DisplayName(t); }
  function j5DisplayIcon(t) { return !t || t === 'Pump' || t === 'None' ? '🚰' : '🔌'; }
  // Pump 2 (J5) "Not connected" (stored "None", sub-plan D): the board refuses a start and the timer with this text
  var J5_NOT_CONNECTED = 'Pump 2 (J5): not connected';
  /* Sub-plan E (owner 09.12, 5g; registry rules.modes, run by scripts/device_contracts_check.py): each pair's mode as a
   * word — pair 1 from the board's mode, pair 2 from its timer switch (absent on older firmware → —); J5 "Not connected"
   * → no pair 2. One copy per side: ui_guard.js (board pages, Hub), device_parts.js (site, Fleet). */
  function pairModes(mode, p2on, j5, on1) { var w = {manual: 'Manual', timer: 'Timer', sensor: 'Sensor'}; var p1 = w[mode] || '—'; if (p1 === 'Timer' || p1 === 'Sensor') p1 += on1 === false ? ' off' : ''; return {p1: p1, p2: j5 === 'None' ? null : p2on === true ? 'Timer' : p2on === false ? 'Manual' : '—'}; }
function pairModeClass(word) { return word === 'Timer' ? 'timer' : word === 'Sensor' ? 'sensor' : 'manual'; }   // a CSS class, not text: off / unknown are grey as Manual
  function pairModeText(pm) { return '1: ' + pm.p1 + (pm.p2 ? ' · 2: ' + pm.p2 : ''); }
  function j5Name(d) { return j5DisplayName(j5Type(d)); }
  function j5Icon(d) { return j5DisplayIcon(j5Type(d)); }
  function title(part, d) {
    switch (part) {
      case 'j7': return ICON.j7 + ' Capacitive Sensor 1 (J7)';
      case 'j6': return ICON.j6 + ' Capacitive Sensor 2 (J6)';
      case 'j8': return ICON.j8 + ' Level Switch (J8)';
      case 'pump1': return ICON.pump + ' Pump 1 (J4)';
      case 'pump2': return j5Icon(d) + ' ' + j5Name(d) + ' (J5)';
    }
    return '';
  }

  // ── moisture colour: one rule (red < 20, orange < 40, green) ──
  function moistColour(p) { return !num(p) ? GREY : (p < 20 ? '#b00' : p < 40 ? '#f57c00' : '#0a0'); }

  // ── power: the single battery rule (was three copies: common.js, hub.html, home.html) ──
  function powerShort(pw) {
    if (!pw) return '🔋 —';
    if (pw.noData) return '—';                   // no telemetry yet (new / never connected board)
    if (!num(pw.pct) || pw.pct < 0 || pw.pct === 255) return pw.ac ? '⚡ AC' : '🔋 —';
    var p = Math.round(pw.pct);
    if (!pw.ac) return '🔋 ' + p + '%';
    if (p < 85) return '🔋 ' + p + '% ⚡';
    return '⚡ AC';
  }
  function powerLong(pw) {
    if (pw && pw.noData) return '🔋 Battery: —';
    var s = powerShort(pw);
    return s === '⚡ AC' ? '⚡ AC Power' : '🔋 Battery: ' + s.replace(/^🔋\s*/, '');
  }

  function probe(d, part) { return d[part] || null; }
  function pumpState(d, running) { return d.online === false || running === null || running === undefined ? '—' : (running ? 'Running' : 'Standby'); }

  var J8_WORD = { absent: NOT_CONNECTED, none: NOT_CONNECTED, unknown: '—', uncal: 'connected — not calibrated',
                  water: 'water', empty: 'no water' };

  /** text(part, view, d) — view: 'row' (Fleet/Hub collapsed; '' = not shown), 'detail' (Fleet/Hub expanded),
   *  'card' (Device page value block, lines joined by \n). */
  function text(part, view, d) {
    var pr, j8, p1;
    if (part === 'j7' || part === 'j6') {
      pr = probe(d, part);
      var on = !!(pr && pr.on && num(pr.pct));
      var tag = part === 'j7' ? '1 (J7)' : '2 (J6)';
      if (view === 'row') return on ? ICON[part] + pctInt(pr.pct) + '%' : '';
      if (view === 'detail') return ICON[part] + ' Moisture ' + tag + ': ' + (on ? pct1(pr.pct) + '% (ADC: ' + pr.adc + ')' : NOT_CONNECTED);
      if (view === 'card') return on ? 'ADC: ' + pr.adc + '\nMoisture: ' + pct1(pr.pct) + '%' : 'ADC: —\nMoisture: —\n⚠️ Sensor not connected';
    }
    if (part === 'j8') {
      j8 = d.j8 || { state: 'absent' };
      var w = J8_WORD[j8.state] || '—';
      var last = j8.lastRead && (j8.state === 'water' || j8.state === 'empty') ? ' (last read)' : '';
      if (view === 'row') return j8.state === 'empty' ? 'No water' : j8.state === 'uncal' ? 'Not calibrated' : '';
      if (view === 'detail') return ICON.j8 + ' Level Switch (J8): ' + w + last;
      if (view === 'card') return j8.state === 'none' || j8.state === 'absent' ? 'Level: —\n⚠️ Switch not connected' : 'Level: ' + w + last;
    }
    if (part === 'pump1') {
      p1 = d.pump1 || {};
      if (view === 'row') return '';
      // sub-plan C (owner 09.12.2026): no dose here — Device and Calibration show it; the running Start button
      // shows "<s> s = <ml> ml" (fleet.html pumpRunText)
      return ICON.pump + ' Pump 1 (J4): ' + pumpState(d, p1.running);
    }
    if (part === 'pump2') {
      var p2 = d.pump2 || {};
      if (j5Type(d) === 'None') return view === 'row' ? '' : j5Icon(d) + ' ' + j5Name(d) + ' (J5): ' + NOT_CONNECTED;   // sub-plan D
      // offline: the cloud may still hold "running" from the last message — the row must agree with the details ("—")
      if (view === 'row') return d.online !== false && p2.running && j5Type(d) !== 'Valve' ? j5Icon(d) + ' ' + j5Name(d) : '';
      return j5Icon(d) + ' ' + j5Name(d) + ' (J5)' + (j5Type(d) === 'Valve' ? '' : ': ' + pumpState(d, p2.running));
    }
    if (part === 'power') return view === 'row' ? powerShort(d.power) : powerLong(d.power);
    return '';
  }

  /** colour(part, view, d) — colour of that text (pair frame aside). */
  function colour(part, view, d) {
    if (part === 'j7' || part === 'j6') {
      var pr = probe(d, part);
      if (view === 'row') return moistColour(pr && pr.pct);
      return pr && pr.on && num(pr.pct) && pairs(d)[part] ? GREEN : GREY;
    }
    if (part === 'j8') {
      var s = (d.j8 || {}).state;
      return s === 'water' ? GREEN : s === 'empty' ? RED : s === 'uncal' ? '#e65100' : GREY;
    }
    if (part === 'power') {
      var pw = d.power || {};
      return num(pw.pct) && !pw.ac && pw.pct < 10 ? '#b00' : (num(pw.pct) && !pw.ac && pw.pct < 30 ? '#f57c00' : '#0a0');
    }
    return GREY;
  }

  /** Which watering pairs are framed: a plugged probe; J6 pairs with J5 only if J5 waters (pump or valve). */
  function pairs(d) {
    var t = j5Type(d);
    return {
      j7: !!(d.j7 && d.j7.on && num(d.j7.pct)),
      j6: !!(d.j6 && d.j6.on && num(d.j6.pct)) && (t === 'Pump' || t === 'Valve')
    };
  }

  var DP = { text: text, colour: colour, title: title, pairs: pairs, probeOn: probeOn, powerShort: powerShort,
             j5Name: j5Name,
             powerLong: powerLong, moistColour: moistColour, NOT_CONNECTED: NOT_CONNECTED, PROBE_MIN: PROBE_MIN,
             PROBE_MAX: PROBE_MAX };
  if (typeof module !== 'undefined' && module.exports) module.exports = DP;
  // Sub-plan G (registry rules.sensor_points): which point the board's scale uses as dry — 'ok' dry soil (above water),
  // 'air' the air point (dry soil not above water), 'bad' neither above water: Sensor refused (sensor_working_dry).
  function pointsState(water, dry, air) {
    return dry > water ? 'ok' : air > water ? 'air' : 'bad';
  }

  root.DP = DP;
  root.j5DisplayName = j5DisplayName;   // pages call these two directly, as on the board
  root.j5ShowName = j5ShowName;
  root.j5DisplayIcon = j5DisplayIcon;
  root.J5_NOT_CONNECTED = J5_NOT_CONNECTED;
  root.pairModes = pairModes;
  root.pairModeClass = pairModeClass;
  root.pairModeText = pairModeText;
  root.pointsState = pointsState;
})(typeof window !== 'undefined' ? window : globalThis);
