// The board's journal as text — one copy for every site screen that shows it (Fleet "📝 Logs" window, Trends "🗒 Logs"
// tab). Sub-plan 5 (item 7, 03.12.2026); moved from fleet.html unchanged. Three sources, Logs_Architecture.md:
//   activity — cloud history (7 days), works while the board sleeps;
//   device   — "Device RAM": live command get_logs, the board's recent events (lost on reboot);
//   critical — "Critical": live command get_critical_logs, NVS, survives reboot.
// The text goes into the page with textContent only (it is the board's text, never HTML).

// Path of one source: on a device page (DEVICE_ID set) the adapter adds /device/{id} itself; on Fleet it does not.
// Literal segments only — the server's client contract gate reads them.
function logsPath(kind, deviceId) {
  const onDevice = (typeof IS_CLOUD !== 'undefined' && IS_CLOUD && typeof DEVICE_ID !== 'undefined' && DEVICE_ID
                    && DEVICE_ID === deviceId);   // the page's own board; Fleet with a typed ?device= asks the row's board
  if (kind === 'activity') return onDevice ? '/activity' : `/device/${deviceId}/activity`;
  if (kind === 'device') return onDevice ? '/logs' : `/device/${deviceId}/logs`;
  return onDevice ? '/critical-logs' : `/device/${deviceId}/critical-logs`;
}

// Honest time of a Critical entry (same rule as the board's Trends page, Logs_Architecture.md §4.1): c = clock quality
// from the device (r real, s restored after power loss, z after sleep, n none, l older record; missing = older
// firmware), u = seconds since that boot.
function logsCritWhen(log) {
  const ts = log.timestamp;
  if (log.c === 'n' || !(ts >= 1704067200)) return `time unknown, ${log.u || 0} s after power-on`;
  const when = new Date(ts * 1000).toISOString().replace('T', ' ').substring(0, 19);
  if (log.c === 's') return `≈ ${when} (clock behind after power loss)`;
  if (log.c === 'z') return `≈ ${when} (clock after sleep)`;
  return when;
}

function logsActivityLine(item) {
  const date = new Date(item.timestamp * 1000);
  const datetime = `${date.toLocaleDateString('en-CA')} ${date.toLocaleTimeString('en-US', {hour12: false})}`;
  const level = item.level || 'INFO';
  const component = item.component || 'UNKNOWN';
  if (item.type === 'COMMAND') {
    const statusIcon = item.status === 'success' ? '✅' : item.status === 'error' ? '❌' : '⏳';
    const msg = item.message || `Command: ${item.command}`;
    return `${level.charAt(0)} (${datetime}) ${component}: ${item.command} → ${statusIcon} ${msg}`;
  }
  if (item.type === 'OTA') return `I (${datetime}) ${component}: ${item.message}`;
  return `${level.charAt(0)} (${datetime}) ${component}: ${item.message}`;   // REBOOT, SYSTEM, SENSOR, BATTERY, PUMP
}

const LOGS_LOADING = {
  activity: 'Loading Activity logs...',
  device: 'Loading Device RAM logs...',
  critical: 'Loading Critical (persistent NVS) logs...',
};

// Text of one source for one board; never throws (errors become the same messages Fleet always showed).
async function logsText(kind, deviceId) {
  try {
    const data = await API.get(logsPath(kind, deviceId));
    if (kind === 'activity') {
      return (data.activity || []).map(logsActivityLine).join('\n') || 'No activity logs available (last 7 days)';
    }
    if (kind === 'device') {
      const uptimeSec = (data.uptime_ms / 1000).toFixed(2);
      const header = `Device Uptime: ${uptimeSec}s | RAM Buffer: ${data.count} events\n${'='.repeat(80)}\n`;
      const lines = (data.logs || []).map(log => log.formatted).join('\n');   // formatted by the Lambda: "[  123.456] EVENT"
      return header + (lines || 'No device logs available');
    }
    const header = `Critical NVS log (persistent, survives reboot): ${data.count} events\n${'='.repeat(80)}\n`;
    const lines = (data.logs || []).map(log => `(${logsCritWhen(log)}) ${log.event}`).join('\n');
    return header + (lines || 'No critical logs');
  } catch (e) {
    // Offline: the server answers 408 with {"error":"Device did not respond"} and the adapter throws that text (the
    // number 408 is not in it — Fleet's old check never matched, review 03.12)
    const offline = /408|did not respond/i.test(String(e && e.message));
    if (kind === 'device') {
      return offline ? '⚠️ Device is offline or sleeping.\n\nDevice RAM logs are only available when device is online and awake.'
                     : `Error loading Device logs: ${e.message}`;
    }
    if (kind === 'critical') {
      return offline ? '⚠️ Device offline or sleeping.\n\nCritical logs are pulled live — device must be online.'
                     : `Error loading Critical logs: ${e.message}`;
    }
    return `Error loading Activity logs: ${e.message}`;
  }
}

// Fill an element with one source (loading text first; the last request wins if the user clicks fast).
async function logsShow(el, kind, deviceId) {
  const ticket = (el._logsTicket = (el._logsTicket || 0) + 1);
  el.textContent = LOGS_LOADING[kind];
  const text = await logsText(kind, deviceId);
  if (el._logsTicket === ticket) el.textContent = text;
}
