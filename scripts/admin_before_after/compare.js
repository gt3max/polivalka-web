/**
 * Сверка «было → стало» раздела Devices админки (09.12.2026). Владелец: «не вздумай ломать то, что работало».
 * Как: две копии страницы на одном адресе (`/before/` — коммит до правки, `/after/` — правка), в обеих первой строкой
 * <head> — `<script src="/stub.js">` (тестовые устройства, без сети и настоящих учёток); пустая `/index.html` рядом; открыть её как `/index.html?admin=<почта админа>` (почта в файлы не пишется).
 * Открыть `/index.html` в браузере и выполнить эту функцию (DevTools / evaluate_script). Ответ: расхождения полей по
 * каждому выбору устройства (A → B → A → C, пропавшее, ошибка сервера, ничего) и запросы всех кнопок Set / Reset /
 * Archive / Delete. Каждое расхождение — либо задумано, либо сломано и возвращается.
 */
async () => {
  const w = ms => new Promise(r => setTimeout(r, ms));
  const run = async (win) => {
    const d = win.document, s = d.getElementById('device-select');
    const norm = t => (t || '').replace(/\s+/g, ' ').trim();
    const snap = () => {
      const o = {};
      d.querySelectorAll('input[id], select[id], textarea[id]').forEach(e => { if (e.id !== 'device-select') o['in:' + e.id] = e.value; });
      d.querySelectorAll('[id^="stat-"]').forEach(e => { o['st:' + e.id] = norm(e.textContent); });
      ['selected-device-id', 'selected-device-lastseen'].forEach(id => { const e = d.getElementById(id); o['tx:' + id] = e ? norm(e.textContent) : null; });
      o['btn:archive'] = d.getElementById('btn-archive').disabled;
      return o;
    };
    const pick = async v => { s.value = v; s.dispatchEvent(new win.Event('change')); await w(500); return snap(); };
    const R = {};
    R.A1 = await pick('Polivalka-AAA111'); R.B = await pick('Polivalka-BBB222'); R.A2 = await pick('Polivalka-AAA111');
    R.C = await pick('Polivalka-CCC333');
    win.__goneD = true; R.D_gone = await pick('Polivalka-DDD444'); win.__goneD = false;
    win.__fail = true; R.E_fail = await pick('Polivalka-EEE555'); win.__fail = false;
    R.none = await pick('');
    await pick('Polivalka-AAA111'); win.__LOG = [];
    for (const f of ['savePumpPreset', 'saveSensorPreset', 'saveSensor2Preset', 'saveWifiSettings', 'saveLpmSettings', 'saveMicroprimeSettings']) { try { await win[f](); } catch (e) { win.__LOG.push(['ERR', f, String(e)]); } await w(100); }
    for (const g of ['restarts', 'pump', 'pump2']) { try { await win.resetStats(g); } catch (e) { win.__LOG.push(['ERR', 'reset ' + g, String(e)]); } await w(100); }
    for (const f of ['archiveDevice', 'deleteDevice']) { try { await win[f](); } catch (e) { win.__LOG.push(['ERR', f, String(e)]); } await w(300); }
    R.requests = win.__LOG.map(x => x.join(' | '));
    return R;
  };
  const t = Date.now();
  const frame = async src => { const f = document.createElement('iframe'); f.style.width = '900px'; f.style.height = '600px'; f.src = src; document.body.appendChild(f); await new Promise(r => f.onload = r); await w(1500); return f; };
  const B = await run((await frame('/before/admin.html?t=' + t)).contentWindow);
  const A = await run((await frame('/after/admin.html?t=' + t)).contentWindow);
  const diff = {};
  for (const k of Object.keys(B)) {
    if (k === 'requests') continue;
    for (const f of new Set([...Object.keys(B[k]), ...Object.keys(A[k] || {})]))
      if (JSON.stringify(B[k][f]) !== JSON.stringify((A[k] || {})[f])) (diff[k] = diff[k] || {})[f] = [B[k][f], (A[k] || {})[f]];
  }
  return { diff, requests_same: JSON.stringify(B.requests) === JSON.stringify(A.requests), requests: [B.requests.length, A.requests.length] };
}
