/**
 * Потолки трат в кошельках админки (04.12.2026, кошелёк этап 2): строки потолков — из /admin/caps, в раскрытии своего
 * поставщика; ✎ шлёт POST, на экране — значение, которое сервер ДЕЙСТВИТЕЛЬНО применяет (не эхо ввода); граница и
 * «значение изменилось» — словами. Запуск: node tests/admin_caps_block.test.js
 */
const fs = require('fs');
const path = require('path');
const html = fs.readFileSync(path.join(__dirname, '..', 'admin.html'), 'utf8');

let ok = 0, bad = 0;
function check(name, cond, info) {
  if (cond) { ok++; console.log('  ✅ ' + name); } else { bad++; console.log('  ❌ ' + name + (info ? ' — ' + info : '')); }
}
function кусок(нач) {
  const i = html.indexOf(нач);
  if (i < 0) throw new Error('не найдено: ' + нач);
  const хвост = html.slice(i);
  if (нач.startsWith('let ') || нач.startsWith('const ')) return хвост.slice(0, хвост.indexOf('\n') + 1);
  const м = /\n\}\n/.exec(хвост);
  return хвост.slice(0, м.index + 3);
}

(async function () {
  const код = ['function _moneyLine', 'function _wlLine', 'let _CAPS', 'function _capValue', 'function _capsBlock', 'function capEdit', 'function _capError', 'function capCancel', 'async function capSave']
    .map(кусок).join('\n');
  const els = {};
  const document = { getElementById: id => (els[id] = els[id] || { innerHTML: '', value: '',
    insertAdjacentHTML(где, html) { this.innerHTML += html; } }) };
  const esc = s => String(s).replace(/</g, '&lt;');
  const запросы = [];
  let ответ = { status: 200, body: { name: 'doctor_day_usd', effective: 2, was: 1, ver: 3 } };
  const fetch = async (url, opts) => { запросы.push({ url, opts }); return { status: ответ.status, ok: ответ.status < 300,
    json: async () => ответ.body }; };
  const API = { cloudBase: 'https://api', getAuthHeaders: () => ({ Authorization: 'Bearer t' }) };
  const мир = new Function('document', 'esc', 'fetch', 'API',
    код + '\nreturn {set:v=>{_CAPS=v}, get:()=>_CAPS, _capsBlock, capEdit, capSave};')(document, esc, fetch, API);

  мир.set({ ver: 2, caps: [
    { name: 'doctor_day_usd', label: 'AI Doctor — per day', unit: 'usd', wallet: 'openrouter', value: 1, min: 0.5, max: 50 },
    { name: 'doctor_premium_mult', label: 'Premium gets ×', unit: 'x', wallet: 'openrouter', value: 2, min: 1, max: 5 },
    { name: 'identifier_plantid_day', label: 'Identification — calls per day', unit: 'calls', wallet: 'plantid', value: 30, min: 0, max: 200 },
  ], log: [{ name: 'doctor_day_usd', from: 0.5, to: 1, by: 'a<b@x', at: '2026-12-04T12:00:00' }] });

  const or = мир._capsBlock('openrouter');
  check('потолки — в своём кошельке', or.includes('AI Doctor — per day') && !or.includes('Identification — calls'));
  //: 04.12.2026 (владелец): в окошке — только число; единица — в подписи потолка
  check('в окошке только число', or.includes('wl-capval">1.00<') && or.includes('wl-capval">2<') && !or.includes('$1.00') && !or.includes('×2<'));
  check('последняя смена видна, почта экранирована', or.includes('a&lt;b@x') && !or.includes('a<b@x'));
  check('у plantid свои строки', мир._capsBlock('plantid').includes('30'));
  check('нет данных — пусто, без падения', (мир.set(null), мир._capsBlock('openrouter')) === '');

  мир.set({ ver: 2, caps: [{ name: 'doctor_day_usd', label: 'AI Doctor — per day', unit: 'usd', wallet: 'openrouter',
    value: 1, min: 0.5, max: 50 }], log: [] });
  мир.capEdit('doctor_day_usd');
  check('✎ открывает поле с границами', els['cap-doctor_day_usd'].innerHTML.includes('<input')
    && els['cap-doctor_day_usd'].innerHTML.includes('0.5') && els['cap-doctor_day_usd'].innerHTML.includes('50'));
  els['cap-in-doctor_day_usd'] = { value: '2' };
  await мир.capSave('doctor_day_usd');
  const тело = JSON.parse(запросы[0].opts.body);
  check('POST /admin/caps с именем, числом и версией', запросы[0].url === 'https://api/admin/caps'
    && запросы[0].opts.method === 'POST' && тело.name === 'doctor_day_usd' && тело.value === 2 && тело.ver === 2);
  check('на экране — действующее значение от сервера', els['cap-doctor_day_usd'].innerHTML.includes('>2.00<')
    && мир.get().caps[0].value === 2 && мир.get().ver === 3);

  ответ = { status: 200, body: { name: 'doctor_day_usd', effective: 1.5, was: 2, ver: 4 } };
  els['cap-in-doctor_day_usd'] = { value: '3' };
  await мир.capSave('doctor_day_usd');
  check('сервер применил другое — показано красным, в памяти — значение сервера',
    els['cap-doctor_day_usd'].innerHTML.includes('1.50') && els['cap-doctor_day_usd'].innerHTML.includes('danger')
    && мир.get().caps[0].value === 1.5);

  ответ = { status: 400, body: { error: 'allowed 0.5–50' } };
  els['cap-in-doctor_day_usd'] = { value: '99' };
  await мир.capSave('doctor_day_usd');
  check('граница — словами', els['cap-doctor_day_usd'].innerHTML.includes('allowed 0.5–50'));
  check('после отказа поле ввода и Save остаются (исправить без Reload)', els['cap-doctor_day_usd'].innerHTML.includes('<input')
    && els['cap-doctor_day_usd'].innerHTML.includes('Save'));

  ответ = { status: 409, body: { error: 'the value changed — reload' } };
  els['cap-in-doctor_day_usd'] = { value: '3' };
  await мир.capSave('doctor_day_usd');
  check('устаревшая версия — «обновите»', els['cap-doctor_day_usd'].innerHTML.includes('reload'));

  check('загрузка кошельков подтягивает потолки', html.includes('loadCaps()') && html.includes('/admin/caps'));
  console.log('\n' + (bad ? '❌ ' + bad + ' не прошло, ' : '') + ok + ' прошло');
  process.exit(bad ? 1 : 0);
})().catch(e => { console.log('❌ ' + e.message); process.exit(1); });
