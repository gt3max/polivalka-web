/**
 * Карточка Turso свёрнута (29.11.2026, владелец): по умолчанию всё свёрнуто — и карточка, и учётки; беда видна в
 * заголовке (цвет, ⛔, худший процент), причина — в раскрытии. Авто-раскрытие строки при пике ≥ 50 % убрано.
 * Запуск: node tests/admin_turso_collapsed.test.js
 */
const fs = require('fs');
const path = require('path');
const html = fs.readFileSync(path.join(__dirname, '..', 'admin.html'), 'utf8');
let ok = 0, bad = 0;
const check = (n, c, i) => { if (c) { ok++; console.log('  ✅ ' + n); } else { bad++; console.log('  ❌ ' + n + (i ? ' — ' + i : '')); } };
const кусок = нач => { const i = html.indexOf(нач); if (i < 0) throw new Error('нет: ' + нач); const х = html.slice(i); return х.slice(0, х.indexOf('\n}\n') + 3); };
const код = ['function _tursoNum', 'function _tursoBytesDec', 'function _tursoAgo', 'function _tursoColor', 'function _tursoFresh',
  'function renderTursoCascade'].map(кусок).join('\n');
const els = {};
const document = { getElementById: id => (els[id] = els[id] || { innerHTML: '' }) };
const esc = s => String(s).replace(/</g, '&lt;');
const render = new Function('document', 'esc', код + '\nreturn renderTursoCascade;')(document, esc);
render({ read_cap: 5e8, rotation_threshold: 4e8, orgs: [
  { role: 'L1 PROD', org: 'gt3max', rows_read: 36e3, rows_written: 1e3, bytes_synced: 5.5e8, storage_bytes: 9e8, has_usage: true },
  { role: 'L3 backup', org: 'fred-pires', rows_read: 2.9e8, rows_written: 3.8e6, bytes_synced: 3.02e9, storage_bytes: 9.7e8,
    blocked_reads: true, has_usage: true },
] });
const строки = els['turso-usage'].innerHTML;
check('ни одна учётка не раскрыта сама (даже при 100 %)', !/class="turso-row open"/.test(строки) && !строки.includes(' open"'));
const сводка = els['turso-summary'].innerHTML;
check('заголовок карточки: роль, учётка и процент', сводка.includes('L1 gt3max') && сводка.includes('%'));
check('заблокированная — ⛔ в заголовке', сводка.includes('fred-pires ⛔ blocked'));
check('порога авто-раскрытия в коде нет', !html.includes('ПОРОГ_РАСКРЫТИЯ ='));
//: 23.12 (её вид): у строки и другие классы (u-…); свёрнута = есть строка с таким id и в её классах нет open
const свёрнута = id => { const m = html.match(new RegExp('<div class="turso-row((?: [^"]*)?)" id="' + id + '"')); return !!m && !/(^| )open( |$)/.test(m[1]); };
check('карточка — одна строка-заголовок, учётки внутри', свёрнута('turso-row')
  && html.indexOf('id="turso-usage"') > html.indexOf('id="turso-row"'));
// 10.12.2026 (владелец: «L3 backup не должен быть раскрыт»): в свёрнутой учётке — только строка; все полосы, и Reads, внутри .more
const учётки = строки.split(/<div class="turso-row[ "]/).slice(1);
check('свёрнутая учётка — одна строка, Reads тоже в раскрытии', учётки.length === 2 && учётки.every(у => {
  const до = у.split('<div class="more">')[0];
  return !до.includes('Reads') && у.includes('<div class="more">') && у.split('<div class="more">')[1].includes('Reads');
}));
// 09.12.2026: порядок групп одобрен владельцем — Modules в GENERAL (смешанный блок), Turso открывает APP
check('Modules выше Turso (GENERAL → APP)', html.indexOf('id="modules-card"') < html.indexOf('id="turso-card"'));
console.log('\n' + (bad ? '❌ ' + bad + ' не прошло, ' : '') + ok + ' прошло');
process.exit(bad ? 1 : 0);
