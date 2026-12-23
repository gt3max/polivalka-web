/**
 * Панель Jobs: одна строка — три колонки job | what it does | last; порядок — беда, деньги, данные, люди, разработка;
 * «только наблюдение» и «выключено» — серым; старый ответ сервера (без подписей) рисуется по-старому; ошибка
 * отрисовки не роняет админку (27.11.2026, W48).
 *
 * Браузер не нужен: функции берутся из admin.html, документ подменён.
 * Запуск: node tests/admin_jobs_panel.test.js
 */
const fs = require('fs');
const path = require('path');

let прошло = 0, упало = 0;
function проверить(имя, условие, пояснение) {
  if (условие) { прошло++; console.log('  ✅ ' + имя); }
  else { упало++; console.log('  ❌ ' + имя + (пояснение ? ' — ' + пояснение : '')); }
}

const html = fs.readFileSync(path.join(__dirname, '..', 'admin.html'), 'utf8');
function функция(начало) {
  const н = html.indexOf(начало);
  if (н < 0) throw new Error('нет функции: ' + начало);
  return html.slice(н, html.indexOf('\n}\n', н) + 2);
}
const код = ['function _tursoAgo(', 'function _jobsAgoShort(', 'function renderJobsState(', 'function _jobRowToggle(', 'function renderJobsPanel(',
  'function renderJobsStateOld('].map(функция).join('\n')
  //: 11.12.2026: пороги и свежесть результата двух строк (бэкап, зеркало) — `_jobResult` и её помощники
  + '\n' + html.slice(html.indexOf('const BM_DUMP_H'), html.indexOf('function renderJobsState(d){'));

let узлы;
const document = { getElementById: id => (узлы[id] = узлы[id] || { innerHTML: '', textContent: '', style: {} }) };
const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const renderJobsState = new Function('document', 'esc', код + '\nreturn renderJobsState;')(document, esc);

const сейчас = new Date().toISOString();
function строки(список) {
  // три ячейки на строку; первая строка — заголовок
  const ячейки = список.split('</div>').map(s => s.replace(/<[^>]+>/g, '').replace(/&amp;/g, '&').trim()).filter(Boolean);
  const out = [];
  for (let i = 3; i + 2 < ячейки.length + 1; i += 3) out.push(ячейки.slice(i, i + 3));
  return out;
}

// 1. Новый ответ сервера
function строки4(список) {
  // расшифровка (job-more) прячется до нажатия — в разбор колонок её не берём
  список = список.replace(/<span class="job-more"[^>]*>[^<]*<\/span>/g, '');
  const ячейки = список.split('</div>').map(s => s.replace(/<[^>]+>/g, '').replace(/&amp;/g, '&').trim()).filter(Boolean);
  const out = [];
  for (let i = 4; i + 3 < ячейки.length + 1; i += 4) out.push(ячейки.slice(i, i + 4));
  return out;
}
узлы = {};
renderJobsState({
  updated_at: сейчас, jobs: [
    { name: 'jobs-heartbeat', for: 'shared', label: 'daily check of this list', rank: 3, ok: true, at: сейчас, trouble: null },
    { name: 'lambda-warmup', for: 'shared', label: 'keeps the shared API warm, every 5 min', rank: 0, watch_only: true,
      numbers: { runs_24h: 288 }, at: сейчас },
    { name: 'turso-backup-actions', for: 'plantapp', label: 'nightly catalog DB copy to S3 + spares', rank: 1, ok: true,
      at: сейчас, number_text: 'copies 2' },
    { name: 'ddb-backup', for: 'shared · laptop', label: 'weekly copy of AWS user tables', rank: 1, trouble: 'silent',
      hours_ago: 290, due_hours: 192 },
    { name: 'apple-receipts-recheck', for: 'plantapp', label: 're-checks App Store refunds', rank: 0, ok: true, at: сейчас },
    { name: 'polivalka-register', for: 'polivalka', label: 'registers new devices', rank: 2, watch_only: true, trouble: 'no_runs' },
    { name: 'polivalka-auth', for: 'polivalka', label: 'device and site sign-in', rank: 2, watch_only: true, trouble: 'errors',
      numbers: { runs_24h: 9, errors_24h: 2 } },
    { name: 'aws:events/new', for: '?', label: 'runs in prod, not in registry', rank: -1, trouble: 'unregistered' },
    { name: 'old-job', for: 'plantapp', label: 'nightly photo check', rank: 3, off: '12.10.2026 решением владельца' },
  ],
});
const р = строки4(узлы['jobs-state-list'].innerHTML);
const имена = р.map(с => с[0].replace(/^\S+ /, ''));
const по = имя => р.find(с => с[0].endsWith(' ' + имя));
проверить('четыре колонки и заголовок', /job<\/div><div[^>]*>for<\/div><div[^>]*>what it does<\/div><div[^>]*>last/.test(узлы['jobs-state-list'].innerHTML));
проверить('название и шапка', /⏱ Automatic tasks · .*🔴 3 problem.*🟢 4 works.*⚪ 2 not running/.test(узлы['jobs-state-summary'].innerHTML), узлы['jobs-state-summary'].innerHTML);
проверить('problem сверху: опись первой', имена[0] === 'aws:events/new' && имена.slice(1, 3).sort().join() === 'ddb-backup,polivalka-auth', имена.join(','));
проверить('затем по важности, выключенные внизу', имена.indexOf('apple-receipts-recheck') < имена.indexOf('turso-backup-actions')
  && имена.indexOf('turso-backup-actions') < имена.indexOf('jobs-heartbeat') && имена[имена.length - 1] === 'old-job', имена.join(','));
проверить('цвета эмодзи', по('ddb-backup')[0].startsWith('🔴') && по('jobs-heartbeat')[0].startsWith('🟢')
  && по('polivalka-register')[0].startsWith('⚪') && по('old-job')[0].startsWith('⚪'));
проверить('колонка for', по('ddb-backup')[1] === 'shared · laptop' && по('polivalka-auth')[1] === 'polivalka');
проверить('число серым в конце подписи', по('turso-backup-actions')[2] === 'nightly catalog DB copy to S3 + spares · copies 2');
проверить('last: молчание, ошибки, запуски, не шёл, опись, off',
  по('ddb-backup')[3] === 'silent 12d' && по('polivalka-auth')[3] === 'errors 2/9' && по('lambda-warmup')[3] === '288 runs today'
  && по('polivalka-register')[3] === 'no runs today' && по('aws:events/new')[3] === 'not in registry' && по('old-job')[3] === 'off',
  JSON.stringify(р.map(с => с[3])));
проверить('тесный срок — 🟡, сразу после problem', (() => {
  узлы = {};
  renderJobsState({ jobs: [{ name: 'a', for: 'plantapp', label: 'x', rank: 0, ok: true, at: сейчас },
                           { name: 'b', for: 'plantapp', label: 'y', rank: 3, trouble: 'tight_threshold' },
                           { name: 'c', for: 'plantapp', label: 'z', rank: 3, trouble: 'silent', hours_ago: 50, due_hours: 24 }] });
  const р2 = строки4(узлы['jobs-state-list'].innerHTML);
  return р2[0][0].startsWith('🔴') && р2[1][0].startsWith('🟡') && р2[1][3] === 'tight threshold'
    && /🟡 1 check/.test(узлы['jobs-state-summary'].innerHTML);
})());
// 09.12.2026: беда снялась — строка зелёная, видно, что была и когда ушла (сервер: recovered; сводка: last_problem)
проверить('снятая беда — зелёная с пометкой recovered', (() => {
  узлы = {};
  renderJobsState({ jobs: [
    { name: 'aws-free-tier-guard', for: 'shared · laptop', label: 'x', rank: 0, ok: true, at: сейчас, trouble: null,
      recovered: { was: 'silent', was_hours: 34, cleared_at: сейчас } },
    { name: 'apple-signin-watch', for: 'plantapp · laptop', label: 'y', rank: 0, ok: true, at: сейчас, trouble: null,
      last_problem: { code: 'failed', hours: null, cleared_at: сейчас } }] });
  const р3 = строки4(узлы['jobs-state-list'].innerHTML);
  return р3.every(с => с[0].startsWith('🟢') && с[3].startsWith('recovered'))
    && /was silent 34h/.test(узлы['jobs-state-list'].innerHTML) && /🟢 2 works/.test(узлы['jobs-state-summary'].innerHTML);
})());
проверить('старая сводка — красным с пометкой stale', (() => {
  узлы = {};
  const давно = new Date(Date.now() - 40 * 3600e3).toISOString();
  renderJobsState({ updated_at: давно, jobs: [{ name: 'jobs-heartbeat', label: 'x', rank: 3, ok: true, at: давно, due_hours: 36 }] });
  const стала = /stale \(due every 36h\)/.test(узлы['jobs-state-updated'].textContent);
  узлы = {};
  renderJobsState({ updated_at: сейчас, jobs: [{ name: 'jobs-heartbeat', label: 'x', rank: 3, ok: true, at: сейчас, due_hours: 36 }] });
  return стала && !/stale/.test(узлы['jobs-state-updated'].textContent);
})());
проверить('незнакомое состояние — красным', (() => {
  узлы = {};
  renderJobsState({ jobs: [{ name: 'x', label: 'y', rank: 0, trouble: 'что-то-новое' }] });
  return узлы['jobs-state-list'].innerHTML.includes('🔴');
})());

// 1б. Нажатие на строку раскрывает полный текст и расшифровку
узлы = {};
renderJobsState({ jobs: [
  { name: 'ddb-backup', for: 'shared · laptop', label: 'weekly copy of AWS user tables', rank: 1, trouble: 'silent',
    hours_ago: 290, due_hours: 192 },
  { name: 'turso-backup-actions', for: 'plantapp', label: 'nightly catalog DB copy to S3 + spares', rank: 1, ok: true,
    at: сейчас, number_text: 'copies 2' },
] });
const сп = узлы['jobs-state-list'].innerHTML;
const блоки = [...сп.matchAll(/<div class="rt-row"(?: data-nobusy)? onclick="_jobRowToggle\(this\)"/g)].length;
const расшифровки = [...сп.matchAll(/<span class="job-more"[^>]*>([^<]*)<\/span>/g)].map(м => м[1]);
проверить('у каждой строки — нажатие, строка раздвигается на месте (перенос в своих ячейках)', блоки === 2, String(блоки));
проверить('расшифровка беды спрятана под подписью до нажатия', расшифровки.length === 1 && расшифровки[0] === 'no report for 290h (due every 192h)', JSON.stringify(расшифровки));
проверить('отдельного блока под строкой нет', !/class="job-more" style="grid-column/.test(сп));

const _jobRowToggle = new Function(код + '\nreturn _jobRowToggle;')();
проверить('нажатие переключает open; раскрытие и скрытие расшифровки — в CSS', (() => {
  const кл = new Set();
  const стр = { classList: { toggle: x => (кл.has(x) ? (кл.delete(x), false) : (кл.add(x), true)) } };
  _jobRowToggle(стр); const раз = кл.has('open'); _jobRowToggle(стр);
  return раз && !кл.has('open') && /\.rt \.job-more\{display:none\}/.test(html) && /\.rt-row\.open>\*\{white-space:normal/.test(html)
    && /\.rt-row\.open \.job-more\{display:block\}/.test(html);
})());

// 1в. Роли колонок: каждая ячейка панели — ровно одна из четырёх ролей; у каждой роли есть место и в широкой,
// и в узкой раскладке. Новая колонка без роли — тест красный.
const РОЛИ = ['rt-name', 'rt-meta', 'rt-main', 'rt-status'];
узлы = {};
renderJobsState({ jobs: [{ name: 'a', for: 'plantapp', label: 'x', rank: 0, ok: true, at: сейчас, number_text: '1' },
                         { name: 'b', for: 'shared', label: 'y', rank: 1, trouble: 'silent', hours_ago: 50, due_hours: 24 }] });
const рядов = узлы['jobs-state-list'].innerHTML.split('<div class="rt-row').slice(1);
const ячейкиБезРоли = рядов.flatMap(р => [...р.matchAll(/<div class="([^"]*)"/g)].map(м => м[1]).filter(к => !РОЛИ.includes(к)));
проверить('у каждой ячейки — роль из списка', рядов.length === 3 && ячейкиБезРоли.length === 0
  && рядов.every(р => РОЛИ.every(роль => р.includes('class="' + роль + '"'))), JSON.stringify(ячейкиБезРоли));
const узкая = html.slice(html.indexOf('@container (max-width:560px)'));
проверить('у каждой роли место в широкой и в узкой раскладке', РОЛИ.every(роль =>
  new RegExp('\\.' + роль + '\\{grid-column').test(html) && new RegExp('\\.' + роль + '\\{grid-row').test(узкая)));

// 2. Старый ответ сервера — прежняя отрисовка
узлы = {};
renderJobsState({ updated_at: сейчас, jobs: [{ name: 'ddb-backup', ok: true, at: сейчас, numbers: { tables: 7 } }] });
проверить('старый ответ рисуется по-старому', узлы['jobs-state-list'].innerHTML.includes('ddb-backup')
  && !узлы['jobs-state-list'].innerHTML.includes('what it does'));

// 3. Ошибка отрисовки не валит страницу
узлы = {};
let упала = false;
try { renderJobsState({ jobs: [{ name: 'a', label: 'b', rank: 0 }, { name: 'x', label: 'y', get rank() { throw new Error('boom'); } }] }); }
catch (e) { упала = true; }
проверить('ошибка — «render error», без исключения наружу', !упала && /render error/.test(узлы['jobs-state-summary'].innerHTML));

console.log(`\n${прошло} прошло, ${упало} упало`);
process.exit(упало ? 1 : 0);
