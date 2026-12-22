/**
 * Блок «💸 AWS» на панели (28.11.2026, W48): цвет и причину считает СЕРВЕР (`shared/panel_state.py`),
 * браузер только рисует. Внутри — «на что ушло» (оценка по группам) со строкой «не объяснено» и история.
 *
 * Функции живут в `admin.html`; тест достаёт их и исполняет с поддельным документом. Браузер не нужен.
 * Запуск: node tests/admin_aws_block.test.js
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
  if (нач.startsWith('const ')) return хвост.slice(0, хвост.indexOf('\n') + 1);
  const м = /\n\}\n/.exec(хвост);
  return хвост.slice(0, м.index + 3);
}
const код = ['const _AWS_STATE_COLOR', 'const _AWS_GROUP_LABEL', 'function _awsMoney', 'function _awsNum',
             'function _moneyLine', 'function _wlLine', 'function renderAwsSpend'].map(кусок).join('\n');
const тело = кусок('function renderAwsSpend');

const els = {};
const document = { getElementById: id => (els[id] = els[id] || { innerHTML: '', textContent: '', style: {} }) };
const esc = s => String(s).replace(/</g, '&lt;');
const _usd = v => (v === null || v === undefined) ? '—' : '$' + Number(v).toFixed(2);
const _tursoAgo = () => '1m ago';
const render = new Function('document', 'esc', '_usd', '_tursoAgo', код + '\nreturn renderAwsSpend;')(
  document, esc, _usd, _tursoAgo);

const данные = {
  has_data: true, actual: 0.331, forecast: 0.37, last_month: 1.05, all_time_total: 5.28, all_time_months: 15, history_from: '2025-09',
  state: 'bad', state_reason: 'new AWS function not in the registry: secret-miner', state_pct: 35,
  history: [{ month: '2026-09', amount: 1.44, source: 'cost_explorer' },
            { month: '2026-10', amount: 1.05, source: 'budget', amount_before: 0.5 }],
  breakdown: {
    'итого_usd': 0.19, 'службы': { DynamoDB: 'Server database: users, Doctor, devices' }, 'не_меряется': ['tax'], 'неизвестные_функции': ['secret-miner'],
    'группы': {
      devices: { usd: 0.02, 'строки': [{ 'что': 'IoT: device messages', 'сколько': 9477, 'единица': 'messages', usd: 0.011, 'бесплатно': 'paid from the first message' }] },
      app: { usd: 0.13, 'строки': [{ 'служба': 'DynamoDB', 'что': 'DynamoDB polivalka_species_covers', 'сколько': 9147, 'единица': 'writes', usd: 0.059, 'бесплатно': '' }] },
      shared: { usd: 0.04, 'строки': [] },
    },
  },
};
render(данные);
const всё = els['aws-spend-summary'].innerHTML + els['aws-spend-bar'].innerHTML + els['aws-spend-history'].innerHTML;

console.log('Цвет — с сервера:');
// 23.12 (her look): colours are her variables — bad = her brick (--c-destructive), the point in front of the name
check('красный по state=bad', els['aws-spend-summary'].innerHTML.includes('<span style="color:var(--c-destructive)">●</span> AWS'));
// 04.12.2026 (макет кошелька): полоса и причина — после строк макета, в начале истории; сумма — красным (трата)
check('причина сервера показана', els['aws-spend-history'].innerHTML.includes('secret-miner') && !els['aws-spend-bar'].innerHTML.includes('secret-miner'));
check('сумма AWS — красным, как трата', (els['aws-spend-amount'].style || {}).color === 'var(--c-destructive)');
check('🔴 в браузере нет своих черт 80/100', !/pct\s*<\s*80|pct\s*<\s*100/.test(тело), 'черты — только на сервере');

console.log('Крупно — потрачено, мелко — прогноз:');
// 29.11.2026 (владелец): сумма — справа, в одном столбике с кошельками; слева — что это и прогноз
check('потрачено — справа, в столбике кошельков', els['aws-spend-amount'].textContent === '$0.33'
  && !/\$0\.33/.test(els['aws-spend-summary'].innerHTML));
// 04.12.2026 (этап 3 кошелька): прогноз и прошлый месяц — в раскрытии строками, в заголовке — имя и подпись
check('прогноз и прошлый месяц — в раскрытии', els['aws-spend-bar'].innerHTML.includes('Forecast for the month')
  && els['aws-spend-bar'].innerHTML.includes('$0.37') && els['aws-spend-bar'].innerHTML.includes('$1.05')
  && !/forecast/.test(els['aws-spend-summary'].innerHTML));

console.log('На что ушло и история:');
check('группы с подписями', всё.includes('Polivalka devices') && всё.includes('PlantApp') && всё.includes('Shared (PlantApp + Polivalka)'));
check('строка разбивки', всё.includes('polivalka_species_covers'));
check('у службы пояснение «что это»', всё.includes('Server database: users, Doctor, devices'));
check('не объяснено — строка столбца, итог = счёт', всё.includes('Unexplained') && всё.includes('$0.14') && всё.includes('Total — AWS bill this month'));
check('новая функция названа', всё.includes('new AWS functions: secret-miner'));
check('история с поправкой «was»', всё.includes('(was $0.50)'));
check('история честно «с такого-то месяца»', всё.includes('since 2025-09') && всё.includes('$5.28') && !всё.includes('all time'));

console.log('«Ещё не посчитано» ≠ «ноль»:');
render({ has_data: false });
check('нет данных — честно', els['aws-spend-summary'].innerHTML.includes('no data yet'));

console.log('\n' + (bad ? '❌ ' + bad + ' не прошло, ' : '') + ok + ' прошло');
process.exit(bad ? 1 : 0);
