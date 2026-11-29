/**
 * Блок «💳 Wallets» (29.11.2026): строки — из ответа сервера (/admin/wallets), цвет и причина — с сервера, браузер
 * только рисует. AWS — своя строка выше, в списке кошельков не дублируется. Запуск: node tests/admin_wallets_block.test.js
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
const код = ['const _AWS_STATE_COLOR', 'function _walletAmount', 'function _walletSmall', 'function renderWallets']
  .map(кусок).join('\n');
const els = {};
const document = { getElementById: id => (els[id] = els[id] || { innerHTML: '', textContent: '' }) };
const esc = s => String(s).replace(/</g, '&lt;');
const _tursoAgo = () => '1m ago';
const render = new Function('document', 'esc', '_tursoAgo', код + '\nreturn renderWallets;')(document, esc, _tursoAgo);

render({ updated_at: '2026-11-29T12:00:00Z', wallets: [
  { id: 'aws', label: 'AWS', kind: 'monthly_bill', state: 'unknown' },
  { id: 'openrouter', label: 'OpenRouter', kind: 'prepaid', unit: 'usd', balance: 3, monthly_spend: 2, state: 'warn',
    reason: 'enough for 1.5 months', payer: 'Maxim', last_top_up: { date: '2026-10-25', amount: 18.84, currency: 'USD' } },
  { id: 'plantid', label: 'Plant.id', kind: 'prepaid', unit: 'credits', balance: null, state: 'unknown', reason: 'balance not readable' },
  { id: 'gemini', label: 'Google Cloud — Gemini', kind: 'prepaid', unit: 'eur', balance: 4.6, estimate: true, monthly_spend: 0,
    state: 'ok', reason: 'no spending in the last 3 months' },
  { id: 'apple_developer', label: 'Apple Developer Program', kind: 'yearly', payer: 'Maria', renews_on: null,
    price: { amount: 99, currency: 'USD' }, state: 'unknown', reason: 'renewal date unknown' },
]});
const всё = els['wallets-rows'].innerHTML;

check('AWS не дублируется в списке кошельков', (всё.match(/class="turso-row"/g) || []).length === 4, 'строк: ' + (всё.match(/class="turso-row"/g) || []).length);
check('цвет — с сервера (оранжевый у warn)', всё.includes('#ff9800'));
check('остаток крупно', всё.includes('$3.00'));
check('расход в месяц и «хватит на»', всё.includes('$2.00 / month') && всё.includes('enough for 1.5 months'));
check('непрочитанное — «not readable», серым', всё.includes('not readable') && всё.includes('#888'));
check('оценка помечена ≈ и пояснением', всё.includes('≈ €4.60') && всё.includes('estimate:'));
check('годовой без даты — «renewal date unknown»', всё.includes('renewal date unknown') && всё.includes('$99.00 / year'));
check('кто платит', всё.includes('pays Maria'));
check('последнее пополнение', всё.includes('last top-up 2026-10-25'));
check('страница зовёт /admin/wallets', html.includes('/admin/wallets'));
check('старого кошелька в строке учётки нет — указатель на блок', !html.includes('/admin/finance/balances') && html.includes('see <b>💳 Wallets</b>'));

console.log('\n' + (bad ? '❌ ' + bad + ' не прошло, ' : '') + ok + ' прошло');
process.exit(bad ? 1 : 0);
