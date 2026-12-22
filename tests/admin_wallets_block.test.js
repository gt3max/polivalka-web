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
  if (нач.startsWith('let ')) return хвост.slice(0, хвост.indexOf('\n') + 1);
  if (нач.startsWith('const ')) {
    const строка = хвост.slice(0, хвост.indexOf('\n') + 1);
    return строка.trimEnd().endsWith('{') ? хвост.slice(0, хвост.indexOf('\n};\n') + 4) : строка;
  }
  const м = /\n\}\n/.exec(хвост);
  return хвост.slice(0, м.index + 3);
}
const код = ['const _AWS_STATE_COLOR', 'const _WALLET_CUR', 'function _wMoney', 'function _walletAmount', 'const _WALLET_KIND',
  'let _WL_OPEN', 'function wlToggle', 'function _wlLine', 'function _wlGroup', 'function _moneyLine', 'let _CAPS',
  'function _capValue', 'function _capsBlock', 'function _wlModel', 'function _walletSpent', 'function _walletMore', 'const _WALLET_RANK',
  'function renderWallets']
  .map(кусок).join('\n');
const els = {};
const document = { getElementById: id => (els[id] = els[id] || { innerHTML: '', textContent: '' }), querySelectorAll: () => [] };
const esc = s => String(s).replace(/</g, '&lt;');
const _tursoAgo = () => '1m ago';
const render = new Function('document', 'esc', '_tursoAgo', код + '\nreturn renderWallets;')(document, esc, _tursoAgo);

render({ updated_at: '2026-11-29T12:00:00Z', wallets: [
  { id: 'aws', label: 'AWS', kind: 'monthly_bill', state: 'unknown' },
  { id: 'openrouter', label: 'OpenRouter', kind: 'prepaid', unit: 'usd', balance: 3, monthly_spend: 2, state: 'warn',
    months_left: 1.5, reason: 'enough for 1.5 months', payer: 'Maxim',
    last_top_up: { date: '2026-10-25', amount: 18.84, currency: 'USD' },
    details: { usage_daily: 0.01, usage_weekly: 0.05, usage_monthly: 0.2, total_credits: 37.2, total_usage: 34.2,
      on_account: 16.58, key_limit: 15, key_usage: 10.5, key_remaining: 4.5, limit_by: 'key', daily_cap: 1, monthly_cap: 15 } },
  { id: 'plantid', label: 'Plant.id', kind: 'prepaid', unit: 'credits', balance: 888, monthly_spend: 0, state: 'ok',
    reason: 'no spending in the last 3 months', money: { currency: 'EUR', per_unit: 0.0605, balance: 53.72, monthly_spend: 0 },
    details: { used_total: 112, limit_total: 1000 }, last_top_up: { date: '2026-04-06', amount: 60.5, currency: 'EUR', credits: 1000 } },
  { id: 'serpapi', label: 'SerpAPI', kind: 'free_quota', unit: 'searches', balance: null, state: 'unknown', reason: 'not readable' },
  { id: 'gemini', label: 'Google Cloud — Gemini', kind: 'prepaid', unit: 'eur', balance: 4.6, estimate: true, monthly_spend: 0,
    state: 'ok', reason: 'no spending in the last 3 months' },
  { id: 'google_workspace', label: 'Google Workspace', kind: 'prepaid', unit: 'gbp', balance: 85.73, estimate: true,
    monthly_spend: 7, price: { amount: 7, currency: 'GBP', per: 'month' }, state: 'ok', months_left: 12.2,
    last_top_up: { date: '2026-12-04', amount: 99.99, currency: 'GBP' }, payer: 'Maxim' },
  { id: 'apple_developer', label: 'Apple Developer Program', kind: 'yearly', payer: 'Maria', renews_on: null,
    price: { amount: 99, currency: 'USD' }, state: 'unknown', reason: 'renewal date unknown' },
]});
const всё = els['wallets-rows'].innerHTML;
//: 23.12 (её вид): у строки и другие классы (open, u-…), цвета — её переменные
const строки = всё.split(/class="turso-row[ "]/).slice(1);
const голова = т => т.slice(0, т.indexOf('wl-more'));
const раскрытие = т => т.slice(т.indexOf('wl-more'));
const стр = id => строки.find(т => т.includes(id));

check('AWS не дублируется в списке кошельков', строки.length === 6, 'строк: ' + строки.length);
check('цвет — с сервера (оранжевый у warn)', голова(стр('OpenRouter')).includes('<span style="color:var(--c-gold-dark)">●</span>'));
const правая = т => (т.match(/class="wl-amt"[^>]*>([\s\S]*?)<\/b>/) || [, ''])[1];
check('сумма — в правом столбике строки, как у AWS', правая(голова(стр('OpenRouter'))).includes('$16.58')
  && !голова(стр('OpenRouter')).split('wl-amt')[0].includes('$16.58'));
check('«≈ N mo» в заголовке строки нет', !голова(стр('OpenRouter')).includes('1.5 mo'));
const загрузка = html.slice(html.indexOf('async function loadWallets'), html.indexOf('const _WALLET_CUR'));
check('открытие — без refresh, Reload — с ним', загрузка.includes("(fresh===true?'?refresh=1':'')")
  && html.includes('loadWallets(true);loadAwsSpend()') && html.includes('  loadWallets();'));
check('Plant.id — деньги в заголовке, кредиты только в раскрытии',
  голова(стр('Plant.id')).includes('€53.72') && !голова(стр('Plant.id')).includes('credits') && раскрытие(стр('Plant.id')).includes('888 credits'));
check('кто платит — только в раскрытии', !голова(стр('Apple')).includes('pays') && раскрытие(стр('Apple')).includes('Paid by') && раскрытие(стр('Apple')).includes('Maria'));
check('непрочитанное — «not readable», серым', голова(стр('SerpAPI')).includes('not readable') && голова(стр('SerpAPI')).includes('<span style="color:var(--c-text-secondary)">●</span>'));
// 04.12.2026 (владелец: «кошелёк не из условностей — это бабло»): в строке — деньги на счёте и сколько Доктор может
// потратить по пределу ключа; потолки Доктора — в раскрытии сверху.
check('OpenRouter: в строке — только деньги на счёте (владелец 04.12)', правая(голова(стр('OpenRouter'))).includes('$16.58')
  && !голова(стр('OpenRouter')).includes('Doctor can spend') && !голова(стр('OpenRouter')).includes('on account'));
const ор = раскрытие(стр('OpenRouter'));
const сводка = els['wallets-summary'].innerHTML;
check('заголовок свёрнутой карточки: точки и худший кошелёк словами', (сводка.match(/●/g) || []).length === 6 && сводка.includes('OpenRouter: enough for 1.5 months'));
const карточка = html.slice(html.search(/<div class="card(?: [^"]*)?" id="wallets-card">/), html.indexOf('<!-- Modules'));
check('карточка свёрнута по умолчанию: одна строка-заголовок, всё внутри неё',
  /<div class="turso-row(?: (?!open\b)[\w-]+)*" id="wallets-row"/.test(карточка) && !/id="wallets-row"[^>]*class="[^"]*open/.test(карточка) && карточка.indexOf('id="aws-spend-row"') > карточка.search(/class="more[ "]/));
check('страница зовёт /admin/wallets', html.includes('/admin/wallets'));
check('старого кошелька в строке учётки нет — указатель на блок', !html.includes('/admin/finance/balances') && html.includes('see <b>💳 Wallets</b>'));

// OpenRouter без предела ключа и без ответа о счёте — одна сумма / «not readable» (04.12.2026)
render({ updated_at: '2026-12-04T12:00:00Z', wallets: [
  { id: 'openrouter', label: 'OpenRouter', kind: 'prepaid', unit: 'usd', balance: 15.98, state: 'ok',
    details: { on_account: 15.98, limit_by: 'account' } },
  { id: 'plantid', label: 'Plant.id', kind: 'prepaid', unit: 'usd', balance: null, state: 'unknown',
    details: { on_account: null } },
]});
const всё2 = els['wallets-rows'].innerHTML;
const голова2 = голова(всё2.split(/class="turso-row[ "]/)[1]);
check('предел ключа не ограничивает — одна сумма на счёте', голова2.includes('$15.98') && !голова2.includes('Doctor can spend'));
check('счёт не прочитан — «not readable»', всё2.split(/class="turso-row[ "]/)[2].includes('not readable'));

// снимка нет и старый снимок — отдельные отрисовки в конце (они перезаписывают заголовок карточки)
render({ has_data: false, wallets: [], updated_at: null });
check('нет снимка — «press Reload», без похода живьём', els['wallets-updated'].innerHTML.includes('no snapshot')
  && els['wallets-rows'].innerHTML.includes('press Reload'));
render({ has_data: true, wallets: [], updated_at: '2026-11-20T00:00:00Z', refresh: 'throttled' });
check('старый снимок (> 9 ч) — время красным', els['wallets-updated'].innerHTML.includes('danger'));
console.log('\n' + (bad ? '❌ ' + bad + ' не прошло, ' : '') + ok + ' прошло');
process.exit(bad ? 1 : 0);
