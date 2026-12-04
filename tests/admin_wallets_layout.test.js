/**
 * Кошелёк по макету, одобренному владельцем 04.12.2026 (этап 3): строка — имя · подпись · столбик типа · сумма
 * (столбики фиксированной ширины); раскрытие — на счёте → потрачено (раздел · назначение → модели) → прошлый месяц →
 * Limits ▸ → Key limit → History ▸; всё свёрнуто; Reload не сворачивает раскрытое. Принципы — память владельца
 * `feedback-admin-display-principles`. Запуск: node tests/admin_wallets_layout.test.js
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
  if (нач.startsWith('let ') || (нач.startsWith('const ') && !хвост.slice(0, хвост.indexOf('\n')).trimEnd().endsWith('{'))) {
    return хвост.slice(0, хвост.indexOf('\n') + 1);
  }
  if (нач.startsWith('const ')) return хвост.slice(0, хвост.indexOf('\n};\n') + 4);
  const м = /\n\}\n/.exec(хвост);
  return хвост.slice(0, м.index + 3);
}
const код = ['const _AWS_STATE_COLOR', 'const _WALLET_CUR', 'function _wMoney', 'function _walletAmount', 'const _WALLET_KIND',
  'let _WL_OPEN', 'let _WL_LAST', 'function wlToggle', 'function _wlLine', 'function _wlGroup', 'let _CAPS', 'function _capValue',
  'function _capsBlock', 'function _walletSpent', 'function _walletMore', 'const _WALLET_RANK', 'function renderWallets']
  .map(кусок).join('\n');
const els = {};
const document = { getElementById: id => (els[id] = els[id] || { innerHTML: '', textContent: '' }),
                   querySelectorAll: () => [] };
const esc = s => String(s).replace(/</g, '&lt;');
const _tursoAgo = () => '1m ago';
const мир = new Function('document', 'esc', '_tursoAgo',
  код + '\nreturn {renderWallets, wlToggle, setCaps: v => { _CAPS = v; }};')(document, esc, _tursoAgo);

const ДАННЫЕ = { updated_at: '2026-12-04T12:00:00Z', wallets: [
  { id: 'openrouter', label: 'OpenRouter', what: 'AI models', kind: 'prepaid', unit: 'usd', balance: 3.89, state: 'ok',
    payer: 'Maxim', monthly_spend: 0.17, months_left: 22,
    top_ups: [{ date: '2026-03-13', amount: 18.36, currency: 'USD', credited: 15 },
              { date: '2026-10-25', amount: 18.84, currency: 'USD', credited: 15 }],
    details: { on_account: 15.98, key_limit: 15, key_usage: 11.11, key_remaining: 3.89, limit_by: 'key',
               total_credits: 30, total_usage: 14.02, usage_daily: 0, usage_weekly: 0.53, usage_monthly: 0.51 },
    spent: { this_month: { total: 0.51, before_labels: 0.02, not_in_journal: 0.03, by: [
               { section: 'doctor', section_label: 'AI Doctor', purpose: 'eyes', purpose_label: "Doctor's eyes — photo reading",
                 usd: 0.47, models: [{ model: 'google/gemini-3.1-flash-lite', usd: 0.28 }, { model: 'google/gemini-3.5-flash-lite', usd: 0.19 }] },
               { section: 'doctor', section_label: 'AI Doctor', purpose: 'brain', purpose_label: "Doctor's brain — answers",
                 usd: 0.04, models: [{ model: 'anthropic/claude-haiku-4.5', usd: 0.04 }] }] },
             last_month: { total: 0.40, before_labels: 0.40, by: [] } } },
  { id: 'google_workspace', label: 'Google Workspace', what: 'support mail', kind: 'prepaid', unit: 'gbp', balance: 99.99,
    estimate: true, price: { amount: 7, currency: 'GBP', per: 'month' }, state: 'ok', payer: 'Maxim',
    top_ups: [{ date: '2026-12-04', amount: 99.99, currency: 'GBP' }] },
  { id: 'domain', label: 'Domain plantapp.pro', what: 'site and mail', kind: 'yearly', payer: 'Maria', state: 'ok',
    renews_on: '2027-11-24', days_to_renewal: 355, price: { amount: 50.63, currency: 'USD' } },
]};
мир.setCaps({ ver: 1, log: [], caps: [{ name: 'doctor_day_usd', label: 'AI Doctor — per day', unit: 'usd', wallet: 'openrouter',
  value: 1, min: 0.5, max: 50 }] });
мир.renderWallets(ДАННЫЕ);
const всё = els['wallets-rows'].innerHTML;
const строки = всё.split('data-wallet="').slice(1);
const стр = id => строки.find(т => т.startsWith(id + '"')) || '';
const голова = т => т.slice(0, т.indexOf('wl-more'));
const стр2 = id => els['wallets-rows'].innerHTML.split('data-wallet="').slice(1).find(т => т.startsWith(id + '"')) || '';
const раскрытие = т => { const р = т.slice(т.indexOf('wl-more')); const к = р.lastIndexOf('<div class="turso-row'); return к > 0 ? р.slice(0, к) : р; };

// строка
check('у каждой строки — столбик типа и столбик суммы', строки.every(т => голова(т).includes('wl-type') && голова(т).includes('wl-amt')));
check('столбики фиксированной ширины (CSS)', /\.wl-type\{[^}]*width:\s*\d+px/.test(html) && /\.wl-amt\{[^}]*width:\s*\d+px/.test(html));
check('тип словами: prepaid / subscription', голова(стр('openrouter')).includes('>prepaid<') && голова(стр('domain')).includes('>subscription<'));
check('в строке OpenRouter — только деньги на счёте', голова(стр('openrouter')).includes('$15.98') && !голова(стр('openrouter')).includes('on account'));
check('короткая подпись рядом с именем', голова(стр('openrouter')).includes('AI models'));

// раскрытие предоплаты — состав и порядок
const ор = раскрытие(стр('openrouter'));
const п = ['On the account now', 'Spent this month', 'Spent last month', 'Limits', 'Key limit', 'History'].map(x => ор.indexOf(x));
check('порядок: на счёте → этот месяц → прошлый → Limits → Key limit → History', п.every(x => x >= 0) && п.every((x, i) => !i || x > п[i - 1]), JSON.stringify(п));
check('разбивка: раздел · назначение и модели', ор.includes('AI Doctor · Doctor') && ор.includes('gemini-3.1-flash-lite') && ор.includes('$0.28'));
check('до меток и «not in journal» — своими строками', ор.includes('before labels') && ор.includes('not in journal'));
for (const лишнее of ['Type', 'Enough for', 'What limits', '90-day', 'Base daily cap', 'Monthly cap', 'today', 'this week', '(less of'])
  check('нет «' + лишнее + '»', !ор.includes(лишнее));
check('Key limit — использовано / предел', ор.includes('$11.11 / $15.00'));
check('History: пополнения с зачисленной суммой и кто платит', ор.includes('2026-10-25') && ор.includes('$18.84') && ор.includes('$15.00') && ор.includes('Maxim'));
check('Limits и History — свои группы, свёрнутые, не turso-row', (ор.match(/class="wl-grp"/g) || []).length >= 2 && !ор.includes('wl-grp wl-open') && !ор.includes('turso-row'));
check('Edit в Limits заметен', ор.includes('✎ Edit'));

// постоянная цена и подписка
check('Workspace: на счёте и цена в месяц', раскрытие(стр('google_workspace')).includes('On the account now') && раскрытие(стр('google_workspace')).includes('£7.00'));
check('домен: продление и кто платит', раскрытие(стр('domain')).includes('Renews') && раскрытие(стр('domain')).includes('2027-11-24') && раскрытие(стр('domain')).includes('Maria'));

// 04.12.2026 (переделка после проверки владельца)
мир.renderWallets({ updated_at: '2026-12-04T12:00:00Z', wallets: [{ id: 'gemini', label: 'Google Cloud — Gemini', kind: 'prepaid',
  unit: 'eur', balance: 5, estimate: true, monthly_spend: 0.3, state: 'ok' }] });
check('нет «Spent per month» (без месяца)', !всё.includes('Spent per month') && !els['wallets-rows'].innerHTML.includes('Spent per month'));
мир.renderWallets(ДАННЫЕ);
мир.setCaps(null);
мир.renderWallets(ДАННЫЕ);
check('Limits есть и до загрузки потолков', раскрытие(стр2('openrouter')).includes('Limits'));
мир.setCaps({ ver: 1, log: [], caps: [{ name: 'doctor_day_usd', label: 'AI Doctor — per day', unit: 'usd', wallet: 'openrouter', value: 1, min: 0.5, max: 50 }] });
мир.renderWallets(ДАННЫЕ);
check('снимок старого вида обновляется сам (без spent → refresh)', /_WL_AUTOFRESH=true; loadWallets\(true\)/.test(html) && html.includes("!('spent' in w)"));
check('после загрузки потолков кошелёк перерисовывается', /if\(!document\.querySelector\('\[data-caps-for\] input'\)&&_WL_LAST\) renderWallets\(_WL_LAST\)/.test(html));
check('тип прижат к сумме справа (одна колонка)', /\.wl-type\{[^}]*text-align:right/.test(html) && /\.wl-cols\{[^}]*margin-left:auto/.test(html));

мир.renderWallets({ updated_at: '2026-12-04T12:00:00Z', wallets: [{ id: 'plantid', label: 'Plant.id', what: 'plant photos', kind: 'prepaid',
  unit: 'credits', balance: 888, state: 'ok', money: { currency: 'EUR', balance: 53.72 },
  spent: { this_month: { total: 0.06, before_labels: 0, by: [{ section: 'identifier', section_label: 'Plant identification',
    purpose: 'voice', purpose_label: 'Paid voice (hard photos)', usd: 0.06, calls: 1, models: [] }] } } }] });
const пид = раскрытие(стр2('plantid'));
check('Plant.id: траты раздела — без скобок, «1 call»', пид.includes('Paid voice · 1 call<') && !пид.includes('(hard photos)'));
мир.renderWallets(ДАННЫЕ);

// свёрнуто и память раскрытого
check('всё свёрнуто по умолчанию', !всё.includes('turso-row open') && !всё.includes('wl-open'));
мир.wlToggle('openrouter');
мир.renderWallets(ДАННЫЕ);
check('Reload не сворачивает раскрытое владельцем', els['wallets-rows'].innerHTML.includes('data-wallet="openrouter"')
  && /turso-row open[^>]*data-wallet="openrouter"|data-wallet="openrouter"[^>]*class="[^"]*turso-row open/.test(els['wallets-rows'].innerHTML));

console.log('\n' + (bad ? '❌ ' + bad + ' не прошло, ' : '') + ok + ' прошло');
process.exit(bad ? 1 : 0);
