/**
 * Registered Users (10.12.2026, разбор Fable 2026-12-10): почт в коде страницы нет — роли только с сервера
 * (account_role: is_admin / is_owner / is_test / protected); пределы тарифов — только с сервера (limits); тариф
 * подписки — по самой подписке; Apple/Google — приложение; защищённые не удаляются и не банятся; onclick — jsArg.
 * Запуск: node tests/admin_users_block.test.js
 */
const fs = require('fs');
const path = require('path');
const html = fs.readFileSync(path.join(__dirname, '..', 'admin.html'), 'utf8');
const info = fs.readFileSync(path.join(__dirname, '..', 'admin-info.js'), 'utf8');
let ok = 0, bad = 0;
const check = (n, c, i) => { if (c) { ok++; console.log('  ✅ ' + n); } else { bad++; console.log('  ❌ ' + n + (i ? ' — ' + i : '')); } };
const адрес = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;

check('в admin.html нет ни одного почтового адреса', !(html.match(адрес) || []).length, (html.match(адрес) || []).slice(0, 3).join(', '));
check('в admin-info.js нет ни одного почтового адреса', !(info.match(адрес) || []).length);
check('роли не из списков почт страницы', !/ADMIN_EMAILS|FAKE_ACCOUNTS|\bMARIA\b/.test(html));
check('роль — из ответа сервера (_role → is_admin/is_owner/is_test/protected)',
  /function _role\(email\)[\s\S]{0,400}is_owner: !!u\.is_owner[\s\S]{0,200}protected: !!u\.protected/.test(html));
check('своей копии пределов нет, пределы — limits сервера', !/TIER_LIMITS/.test(html) && /tierLimits = sdata\.limits/.test(html));
check('использование — словами одной строкой, лимит словами', /Doctor \$\{сколько\(usedDoc, lim2\.doctor_month, lim2\.doctor_day\)\}/.test(html)
  && /limit \$\{день\}\/day/.test(html) && !/doctorDaily/.test(html));
check('статистика не ответила — без чужих чисел', /const st = statsOk \? \(statsMap\[email\] \|\| \{\}\) : \{\}/.test(html) && html.includes('stats unavailable'));
check('Apple/Google — приложение', /\['app', 'apple', 'google'\]\.includes\(regSource\)/.test(html));
check('плашка подписки — по самой подписке (u.tier), lifetime без тревоги', /if \(u\.tier === 'premium' && u\.sub_lifetime\)/.test(html) && /\} else if \(u\.tier === 'premium'\) \{/.test(html));
check('дата проверки Apple — из /admin/users', html.includes('String(u.apple_checked_at).slice(0, 10)') && !html.includes('st.apple_checked_at'));
check('забаненному не назначить устройство', html.includes('(isWhitelisted && !isBanned)'));
check('защищённые: нет удаления, бана, приостановки', /_role\(email\)\.protected\) \{ showToast\('Protected account[^']*not deleted/.test(html)
  && /async function banUser\(email\) \{\n  if \(_role\(email\)\.protected\)/.test(html) && /async function suspendUser\(email\) \{\n  if \(_role\(email\)\.protected\)/.test(html));
check('число в шапке — при каждой отрисовке', /function renderUsersList\(\)[\s\S]{0,1400}users-count'\); if \(c\) c\.textContent = `\$\{allUsersData\.length\} accounts · new 7d/.test(html));
check('удаление чистит и statsMap', html.includes('delete statsMap[email];'));
const блок = html.slice(html.indexOf('function renderUsersList()'), html.indexOf('function toggleUserRow('));
check('в onclick блока — jsArg, не \'${esc(…)}\'', !/onclick="[^"]*'\$\{esc\(/.test(блок) && /jsArg\(email\)/.test(блок));
check('id строк без склеек', !/replace\(\/\[@\.\]\/g, '_'\)/.test(html) && /function _rid\(email\)/.test(html));
check('бан того, кого нет в белом списке — добавлением', /whitelistData\.users\?\.\[email\]\s*\? await updateUserInWhitelist\(email, \{ status: 'banned'/.test(html)
  && /: await addUserToWhitelist\(email, \{ status: 'banned'/.test(html));

//: 23.12 (её вид): цвета и размеры — классами её шкалы (u-c-*, u-fs-13), смысл тот же
// 10.12.2026: столбик Spent — крайний справа, итог за всё время у каждой строки (и нули), плашки 💰 в Account нет
const шапка = (html.slice(html.indexOf('function renderUsersList()')).match(/<thead><tr[^>]*>([\s\S]*?)<\/tr><\/thead>/) || [])[1] || '';
const столбцы = [...шапка.matchAll(/<th\b[^>]*>([^<]*)<\/th>/g)].map(м => м[1].trim());
check('столбики: Email · Source · Plan · Device · Spent', JSON.stringify(столбцы) === JSON.stringify(['Email', 'Source', 'Plan', 'Device', 'Spent']), JSON.stringify(столбцы));
check('Spent у каждой строки, и нули; нет статистики — «—»', /const spentCell = spentVal === null \? '<span class="u-c-text-secondary">—<\/span>'/.test(html) && html.includes('$${spentVal.toFixed(4)}'));
check('плашки 💰 в столбике Account нет', !/spentBadge/.test(html));
const раскрытие = (html.match(/<tr id="row-\$\{rid\}"[\s\S]*?<td colspan="(\d+)"/) || [])[1];
check('раскрытая строка на всю ширину', +раскрытие === столбцы.length, раскрытие + ' vs ' + столбцы.length);

// 10.12.2026: сверка Spent ↔ Wallets — строка под таблицей из reconcile сервера; «за месяц» в подсказке Spent;
// ⓘ объясняет, что это одни и те же деньги
check('порядок: админы → Assigned → премиум → служебные', /if \(r\.is_admin\) return 1[^\n]*\n\s*if \(hasDevice\(email\)\) return 2;[\s\S]{0,200}\.tier === 'premium'\)\) return 3;\n\s*if \(r\.is_test\) return 4;/.test(html));
check('строка сверки под таблицей', html.includes('${_reconcileLine()}') && /function _reconcileLine\(\)/.test(html)
  && /spent past the door/.test(html) && /account write\(s\) failed/.test(html));
check('сверка до первого дня — «starts», не «✅ $0»', /if \(r\.since > new Date\(\)\.toISOString\(\)\.slice\(0, 10\)\) return/.test(html));
check('сверка — только из полной загрузки', /if \(!light\) \{ spendReconcile = sdata\.reconcile \|\| null;/.test(html));
check('у Spent подсказка «this month»', /title="this month: \$\{typeof st\.month_usd === 'number'/.test(html));
const ИНФО = require('../admin-info.js').ТЕКСТЫ;
check('ⓘ Users: те же деньги, что Wallets, и сверка', /Те же деньги, что в Wallets/.test(ИНФО['users-card']) && /сверка/.test(ИНФО['users-card']));
check('ⓘ Wallets: по аккаунтам — Spent', /Spent in Registered Users/.test(ИНФО['wallets-card']));

// 10.12.2026: откуда пришёл, когда, сводка новых, фильтр, «never signed in», шрифт не меньше 12 px
check('Source — обычным текстом из registration_source', /\$\{_sourceName\(regSource\)\}<\/td>/.test(html) && /const SOURCE_NAME = \{ app: 'App', apple: 'Apple', google: 'Google', web: 'Web' \}/.test(html));
check('Joined и Last login под почтой', /Joined \$\{joined\} · Last login \$\{lastLogin\}/.test(html));
check('«never signed in» — подтвердил, ни разу не входил', /const neverSigned = !!u\.verified && !u\.last_login && !role\.protected;/.test(html));   // 10.12.2026: правило protected
check('сводка новых за 7 и 30 дней по источникам', /New sign-ups — 7 days:/.test(html) && /function summary0\(\)/.test(html));
check('фильтры All/App/Apple/Google/Web/Needs a look', ["'all', 'All'", "'app', 'App'", "'apple', 'Apple'", "'google', 'Google'", "'web', 'Web'", "'look', '⚠ Needs a look'"].every(x => html.includes(x)));
check('шрифт на админке не меньше 12 px', !/font-size:\s*(9|10|11)px/.test(html) && !/font:[^;'"]*\b(9|10|11)px/.test(html));

// 10.12.2026, step 2 (разбор Fable signup_marks): marks, «Needs a look» and new sign-ups without protected accounts
const look = html.slice(html.indexOf('function _needsLook('), html.indexOf('function _userPasses('));
check('Needs a look: не protected, подтверждена, и (не входила / одноразовая / №≥3)',
  /if \(u\.protected \|\| !u\.verified\) return false;/.test(look)
  && look.includes("return !u.last_login || u.disposable_email === true || (u.signup_same_network || 0) >= SAME_NETWORK_MARK;")
  && html.includes('const SAME_NETWORK_MARK = 3;'));
const новые = html.slice(html.indexOf('function summary0('), html.indexOf('function summary0(') + 900);
check('новые регистрации — без админов, владельца и служебных', /if \(u\.protected\) return;/.test(новые));
check('отметки у почты — утверждённые тексты, не у protected', блок.includes("!role.protected && u.disposable_email === true ? ' <span class=\"u-c-gold-dark u-fs-13 u-ws-nowrap\">⚠ disposable email</span>'")
  && блок.includes('⚠ sign-up #${Number(u.signup_same_network)} from one network'));
check('счёт: «N · limit M/day», без второго «this month»', блок.includes('`${n} · limit ${день}/day`') && !блок.includes('(limit ${день}/day)') && !блок.includes('this month · limit'));
check('«never signed in» — то же правило protected, что у фильтра', блок.includes('const neverSigned = !!u.verified && !u.last_login && !role.protected;'));
check('развёрнутая строка переносится в видимой ширине', блок.includes('<div class="u-fit-row">') && /\.u-fit-row\.u-fit-row\.u-fit-row\{max-width:calc\(100vw - 120px\)\}/.test(html));
console.log('\n' + (bad ? '❌ ' + bad + ' не прошло, ' : '') + ok + ' прошло');
process.exit(bad ? 1 : 0);
