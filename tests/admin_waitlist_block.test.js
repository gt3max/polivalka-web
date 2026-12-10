/**
 * Waitlist (10.12.2026): ⓘ называет оба входа (главная сайта и письмо об отказе); дата DD.MM.YYYY HH:MM; удаление —
 * jsArg; источник у каждой строки одним видом.
 * Запуск: node tests/admin_waitlist_block.test.js
 */
const fs = require('fs');
const path = require('path');
const html = fs.readFileSync(path.join(__dirname, '..', 'admin.html'), 'utf8');
const { ТЕКСТЫ } = require('../admin-info.js');
let ok = 0, bad = 0;
const check = (n, c, i) => { if (c) { ok++; console.log('  ✅ ' + n); } else { bad++; console.log('  ❌ ' + n + (i ? ' — ' + i : '')); } };
const блок = html.slice(html.indexOf('function renderWaitlist('), html.indexOf('async function deleteWaitlistEntry('));
check('ⓘ: оба входа в очередь', /главной сайта/.test(ТЕКСТЫ['waitlist-card']) && /письме об отказе/.test(ТЕКСТЫ['waitlist-card']));
check('подпись блока: оба входа', html.includes('from the site landing page (email confirmed) or the rejection email link') && !html.includes('from the rejection email</p>'));
check('дата DD.MM.YYYY HH:MM', /const dateStr = isNaN\(date\) \? '—' : _ddmmyyyy\(date\)/.test(блок) && !/toLocaleDateString/.test(блок));
check('удаление — jsArg', блок.includes('deleteWaitlistEntry(${jsArg(c.claim_id)})') && !/deleteWaitlistEntry\('\$\{esc/.test(блок));
check('источник одним видом', /'Landing page'\s*\n?\s*: 'Rejected claim · Device/.test(блок) && блок.includes('${откуда}'));
console.log('\n' + (bad ? '❌ ' + bad + ' не прошло, ' : '') + ok + ' прошло');
process.exit(bad ? 1 : 0);
