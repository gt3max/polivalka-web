/**
 * Pending Claims (10.12.2026): сбой сервера ≠ «заявок нет»; Approve/Reject — по claim_id, не по номеру в списке;
 * Reject — после подтверждения (уходит письмо); дата — DD.MM.YYYY HH:MM.
 * Запуск: node tests/admin_claims_block.test.js
 */
const fs = require('fs');
const path = require('path');
const html = fs.readFileSync(path.join(__dirname, '..', 'admin.html'), 'utf8');
let ok = 0, bad = 0;
const check = (n, c, i) => { if (c) { ok++; console.log('  ✅ ' + n); } else { bad++; console.log('  ❌ ' + n + (i ? ' — ' + i : '')); } };
check('сбой помечается', /pendingData = \{ claims: \[\], error: true \};/.test(html));
check('сбой — «unavailable» и «?», не «No pending claims»', /if \(pendingData\?\.error\) \{\s*countBadge\.textContent = '\?';[\s\S]{0,120}Claims unavailable/.test(html)
  && /Waitlist unavailable/.test(html));
check('кнопки — по claim_id через jsArg', html.includes('approveClaim(${jsArg(c.claim_id)})') && html.includes('rejectClaim(${jsArg(c.claim_id)})') && !/approveClaim\(\$\{origIdx\}\)/.test(html));
check('действия ищут заявку по claim_id', /async function approveClaim\(claimIdArg\) \{\s*const claim = _claimById\(claimIdArg\);/.test(html)
  && /async function rejectClaim\(claimIdArg\) \{\s*const claim = _claimById\(claimIdArg\);/.test(html));
//: 23.12: спрашивает её окно (uiConfirm), не окно браузера; кнопка — кирпичная (destructive)
check('Reject — только после подтверждения', /async function rejectClaim\(claimIdArg\) \{[\s\S]{0,200}if \(!await uiConfirm\(\{ title: 'Reject claim\?'[^\n]*destructive: true \}\)\) return;/.test(html));
check('дата заявки DD.MM.YYYY HH:MM', /const dateStr = isNaN\(date\) \? '—' : _ddmmyyyy\(date\)/.test(html));
console.log('\n' + (bad ? '❌ ' + bad + ' не прошло, ' : '') + ok + ' прошло');
process.exit(bad ? 1 : 0);
