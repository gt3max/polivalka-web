/**
 * Deleted Devices (10.12.2026): сбой → «?» и «unavailable»; дата DD.MM.YYYY; Restore — jsArg; ⓘ и подпись — запись и
 * история сохраняются, Restore включает сертификат.
 * Запуск: node tests/admin_deleted_block.test.js
 */
const fs = require('fs');
const path = require('path');
const html = fs.readFileSync(path.join(__dirname, '..', 'admin.html'), 'utf8');
const { ТЕКСТЫ } = require('../admin-info.js');
let ok = 0, bad = 0;
const check = (n, c, i) => { if (c) { ok++; console.log('  ✅ ' + n); } else { bad++; console.log('  ❌ ' + n + (i ? ' — ' + i : '')); } };
const s0 = html.indexOf('async function loadDeletedDevices(');
const блок = html.slice(s0, html.indexOf('\n}\n', s0));
check('сбой — «?» и «unavailable»', /catch\(e\) \{[\s\S]{0,200}textContent = '\?';[\s\S]{0,120}Deleted devices unavailable/.test(блок));
check('дата DD.MM.YYYY', /_ddmmyyyy\(Number\(d\.deleted_at\) \* 1000\)/.test(блок) && !/toLocaleDateString/.test(блок));
check('Restore — jsArg', блок.includes('restoreDeleted(${jsArg(d.device_id)})') && !/restoreDeleted\('\$\{esc/.test(блок));
check('ⓘ: история сохраняется, Restore включает сертификат', /история не стираются/.test(ТЕКСТЫ['deleted-card']) && /Restore включает сертификат/.test(ТЕКСТЫ['deleted-card']));
check('подпись блока', html.includes('Record and history are kept; Restore turns the certificate back on.'));
console.log('\n' + (bad ? '❌ ' + bad + ' не прошло, ' : '') + ok + ' прошло');
process.exit(bad ? 1 : 0);
