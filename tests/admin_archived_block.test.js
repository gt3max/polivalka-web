/**
 * Archived Devices (10.12.2026): сбой → «?» и «unavailable», не пусто; дата DD.MM.YYYY; Restore — jsArg; ⓘ и подпись —
 * скрыто с Fleet и из выбора устройства на админке.
 * Запуск: node tests/admin_archived_block.test.js
 */
const fs = require('fs');
const path = require('path');
const html = fs.readFileSync(path.join(__dirname, '..', 'admin.html'), 'utf8');
const { ТЕКСТЫ } = require('../admin-info.js');
let ok = 0, bad = 0;
const check = (n, c, i) => { if (c) { ok++; console.log('  ✅ ' + n); } else { bad++; console.log('  ❌ ' + n + (i ? ' — ' + i : '')); } };
const блок = html.slice(html.indexOf('async function loadArchivedDevices('), html.indexOf('async function loadDeletedDevices('));
check('сбой — «?» и «unavailable»', /catch\(e\) \{[\s\S]{0,200}textContent = '\?';[\s\S]{0,120}Archived devices unavailable/.test(блок));
check('дата DD.MM.YYYY', /_ddmmyyyy\(Number\(d\.archived_at\) \* 1000\)/.test(блок) && !/toLocaleDateString/.test(блок));
check('Restore — jsArg', блок.includes('restoreArchived(${jsArg(d.device_id)})') && !/restoreArchived\('\$\{esc/.test(блок));
check('ⓘ: Fleet и выбор устройства на админке', /Fleet/.test(ТЕКСТЫ['archived-card']) && /выборе устройства на админке/.test(ТЕКСТЫ['archived-card']));
check('подпись блока: Fleet и admin device list', html.includes('Hidden from Fleet and the admin device list'));
console.log('\n' + (bad ? '❌ ' + bad + ' не прошло, ' : '') + ok + ' прошло');
process.exit(bad ? 1 : 0);
