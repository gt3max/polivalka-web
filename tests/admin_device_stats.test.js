/**
 * Devices → Stats (09.12.2026): при смене устройства не остаётся значений прошлого; «never»/«no data» вместо
 * «Ready for preset changes»; J5 назван по типу; Level Switch (J8) — своим разделом, не внутри J5; Reload в шапке
 * блока Devices сохраняет выбор.
 * Запуск: node tests/admin_device_stats.test.js
 */
const fs = require('fs');
const path = require('path');
const html = fs.readFileSync(path.join(__dirname, '..', 'admin.html'), 'utf8');
let ok = 0, bad = 0;
const check = (n, c, i) => { if (c) { ok++; console.log('  ✅ ' + n); } else { bad++; console.log('  ❌ ' + n + (i ? ' — ' + i : '')); } };
const тело = html.slice(html.indexOf('<body')).replace(/<script[\s\S]*?<\/script>/g, '');
const js = html.slice(html.indexOf('<script>\nlet selectedDeviceId'));

const stats = тело.slice(тело.indexOf('id="device-stats-card"'), тело.indexOf('id="dev-periodic"'));
const поля = [...stats.matchAll(/id="(stat-[a-z0-9-]+)"/g)].map(м => м[1]).filter(id => !/plant-(details|extra)/.test(id));
const очистка = (js.match(/function _clearDeviceFields\(\) \{[\s\S]*?\n\}/) || [''])[0];
const не_очищены = поля.filter(id => !очистка.includes(`'${id}'`));
check('каждое поле Stats очищается при смене устройства', поля.length >= 10 && не_очищены.length === 0, не_очищены.join(', '));
const грузит = js.slice(js.indexOf('async function loadDeviceConfig'), js.indexOf('async function loadDeviceHistoryUI'));
check('поля настроек возвращаются к значению страницы, не пустые', очистка.includes('e.value = e.defaultValue') && !/\.value = ''/.test(очистка));
check('очистка — до запроса данных', грузит.indexOf('_clearDeviceFields()') > 0
  && грузит.indexOf('_clearDeviceFields()') < грузит.indexOf('await fetch('));
check('нет «Ready for preset changes»', !html.includes('Ready for preset changes'));
//: 10.12.2026: «Last seen:» is in the markup — the value is just «never» (was «Last seen: Last update: never»)
check('нет данных — «never» / «no data»', грузит.includes("textContent = 'never'") && грузит.includes("'no data'"));
const j5 = stats.slice(stats.indexOf('(J5)</div>'), stats.indexOf('Level Switch (J8)</div>'));
check('заголовок J5 — по типу (p2-name)', /<span class="p2-name">Pump 2<\/span> \(J5\)<\/div>/.test(stats) && грузит.includes('j5ShowName(_j5Type(device.pump2_type))'));   // 10.12.2026: «None» — как без типа
check('Level Switch (J8) — своим разделом, не внутри J5', j5.length > 0 && !j5.includes('stat-tank') && stats.indexOf('id="stat-tank"') > stats.indexOf('Level Switch (J8)</div>'));
check('нет «Pump 2 Runtime» / «(P2)»', !stats.includes('Pump 2 Runtime') && !stats.includes('(P2)'));
check('Reload блока Devices есть и сохраняет выбор', тело.includes('onclick="event.stopPropagation();reloadDevices()"')
  && /async function reloadDevices\(\) \{[\s\S]*?sel\.value = был;[\s\S]*?\n\}/.test(js));
check('устройство пропало из списка — разделы прячутся', /else \{ sel\.value = ''; await loadDeviceConfig\(\); \}/.test(js));
check('нет «since v1.0.10+»', !html.includes('since v1.0.10'));

console.log('\n' + (bad ? '❌ ' + bad + ' не прошло, ' : '') + ok + ' прошло');
process.exit(bad ? 1 : 0);
