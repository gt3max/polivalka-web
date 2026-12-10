/**
 * Devices block (10.12.2026): every device command waits for the DEVICE's answer (API.commandAndWait), command names
 * are the ones the device knows, texts match the device (answers of the device terminal, 10.12.2026), History renders
 * every event kind and does not pass a failure off as "no history".
 * Run: node tests/admin_devices_block.test.js
 */
const fs = require('fs');
const path = require('path');
const html = fs.readFileSync(path.join(__dirname, '..', 'admin.html'), 'utf8');
const { ТЕКСТЫ } = require('../admin-info.js');
let ok = 0, bad = 0;
const check = (n, c, i) => { if (c) { ok++; console.log('  ✅ ' + n); } else { bad++; console.log('  ❌ ' + n + (i ? ' — ' + i : '')); } };

//: commands the device answers (aws_iot.c, device terminal 10.12.2026) + reset_stats (cloud, forwards to the device)
const КОМАНДЫ_УСТРОЙСТВА = ['set_sensor_preset', 'set_sensor2_preset', 'set_pump_preset', 'set_wifi_config',
  'set_lpm_config', 'sensor_set', 'reset_stats'];

const блок = html.slice(html.indexOf('async function deviceCommand('), html.indexOf('async function resetStats(') + 3000);
check('ни одной команды мимо ожидания ответа (fetch к /command)', !/fetch\([^)]*\/command[`'"]/.test(html),
  (html.match(/fetch\([^)]*\/command[`'"]/g) || []).join(' | '));
const имена = [...html.matchAll(/(?:deviceCommand\([^,]+,|commandAndWait\()\s*'([a-z_0-9]+)'/g)].map(m => m[1]);
check('7 кнопок идут через ожидание ответа', new Set(имена).size === 7, имена.join(','));
check('имена команд — те, что знает устройство', имена.every(n => КОМАНДЫ_УСТРОЙСТВА.includes(n)),
  имена.filter(n => !КОМАНДЫ_УСТРОЙСТВА.includes(n)).join(','));
check('«✓» только при success', /if \(r\.status === 'success'\) alert\('✓ '/.test(блок));
check('Reset не рисует 0 сам — перечитывает с сервера', !/textContent = '0/.test(блок) && /await loadDeviceConfig\(\);\n\}/.test(блок));
check('пресеты: порядок Water < Dry ≤ Air', /!\(water < dry && dry <= air\)/.test(html));
check('насос без пресета — 1.0, не калибровка человека', /calib-pump-mlsec'\)\.value = device\.pump_preset \|\| 1\.0;/.test(html)
  && !/pump_preset \|\| device\.pump_calibration/.test(html));
check('под каждым пресетом — сохранён или заводской', ['preset-pump-state', 'preset-j7-state', 'preset-j6-state']
  .every(id => html.includes(`id="${id}"`) && html.includes(`_presetState('${id}'`)));
check('LPM: заводское 4 подписано как заводское', /id="lpm-wake-interval"[^>]*value="4"/.test(html) && /Firmware default; the device does not report the current value/.test(html) && !/placeholder="\?"/.test(html));
check('LPM: правило целиком (10 %, 3.5 V, 20 %, 3.7 V)', /10% or below, or under 3\.5 V/.test(html) && /20% and 3\.7 V/.test(html));
check('WiFi: нет «5 attempts × 30 sec»', !/5 reconnect attempts/.test(html) && /keeps retrying its saved network/.test(html));
const события = html.slice(html.indexOf('id="dev-event"'), html.indexOf('id="dev-presets"'));
check('Event Telemetry: полный список, коротко', ['Pump 1 (J4) / Pump 2 (J5)', 'Charger in / out', 'Online / offline',
  'Settings change'].every(t => события.includes(t))
  && [...события.matchAll(/class="info-value">([^<]*)</g)].every(m => m[1].length <= 20));
check('заголовки подблоков не мельче 14px', (html.match(/class="mono" style="font-size:14px;color:#e8e8f0">/g) || []).length === 8);
check('Stats: не «since first boot»', !/since device first boot/.test(html) && html.includes('Total since the last reset'));

const история = html.slice(html.indexOf('async function loadDeviceHistoryUI('), html.indexOf('function toggleOlderHistory('));
check('History: сбой ≠ «No history»', /if \(events\.error\)/.test(история) && /Could not load history/.test(история));
//: every kind the server writes (add_device_history) and the site writes (addDeviceHistoryEntry) — the cross-repo
//: check against the server is plantapp/tests/test_admin_history_events_rendered.py
const ВИДЫ = ['assigned', 'unassigned', 'claimed', 'approved', 'provisioned', 'plant_saved', 'plant_archived',
  'plant_deleted', 'plant_unarchived', 'plant_assigned', 'plant_detached', 'transferred', 'revoked', 'reclaimed',
  'archived', 'archive_restored', 'deleted', 'delete_restored'];
check('History: каждый вид отрисован', ВИДЫ.every(v => история.includes(`e.event === '${v}'`)),
  ВИДЫ.filter(v => !история.includes(`e.event === '${v}'`)).join(','));
check('History: неизвестный вид — честно', /'Unknown event: '/.test(история));
check('History: дата DD.MM.YYYY', /_ddmmyyyy\(date\)/.test(история) && !/toLocaleDateString/.test(история));

check('ⓘ History — по фактам', /привязка, передача и отзыв/.test(ТЕКСТЫ['device-history-card'])
  && !/изменения настроек/.test(ТЕКСТЫ['device-history-card']));
check('ⓘ Stats Reset — облако и устройство', /просит устройство/.test(ТЕКСТЫ['device-stats-card']));
check('ⓘ ≤ 320 символов', ['devices-card', 'device-stats-card', 'dev-periodic', 'dev-event', 'dev-presets', 'dev-wifi',
  'dev-lpm', 'dev-microprime', 'device-history-card'].every(k => ТЕКСТЫ[k].length <= 320));
console.log('\n' + (bad ? '❌ ' + bad + ' не прошло, ' : '') + ok + ' прошло');
process.exit(bad ? 1 : 0);
