/**
 * Devices block (10.12.2026, owner's rules): everything that worked stays as it was — the same texts, the same numbers
 * in the fields, every field filled and editable. Changed only: Set/Reset wait for the DEVICE's answer
 * (API.commandAndWait), Microprime sends the command the device knows (`sensor_set`), History renders every kind,
 * and the texts the owner approved word for word (plan of 10.12.2026).
 * Run: node tests/admin_devices_block.test.js
 */
const fs = require('fs');
const path = require('path');
const html = fs.readFileSync(path.join(__dirname, '..', 'admin.html'), 'utf8');
const { ТЕКСТЫ } = require('../admin-info.js');
let ok = 0, bad = 0;
const check = (n, c, i) => { if (c) { ok++; console.log('  ✅ ' + n); } else { bad++; console.log('  ❌ ' + n + (i ? ' — ' + i : '')); } };

//: commands the device answers (device terminal, 10.12.2026) + reset_stats (cloud, forwards to the device)
const КОМАНДЫ = ['set_sensor_preset', 'set_sensor2_preset', 'set_pump_preset', 'set_wifi_config', 'set_lpm_config',
  'sensor_set', 'reset_stats'];

// --- what worked stays as it was ---
check('поля заполнены прежними числами', ['id="wifi-scan-interval" min="1" max="168" value="6"',
  'id="lpm-wake-interval" min="1" max="168" value="4"', 'id="microprime-interval" min="0" max="168" value="24"',
  'id="calib-adc-water" min="0" max="4095" value="1200"', 'id="calib-s2-air" min="0" max="4095" value="2800"']
  .every(t => html.includes(t)));
check('ни одного «?» и пустого значения вместо числа', !/placeholder="\?"/.test(html) && !/id="lpm-wake-interval"[^>]*value=""/.test(html));
check('поля не заблокированы', !/id="(calib-[a-z0-9-]+|wifi-scan-interval|lpm-wake-interval|microprime-interval)"[^>]*(disabled|readonly)/.test(html));
check('насос: прежнее значение в поле (пресет, иначе калибровка)', html.includes("device.pump_preset || device.pump_calibration || ''"));
check('насос: сообщение с числом, которое подтвердило устройство', html.includes('r.result && r.result.factory_ml_per_sec'));
check('пресеты: нет проверки порядка, прежняя 0–4095 на месте', !/water < dry/.test(html) && html.includes("alert('ADC values must be between 0 and 4095')"));
check('пресеты: нет строк Stored / Not stored', !/Stored on device|Not stored/.test(html));
check('Stats: прежние подписи', html.includes('Total (all time)') && html.includes('Historical total since device first boot'));
check('Event Telemetry: прежние 4 строки', ['Pump Events', 'Config Changes', 'Command Responses', 'In system publish'].every(t => html.includes(t)));
check('LPM: прежняя подпись поля и обе подсказки', html.includes('How often to wake up and check battery')
  && html.includes('Device also wakes immediately when charger is connected') && html.includes('Longer interval = more battery life'));
check('WiFi: прежние заголовок и подпись поля', html.includes('Phase 2: Periodic Scan') && html.includes('How often to scan for saved WiFi when disconnected'));
//: 23.12 (её вид): заголовки подблоков — её шрифтом (card-head), 14px, цвет её текста; восемь, все одного вида
//: 23.12 (шрифты по ролям): заголовок сворачиваемого раздела — её «название строки» 16/600, как .expander-head на всех страницах
check('заголовки подблоков: её заголовок строки 16/600, прежний цвет', (html.slice(html.indexOf('id="device-sections"'), html.indexOf('id="pending-claims-card"')).match(/<div class="card-head u-c-text">/g) || []).length === 8
  && /\.card-head\{font-size:16px;font-weight:600;/.test(html) && /\.u-c-text\.u-c-text\.u-c-text\{color:var\(--c-text\)\}/.test(html));

// --- the repairs ---
const ждать = html.slice(html.indexOf('async function _setAndWait('), html.indexOf('// Save pump preset (factory default)'));
check('Set: прежний «✓» только при ответе устройства', /if \(r\.status === 'success'\) alert\(okText\);/.test(ждать)
  && /else if \(r\.status === 'pending'\) alert\(r\.message\);/.test(ждать));
check('ни одной команды мимо ожидания ответа устройства', !/fetch\([^)]*\/command[`'"]/.test(html));
const имена = [...html.matchAll(/(?:_setAndWait\([^,]+,|commandAndWait\()\s*'([a-z_0-9]+)'/g)].map(m => m[1]);
check('7 команд, все — известные устройству', new Set(имена).size === 7 && имена.every(n => КОМАНДЫ.includes(n)), имена.join(','));
const сброс = html.slice(html.indexOf('async function resetStats('), html.indexOf('async function resetStats(') + 2500);
check('Reset: цифры сразу 0 (облако обнулено), страница не перезагружает блок',
  /textContent = '0 ml'/.test(сброс) && !/loadDeviceConfig\(\)/.test(сброс));
check('Reset: «✓ … reset to 0» только по ответу устройства', сброс.includes("r.status === 'success' ? `✓ ${labels[group]} reset to 0`")
  && сброс.includes('reset to 0 in cloud; device: '));
check('Microprime: 0 («выключено») остаётся 0', html.includes('device.microprime_interval_hours ?? device.sensor_config'));
check('Last seen: без второго «Last update:»', !/'Last update: /.test(html));

// --- approved texts, word for word ---
check('WiFi 💡 — утверждённые строки', html.includes('💡 Phase 1 (immediate): keeps retrying the saved network')
  && html.includes('💡 Phase 2 (long-term): full reconnect every N hours until WiFi returns') && !/5 reconnect attempts/.test(html));
check('LPM — утверждённая строка', html.includes('When battery drops to 10% (or below 3.5 V), device enters deep sleep to protect battery.'));
check('Event Telemetry — 4 утверждённые строки', ['Charger in / out', 'Online / offline', 'Watering start / end', 'Mode change'].every(t => html.includes(t)));

const история = html.slice(html.indexOf('async function loadDeviceHistoryUI('), html.indexOf('function toggleOlderHistory('));
const ВИДЫ = ['assigned', 'unassigned', 'claimed', 'approved', 'provisioned', 'plant_saved', 'plant_archived',
  'plant_deleted', 'plant_unarchived', 'plant_assigned', 'plant_detached', 'transferred', 'revoked', 'reclaimed',
  'archived', 'archive_restored', 'deleted', 'delete_restored'];
check('History: каждый вид отрисован', ВИДЫ.every(v => история.includes(`e.event === '${v}'`)),
  ВИДЫ.filter(v => !история.includes(`e.event === '${v}'`)).join(','));
check('History: сбой ≠ «No history», без «?», дата DD.MM.YYYY', /if \(events\.error\)/.test(история)
  && !/\|\| '\?'/.test(история) && /_ddmmyyyy\(date\)/.test(история) && !/toLocaleDateString/.test(история));
check('ⓘ: только два утверждённых изменения', ТЕКСТЫ['device-stats-card'].endsWith('счётчик в облаке и на устройстве.')
  && /привязка, передача и отзыв/.test(ТЕКСТЫ['device-history-card'])
  && ТЕКСТЫ['dev-lpm'].startsWith('Режим сбережения батареи: при 10 %') && ТЕКСТЫ['dev-wifi'] === 'Как устройство ищет сеть, когда связь пропала. Set — пишет в устройство.');
check('ошибки — прежними словами: сеть «Error:», отказ сервера «Failed: <ошибка или код>»',
  /if \(e instanceof TypeError\) return 'Error: '/.test(html) && /replace\(\/\^API error: \/, ''\)/.test(html)
  && (html.match(/alert\(_oldErrorText\(e\)\)/g) || []).length === 2);
check('Reset: «Not sent» не показывается — «no answer yet»', сброс.includes("r.message === 'Not sent' ? 'no answer yet'"));
// 10.12.2026 (терминал устройства): тип Pump 2 (J5) «None» = не подключено — Type «Not connected», имена как без типа
check('Pump 2 «None»: Type — Not connected', html.includes("device.pump2_type === 'None' ? 'Not connected' : (device.pump2_type || '—')"));
check('Pump 2 «None»: заголовки и Reset — Pump 2', html.includes("function _j5Type(t) { return t === 'None' ? null : t; }")
  && html.includes('j5ShowName(_j5Type(device.pump2_type));') && html.includes('j5DisplayName(_j5Type(_selectedDevice && _selectedDevice.pump2_type))')
  && !/j5(?:ShowName|DisplayName)\((?:device|_selectedDevice && _selectedDevice)\.pump2_type\)/.test(html));
console.log('\n' + (bad ? '❌ ' + bad + ' не прошло, ' : '') + ok + ' прошло');
process.exit(bad ? 1 : 0);
