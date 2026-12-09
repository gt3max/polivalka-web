/**
 * Periodic Telemetry на админке = прошивка (09.12.2026: админка писала heartbeat 30 мин, прошивка шлёт раз в 60).
 * Читает соседний клон Polivalka (main/app_main.c). Клона нет — «не сверено», выход 2 (не зелёный).
 * Запуск: node tests/admin_telemetry_matches_firmware.test.js
 */
const fs = require('fs');
const path = require('path');
const html = fs.readFileSync(path.join(__dirname, '..', 'admin.html'), 'utf8');
const прошивка = path.join(__dirname, '..', '..', 'Polivalka', 'main', 'app_main.c');
const alt = '/Users/maximshurygin/Polivalka/main/app_main.c';
const файл = fs.existsSync(прошивка) ? прошивка : (fs.existsSync(alt) ? alt : null);
if (!файл) { console.log('  ⚠️ не сверено: нет клона Polivalka рядом'); process.exit(2); }
const c = fs.readFileSync(файл, 'utf8');
let ok = 0, bad = 0;
const check = (n, x, i) => { if (x) { ok++; console.log('  ✅ ' + n); } else { bad++; console.log('  ❌ ' + n + (i ? ' — ' + i : '')); } };
const строка = имя => (html.match(new RegExp('<span class="info-label">' + имя + '</span><span class="info-value">([^<]+)</span>')) || [])[1];

// heartbeat: цикл system_state_monitor_task — «for (int waited_s = 0; waited_s < N; ...)» секунд
const сист = c.slice(c.indexOf('static void system_state_monitor_task'));
const hb = +((сист.match(/waited_s < (\d+)/) || [])[1]) / 60;
check('System Heartbeat = прошивка', строка('System Heartbeat') === hb + ' min', `админка «${строка('System Heartbeat')}», прошивка ${hb} min`);
// sensor: «minutes_since_publish >= N || publish_now» — раз в N минут и сразу при изменении
const сен = c.match(/minutes_since_publish >= (\d+) \|\| publish_now/);
check('Sensor Telemetry = прошивка', сен && строка('Sensor Telemetry') === `${сен[1]} min · on change`, `админка «${строка('Sensor Telemetry')}», прошивка ${сен && сен[1]} min + on change`);
// battery: цикл из N замеров по M мс
const бат = c.match(/for \(int i = 0; i < (\d+); i\+\+\) \{\s*vTaskDelay\(pdMS_TO_TICKS\((\d+)\)\);\s*\/\/ 5 min/);
const бм = бат ? (+бат[1] * +бат[2]) / 60000 : null;
check('Battery Telemetry = прошивка', строка('Battery Telemetry') === бм + ' min', `админка «${строка('Battery Telemetry')}», прошивка ${бм} min`);

console.log('\n' + (bad ? '❌ ' + bad + ' не прошло, ' : '') + ok + ' прошло');
process.exit(bad ? 1 : 0);
