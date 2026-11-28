/**
 * Reload карточки Turso (28.11.2026): кнопка просит сервер запустить задание за свежими цифрами (`?refresh=1`),
 * а загрузка страницы и автообновление раз в 90 с — только перечитывают снимок (иначе каждый заход тратил бы
 * минуту GitHub). Запуск: node tests/admin_turso_refresh.test.js
 */
const fs = require('fs');
const path = require('path');
const html = fs.readFileSync(path.join(__dirname, '..', 'admin.html'), 'utf8');
const info = fs.readFileSync(path.join(__dirname, '..', 'admin-info.js'), 'utf8');

let ok = 0, bad = 0;
function check(name, cond) { if (cond) { ok++; console.log('  ✅ ' + name); } else { bad++; console.log('  ❌ ' + name); } }

check('кнопка Reload просит свежие цифры', html.includes('onclick="loadTursoUsage(true)"'));
check('загрузка страницы — без запуска задания', /\n\s+loadTursoUsage\(\);\s+\/\/ Turso cascade/.test(html));
check('автообновление — без запуска задания', html.includes('try{loadTursoUsage();}catch(e){}'));
check('?refresh=1 только при fresh===true', html.includes("+(fresh===true?'?refresh=1':'')"));
check('каждый ответ сервера описан словами', ['requested', 'throttled', 'not_configured', 'error']
  .every(k => new RegExp(`\\b${k}: `).test(html)));
check('подсказка «i» не говорит, что Reload только перечитывает', !info.includes('Reload перечитывает снимок'));

console.log('\n' + (bad ? '❌ ' + bad + ' не прошло, ' : '') + ok + ' прошло');
process.exit(bad ? 1 : 0);
