/**
 * Имена частей Поливалки на админке — как договорено (владелец 09.12.2026: «правила соответствия никуда не делись»):
 * Pump 1 (J4) · J5 по типу «<тип> (J5)» · Capacitive Sensor 1 (J7) · Capacitive Sensor 2 (J6) · Level Switch (J8).
 * Любое J4–J8 в текстах ⓘ, в разметке страницы и в окнах alert/confirm — только в этих формах.
 * Запуск: node tests/admin_part_names.test.js
 */
const fs = require('fs');
const path = require('path');
const html = fs.readFileSync(path.join(__dirname, '..', 'admin.html'), 'utf8');
const { ТЕКСТЫ } = require('../admin-info.js');
let ok = 0, bad = 0;
const check = (n, c, i) => { if (c) { ok++; console.log('  ✅ ' + n); } else { bad++; console.log('  ❌ ' + n + (i ? ' — ' + i : '')); } };

const ВЕРНО = [/Pump 1 \(J4\)/g, /[A-Za-z0-9>]+(<\/span>)? \(J5\)/g, /Capacitive Sensor 1 \(J7\)/g,
  /Capacitive Sensor 2 \(J6\)/g, /Level Switch \(J8\)/g];
function чужие(текст) {
  let т = текст;
  ВЕРНО.forEach(р => { т = т.replace(р, ''); });
  return (т.match(/.{0,30}\bJ[4-8]\b.{0,10}/g) || []);
}
const разметка = html.slice(html.indexOf('<body')).replace(/<script[\s\S]*?<\/script>/g, '')
  .replace(/<!--[\s\S]*?-->/g, '').replace(/\s(id|class|onclick)="[^"]*"/g, '');
const окна = (html.match(/(alert|confirm)\(`[^`]*`/g) || []).join('\n');
const инфо = Object.values(ТЕКСТЫ).join('\n');
[['ⓘ', инфо], ['разметка страницы', разметка], ['окна alert/confirm', окна]].forEach(([где, т]) => {
  const ч = чужие(т);
  check('имена частей по договорённости: ' + где, ч.length === 0, JSON.stringify(ч.slice(0, 4)));
});
check('сторож видит нарушение', чужие('поток насоса J4').length === 1 && чужие('Pump 1 (J4)').length === 0);

console.log('\n' + (bad ? '❌ ' + bad + ' не прошло, ' : '') + ok + ' прошло');
process.exit(bad ? 1 : 0);
