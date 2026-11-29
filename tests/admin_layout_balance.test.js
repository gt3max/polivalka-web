/**
 * Разметка админки не рвёт общую рамку (29.11.2026). Убирая блок IoT, я оставил лишний `</div>`: он закрыл
 * `.container` раньше времени, и все блоки ниже растянулись на всю ширину окна. Сторож: до конца страницы рамка
 * `.container` не закрывается, и каждая карточка (`class="card"`) лежит внутри неё.
 * Запуск: node tests/admin_layout_balance.test.js
 */
const fs = require('fs');
const path = require('path');
const html = fs.readFileSync(path.join(__dirname, '..', 'admin.html'), 'utf8');
let ok = 0, bad = 0;
const check = (n, c, i) => { if (c) { ok++; console.log('  ✅ ' + n); } else { bad++; console.log('  ❌ ' + n + (i ? ' — ' + i : '')); } };
// только разметка страницы: без <script>, <style> и комментариев
const тело = html.slice(html.indexOf('<body')).replace(/<script[\s\S]*?<\/script>/g, '').replace(/<style[\s\S]*?<\/style>/g, '')
  .replace(/<!--[\s\S]*?-->/g, '');
const старт = тело.indexOf('<div class="container">');
check('рамка .container есть', старт >= 0);
let глубина = 0, закрылась = -1;
const re = /<div\b[^>]*>|<\/div>/g;
re.lastIndex = старт;
let м;
while ((м = re.exec(тело))) {
  глубина += м[0].startsWith('</') ? -1 : 1;
  if (глубина === 0) { закрылась = м.index; break; }
}
const карточки = [...тело.matchAll(/<div class="card"[^>]*>/g)].map(x => x.index);
const снаружи = карточки.filter(i => закрылась >= 0 && i > закрылась);
check('все карточки внутри общей рамки (никто не растянут на всю ширину)', снаружи.length === 0,
  снаружи.length + ' карточек снаружи, первая: ' + (снаружи.length ? тело.slice(снаружи[0], снаружи[0] + 80) : ''));
console.log('\n' + (bad ? '❌ ' + bad + ' не прошло, ' : '') + ok + ' прошло');
process.exit(bad ? 1 : 0);
