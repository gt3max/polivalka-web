/**
 * Блок «📨 Pushes» (15.12.2026): журнал пушей владельцу по группам как у Automatic tasks; ⚪ помечены «digest»;
 * текст из журнала экранируется. Функции берутся из admin.html, документ подменён.
 * Запуск: node tests/admin_pushes_block.test.js
 */
const fs = require('fs'), path = require('path'), vm = require('vm');
const html = fs.readFileSync(path.join(__dirname, '..', 'admin.html'), 'utf8');
let ok = 0, bad = 0;
const check = (n, c, i) => { if (c) { ok++; console.log('  ✅ ' + n); } else { bad++; console.log('  ❌ ' + n + (i ? ' — ' + i : '')); } };
function вырезать(начало) { const н = html.indexOf(начало); if (н < 0) throw new Error('нет: ' + начало); return html.slice(н, html.indexOf('\n}\n', н) + 2); }
const код = [вырезать('function esc('), вырезать('function _bmWhen('),
  html.slice(html.indexOf('var PUSH_GROUPS'), html.indexOf('\n', html.indexOf('var PUSH_ICON')) + 1),
  вырезать('function renderPushes(')].join('\n');
const узлы = { 'pushes-summary': { innerHTML: '' }, 'pushes-list': { innerHTML: '' } };
const ctx = { document: { getElementById: id => узлы[id], createElement: () => ({ set textContent(v) { this._t = v; }, get innerHTML() { return String(this._t).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'); } }) }, Date };
vm.createContext(ctx); vm.runInContext(код, ctx);
const сейчас = new Date().toISOString();
vm.runInContext('renderPushes', ctx)({ pushes: [
  { at: сейчас, group: 'users', level: 'info', title: 'Новый пользователь', sent: false },
  { at: сейчас, group: 'money', level: 'now', title: 'OpenRouter: пора пополнить <b>', sent: true },
  { at: сейчас, group: 'devices', level: 'now', title: 'Массово офлайн: 5 плат', sent: true },
  { at: сейчас, group: 'dev', level: 'today', title: 'Задача «x»: молчит', sent: true }] });
const список = узлы['pushes-list'].innerHTML, шапка = узлы['pushes-summary'].innerHTML;
check('группы в порядке Money → People → Watchers', список.indexOf('Money') < список.indexOf('People') && список.indexOf('People') < список.indexOf('Watchers'));
check('пуш устройств — в группе Devices между People и Watchers', список.indexOf('People') < список.indexOf('Devices') && список.indexOf('Devices') < список.indexOf('Массово офлайн') && список.indexOf('Массово офлайн') < список.indexOf('Watchers'));
check('⚪ помечен digest', /Новый пользователь<\/span><span class="muted">digest/.test(список));
check('заголовок экранирован', список.includes('&lt;b&gt;') && !список.includes('<b>'));
check('шапка считает за сутки по уровням', шапка.includes('🔴 2') && шапка.includes('🟡 1') && шапка.includes('⚪ 1'));
vm.runInContext('renderPushes', ctx)({ pushes: [] });
check('пусто — «No pushes»', узлы['pushes-list'].innerHTML.includes('No pushes'));
check('блок стоит сразу под Automatic tasks', html.indexOf('id="pushes-card"') > html.indexOf('id="jobs-state-card"') && html.indexOf('id="pushes-card"') < html.indexOf('id="wallets-card"'));
console.log('\n' + (bad ? '❌ ' + bad + ' не прошло, ' : '') + ok + ' прошло'); process.exit(bad ? 1 : 0);
