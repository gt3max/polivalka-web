/**
 * Кто админ — ответ сервера, не почты в коде (10.12.2026). Ни в одном файле сайта, который грузит браузер, нет
 * почтовых адресов; isAdmin() верит сохранённому ответу /user/role только для той почты, для которой он получен;
 * выход стирает ответ; админка ждёт ответа сервера, прежде чем отказать.
 * Запуск: node tests/admin_role_from_server.test.js
 */
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const ROOT = path.join(__dirname, '..');
let ok = 0, bad = 0;
const check = (n, c, i) => { if (c) { ok++; console.log('  ✅ ' + n); } else { bad++; console.log('  ❌ ' + n + (i ? ' — ' + i : '')); } };
const адрес = /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z0-9.-]*[A-Za-z]{2,}/g;

const сайт = fs.readdirSync(ROOT).filter(f => /\.(html|js)$/.test(f));
//: публичный адрес проекта и образцы в полях ввода — не личные данные
const НЕ_ЛИЧНЫЕ = /@(plantapp\.pro|email\.com|example\.com)$/i;
const с_почтой = сайт.filter(f => (fs.readFileSync(path.join(ROOT, f), 'utf8').match(адрес) || []).some(a => !НЕ_ЛИЧНЫЕ.test(a)));
check('в файлах сайта нет личных почтовых адресов', с_почтой.length === 0, с_почтой.join(', '));

// isAdmin() из common.js в песочнице
const хранилище = {};
const ls = { getItem: k => (k in хранилище ? хранилище[k] : null), setItem: (k, v) => { хранилище[k] = String(v); },
             removeItem: k => { delete хранилище[k]; } };
const ctx = { localStorage: ls, sessionStorage: ls, window: { location: { pathname: '/fleet' } },
              location: { pathname: '/fleet' }, history: { replaceState() {} },
              document: { addEventListener() {}, getElementById() { return null; }, querySelectorAll() { return []; },
                          createElement() { return { style: {}, setAttribute() {} }; },
                          head: { appendChild() {} }, body: { appendChild() {} } },
              URLSearchParams, console: { log() {}, warn() {}, error() {} }, setTimeout, setInterval, clearInterval };
ctx.window = Object.assign(ctx.window, ctx);
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(ROOT, 'common.js'), 'utf8'), ctx);
const isAdmin = () => vm.runInContext('isAdmin()', ctx);
ls.setItem('user_email', 'Boss@Example.com');
check('ответа сервера нет — не админ', isAdmin() === false);
ls.setItem('admin_role', JSON.stringify({ email: 'boss@example.com', is_admin: true }));
check('ответ сервера для этой почты — админ', isAdmin() === true);
ls.setItem('user_email', 'other@example.com');
check('вошёл другой — чужой флаг не действует', isAdmin() === false);
ls.setItem('user_email', 'boss@example.com');
ls.setItem('admin_role', JSON.stringify({ email: 'boss@example.com', is_admin: false }));
check('сервер сказал «нет» — не админ', isAdmin() === false);

const adapter = fs.readFileSync(path.join(ROOT, 'api-adapter.js'), 'utf8');
check('выход стирает ответ сервера', /removeItem\('user_email'\);[\s\S]{0,120}removeItem\('admin_role'\)/.test(adapter));
const admin = fs.readFileSync(path.join(ROOT, 'admin.html'), 'utf8');
check('админка: без ответа сервера сначала спрашивает, потом решает',
  /if \(localStorage\.getItem\('user_email'\) && \(!adminRoleKnown\(\) \|\| !isAdmin\(\)\)\) await refreshAdminRole\(\);\s*if \(checkAdminAccess\(\)\) _startAdmin\(\);/.test(admin));
const common = fs.readFileSync(path.join(ROOT, 'common.js'), 'utf8');
check('роль спрашивается у /user/role', common.includes('/user/role'));

console.log('\n' + (bad ? '❌ ' + bad + ' не прошло, ' : '') + ok + ' прошло');
process.exit(bad ? 1 : 0);
