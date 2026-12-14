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
const common = fs.readFileSync(path.join(ROOT, 'common.js'), 'utf8');
check('роль спрашивается у /user/role', common.includes('/user/role'));

// 14.12.2026: запуск админки — три исхода. Ворота вырезаются из admin.html и идут в песочнице: документ подменён,
// ответы сервера — по сценарию (true / false / null = «не удалось спросить»), ожидание — мгновенное.
const admin = fs.readFileSync(path.join(ROOT, 'admin.html'), 'utf8');
function вырезать(начало) {
  const н = admin.indexOf(начало);
  if (н < 0) throw new Error('нет в admin.html: ' + начало);
  return admin.slice(н, admin.indexOf('\n}\n', н) + 2);
}
const ворота = [
  admin.slice(admin.indexOf('const ACCESS_RETRY_MS'), admin.indexOf('\n', admin.indexOf('const ACCESS_RETRY_MS'))),
  вырезать('function checkAdminAccess()'), вырезать('function _accessScreen('), вырезать('async function adminAccessGate(')
].join('\n');

async function прогон(ответы, сохранено) {
  const склад = { user_email: 'boss@example.com' };
  if (сохранено !== undefined) склад.admin_role = JSON.stringify({ email: 'boss@example.com', is_admin: сохранено });
  const узлы = {};
  const тело = { innerHTML: '', appendChild(у) { узлы[у.id] = у; } };
  const с = {
    localStorage: { getItem: k => (k in склад ? склад[k] : null), setItem: (k, v) => { склад[k] = String(v); } },
    window: { location: { href: '' } }, document: { body: тело,
      getElementById: id => узлы[id] || ([тело, ...Object.values(узлы)].some(у => String(у.innerHTML || '').includes('id="' + id + '"'))
        ? { set onclick(f) { с.повтор = f; } } : null),
      createElement: () => ({ style: {}, set id(v) { this._id = v; }, get id() { return this._id; },
                              remove() { delete узлы[this._id]; } }) },
    стартов: 0, вопросов: 0, повтор: null,
    _startAdmin() { с.стартов++; },
    isAdmin() { try { const r = JSON.parse(склад.admin_role || 'null'); return !!(r && r.is_admin); } catch (e) { return false; } },
    adminRoleKnown() { return 'admin_role' in склад; },
    async refreshAdminRole() {
      const r = ответы[Math.min(с.вопросов++, ответы.length - 1)];
      if (r !== null) склад.admin_role = JSON.stringify({ email: 'boss@example.com', is_admin: r });
      return r;
    },
  };
  vm.createContext(с);
  vm.runInContext(ворота, с);
  const итог = await vm.runInContext('adminAccessGate(() => Promise.resolve())', с);
  const экран = (узлы['access-check'] || {}).innerHTML || '';
  return { итог, с, экран, тело: тело.innerHTML };
}

(async () => {
  let р = await прогон([null]);
  check('сервер не ответил ни разу — НЕ «Access Denied»', р.итог === 'unknown' && !р.тело.includes('Access Denied'), р.итог);
  check('сервер не ответил — повторы 2/5/10 с, всего 4 вопроса', р.с.вопросов === 4, String(р.с.вопросов));
  check('сервер не ответил — «Could not check access» и кнопка Retry',
    р.экран.includes('Could not check access') && р.экран.includes('Retry'));
  р = await прогон([null, null, true]);
  check('ответил «да» с третьей попытки — админка открылась', р.итог === 'admin' && р.с.стартов === 1);
  р = await прогон([false]);
  check('сервер сказал «нет» — «Access Denied»', р.итог === 'denied' && р.тело.includes('Access Denied'));
  р = await прогон([null], false);
  check('сохранено «нет», сервер молчит — НЕ «Access Denied» (не проверено сейчас)', р.итог === 'unknown');
  р = await прогон([null], true);
  check('сохранено «да» — сервер не спрашиваем, админка открыта', р.итог === 'admin' && р.с.вопросов === 0);

  console.log('\n' + (bad ? '❌ ' + bad + ' не прошло, ' : '') + ok + ' прошло');
  process.exit(bad ? 1 : 0);
})();
