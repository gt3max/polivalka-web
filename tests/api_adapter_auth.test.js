/**
 * Вход сайта не стирается временным сбоем; продлевается; одно обновление на все вкладки (04.12.2026).
 *
 * 🔴 Зачем. 04.12.2026 админка, открытая на ночь, к утру показывала 401 на всех карточках. Журнал сервера входа: отказов
 * нет, обновления шли каждый час до 00:05 UTC, после пробуждения ноутбука — ни одного, — в хранилище не стало
 * `refresh_token`. Стирал сам сайт: `Auth.refresh` — при ЛЮБОМ не-2xx, `API.fetch`/`fetchGlobal` — при любом 401
 * (хранилище общее на вкладки). И сайт не продлевал вход (`rotate`), поэтому он жил 30 дней.
 * Разбор: plantapp/documentation/Fable/2026-12-04_admin_login_wallet_review.md.
 *
 * Здесь работает НАСТОЯЩИЙ api-adapter.js в песочнице: подменены только хранилище, сеть, адрес и замки браузера.
 * Запуск: node tests/api_adapter_auth.test.js
 */
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const КОД = fs.readFileSync(path.join(__dirname, '..', 'api-adapter.js'), 'utf8');
let прошло = 0, упало = 0;
function проверить(имя, условие, пояснение) {
  if (условие) { прошло++; console.log('  ✅ ' + имя); }
  else { упало++; console.log('  ❌ ' + имя + (пояснение ? ' — ' + пояснение : '')); }
}

/** Общее хранилище — как localStorage у вкладок одного сайта. */
function хранилище(начало) {
  const д = Object.assign({}, начало);
  const слушатели = [];
  return {
    д, слушатели,
    api(своё) {
      return {
        getItem: к => (к in д ? д[к] : null),
        setItem: (к, з) => { const было = д[к]; д[к] = String(з); слушатели.filter(с => с.окно !== своё).forEach(с => с.f({ key: к, oldValue: было, newValue: String(з) })); },
        removeItem: к => { const было = д[к]; delete д[к]; слушатели.filter(с => с.окно !== своё).forEach(с => с.f({ key: к, oldValue: было, newValue: null })); },
      };
    },
  };
}

/** Общий замок — как navigator.locks у вкладок одного сайта. */
function замки() {
  let хвост = Promise.resolve();
  return { request: (имя, f) => { const p = хвост.then(() => f()); хвост = p.catch(() => {}); return p; } };
}

/** Вкладка: настоящий api-adapter.js; `сеть(адрес, настройки)` отвечает {status, body}. */
function вкладка(х, сеть, { страница = '/admin', замок = замки(), журнал } = {}) {
  const окно = {};
  const ушли = [];
  const loc = { hostname: 'plantapp.pro', pathname: страница, search: '', _href: 'https://plantapp.pro' + страница };
  Object.defineProperty(loc, 'href', { get: () => loc._href, set: v => { ушли.push(v); } });
  const контекст = {
    window: окно, console: { log() {}, warn() {}, error() {} },
    URLSearchParams, encodeURIComponent, JSON, Date, Promise, setTimeout, Error,
    localStorage: х.api(окно),
    navigator: замок ? { locks: замок } : {},
    fetch: async (адрес, настройки) => {
      журнал.push({ адрес, тело: настройки && настройки.body ? JSON.parse(настройки.body) : null });
      const о = await сеть(адрес, настройки);
      if (о === 'сеть') throw new TypeError('Failed to fetch');
      return { status: о.status, ok: о.status >= 200 && о.status < 300,
               json: async () => { if (о.body === undefined) throw new SyntaxError('not json'); return о.body; } };
    },
  };
  окно.location = loc;
  окно.addEventListener = (тип, f) => { if (тип === 'storage') х.слушатели.push({ окно, f }); };
  контекст.addEventListener = окно.addEventListener;
  vm.createContext(контекст);
  vm.runInContext(КОД + '\n;window.Auth = Auth; window.API = API;', контекст);
  return { Auth: окно.Auth, API: окно.API, ушли, х };
}

const ВХОД = { access_token: 'старый', refresh_token: 'R1', token_expires: '0', user_email: 'a@b' };
const тихо = () => new Promise(r => setTimeout(r, 5));

(async function () {
  console.log('ВХОД САЙТА (настоящий api-adapter.js)\n');

  // 1. rotate: true и новый refresh_token сохраняется
  {
    const журнал = [];
    const х = хранилище(ВХОД);
    const { Auth } = вкладка(х, async () => ({ status: 200, body: { access_token: 'A2', expires_in: 3600, refresh_token: 'R2' } }), { журнал });
    const ок = await Auth.refresh();
    const тело = (журнал.find(з => /\/auth\/refresh$/.test(з.адрес)) || {}).тело || {};
    проверить('обновление просит продлить вход (rotate: true)', тело.rotate === true, JSON.stringify(тело));
    проверить('новый refresh_token из ответа сохранён', ок === true && х.д.refresh_token === 'R2' && х.д.access_token === 'A2');
  }

  // 2. ответ без refresh_token — прежний остаётся (не "undefined")
  {
    const х = хранилище(ВХОД);
    const { Auth } = вкладка(х, async () => ({ status: 200, body: { access_token: 'A2', expires_in: 3600 } }), { журнал: [] });
    await Auth.refresh();
    проверить('нет нового refresh_token в ответе — прежний на месте', х.д.refresh_token === 'R1');
  }

  // 3. временные сбои вход не стирают и на вход не ведут
  for (const [имя, ответ] of [['500', { status: 500, body: { error: 'x' } }], ['429', { status: 429, body: {} }],
                              ['401 без code (шлюз)', { status: 401, body: { message: 'Unauthorized' } }],
                              ['не-JSON', { status: 502 }], ['обрыв сети', 'сеть']]) {
    const х = хранилище(ВХОД);
    const { Auth, ушли } = вкладка(х, async () => ответ, { журнал: [] });
    const ок = await Auth.refresh();
    await тихо();
    проверить(`${имя}: вход не стёрт, на страницу входа не ведёт`,
      ок === false && х.д.refresh_token === 'R1' && !Auth.lastRefresh.final && ушли.length === 0,
      JSON.stringify({ ок, r: х.д.refresh_token, last: Auth.lastRefresh, ушли }));
  }

  // 4. окончательный отказ — стирает, пишет причину, ведёт на вход один раз
  {
    const х = хранилище(ВХОД);
    const { Auth, API, ушли } = вкладка(х, async (адрес) => (/\/auth\/refresh$/.test(адрес)
      ? { status: 401, body: { error: 'Refresh token has been revoked', code: 'revoked' } } : { status: 401, body: {} }), { журнал: [] });
    const ок = await Auth.refresh();
    проверить('401 с code: вход стёрт', ок === false && Auth.lastRefresh.final === true && !('refresh_token' in х.д));
    const причина = JSON.parse(х.д.auth_cleared || '{}');
    проверить('причина стирания записана', /revoked/.test(причина.why || '') && причина.page === '/admin' && причина.at, х.д.auth_cleared);
    await API.fetchGlobal('/plants/x').catch(() => {});
    await API.fetchGlobal('/plants/y').catch(() => {});
    await тихо();
    проверить('на страницу входа — ровно один раз', ушли.length === 1, String(ушли.length));
  }

  // 5. API.fetchGlobal на 401 не стирает вход, если обновление прошло, — повторяет запрос
  {
    const журнал = [];
    const х = хранилище(Object.assign({}, ВХОД, { token_expires: String(Date.now() + 3600e3) }));
    let первый = true;
    const { API, ушли } = вкладка(х, async (адрес) => {
      if (/\/auth\/refresh$/.test(адрес)) return { status: 200, body: { access_token: 'A2', expires_in: 3600 } };
      if (первый) { первый = false; return { status: 401, body: {} }; }
      return { status: 200, body: { ok: 1 } };
    }, { журнал });
    const r = await API.fetchGlobal('/plants/x').catch(e => e);
    проверить('401 в обёртке: обновился и повторил, вход цел', r && r.status === 200 && х.д.refresh_token === 'R1' && ушли.length === 0,
      JSON.stringify({ r: r && (r.status || r.message), ушли }));
  }

  // 6. 401 в обёртке при временном сбое обновления — вход цел
  {
    const х = хранилище(Object.assign({}, ВХОД, { token_expires: String(Date.now() + 3600e3) }));
    const { API, ушли } = вкладка(х, async (адрес) => (/\/auth\/refresh$/.test(адрес) ? 'сеть' : { status: 401, body: {} }), { журнал: [] });
    await API.fetchGlobal('/plants/x').catch(() => {});
    await тихо();
    проверить('401 в обёртке + сбой сети на обновлении: вход цел, на вход не ведёт', х.д.refresh_token === 'R1' && ушли.length === 0);
  }

  // 7. две вкладки — одно обращение к сети
  {
    const журнал = [];
    const х = хранилище(ВХОД);
    const замок = замки();
    const сеть = async () => { await тихо(); return { status: 200, body: { access_token: 'A2', expires_in: 3600, refresh_token: 'R2' } }; };
    const в1 = вкладка(х, сеть, { замок, журнал });
    const в2 = вкладка(х, сеть, { замок, журнал });
    const [а, б] = await Promise.all([в1.Auth.refresh(), в2.Auth.refresh(), в1.Auth.refresh()]);
    const обращений = журнал.filter(з => /\/auth\/refresh$/.test(з.адрес)).length;
    проверить('две вкладки обновляются одним обращением', а && б && обращений === 1, 'обращений: ' + обращений);
  }

  // 7б. браузер без navigator.locks — внутри вкладки всё равно одно обращение
  {
    const журнал = [];
    const х = хранилище(ВХОД);
    const сеть = async () => { await тихо(); return { status: 200, body: { access_token: 'A2', expires_in: 3600 } }; };
    const в = вкладка(х, сеть, { замок: null, журнал });
    await Promise.all([в.Auth.refresh(), в.Auth.refresh(), в.Auth.refresh()]);
    const обращений = журнал.filter(з => /\/auth\/refresh$/.test(з.адрес)).length;
    проверить('без замков браузера: три вызова в одной вкладке — одно обращение', обращений === 1, 'обращений: ' + обращений);
  }

  // 8. соседняя вкладка стёрла вход — эта уходит на вход
  {
    const х = хранилище(ВХОД);
    const в1 = вкладка(х, async () => ({ status: 401, body: { code: 'expired' } }), { журнал: [] });
    const в2 = вкладка(х, async () => ({ status: 200, body: {} }), { журнал: [] });
    await в1.Auth.refresh();
    await тихо();
    проверить('стёрла соседняя — эта тоже уходит на вход', в2.ушли.length === 1, String(в2.ушли.length));
  }

  // 9. на странице входа — никуда не уводит (нет петли)
  {
    const х = хранилище(ВХОД);
    const { Auth, ушли } = вкладка(х, async () => ({ status: 401, body: { code: 'expired' } }), { журнал: [], страница: '/login' });
    await Auth.refresh();
    await тихо();
    проверить('на странице входа переход не делается', ушли.length === 0, String(ушли.length));
  }

  console.log(`\n${упало ? '❌ ' + упало + ' не прошло, ' : ''}${прошло} прошло`);
  process.exit(упало ? 1 : 0);
})();
