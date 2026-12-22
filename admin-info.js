/**
 * admin-info.js — значок ⓘ на каждой карточке панели: что это и когда тревожно.
 *
 * 🔴 Зачем. Карточек 23, владелец открывает панель не каждый день, и часть
 * цифр без подписи читается наоборот: «0 файлов на IK2» выглядит поломкой, хотя
 * это норма — аккаунт работает прокси и своей медиатеки не имеет. «Origin cache
 * 0» — вовсе выключенная платная возможность.
 *
 * Пояснения в панели были, но случайно: у одной карточки приписка внизу, у
 * другой строка в шапке, у остальных ничего. Текст лежал вперемешку с
 * разметкой, поэтому его никто не дополнял. Здесь он собран в одно место.
 *
 * 🔴 Разметку карточек не трогаем: значок ставится на готовое дерево. Панель
 * сложная, переписывать её ради подсказок незачем.
 *
 * Подключать после common.js.
 */
(function (глоб) {
  'use strict';

  /** Опознаватель карточки → пояснение. Порядок: что · откуда · когда тревожно. */
  var ТЕКСТЫ = {
    'jobs-state-card':
      'Фоновые задания прода. 🔴 — молчит или упало, 🟢 — работает, ⚪ — не запускается. Пуш приходит, если задание молчит дольше своего срока.',
    'pushes-card':
      //: 15.12.2026: журнал пушей владельцу (сторож — ≤ 320 знаков)
      'Every push sent to the owner in the last 30 days — server, laptop and GitHub — grouped like Automatic tasks. ' +
      '🔴 now, 🟡 today, ⚪ for the record: ⚪ are not pushed one by one, they leave in one morning digest (marked digest).',
    'wallets-card':
      //: 04.12.2026 (этап 3 кошелька): текст из макета, одобренного владельцем (сторож — ≤ 320 знаков)
      'Green — money we hold or pay for, red — spent. Spent: section → purpose → model, from our journal since 04.12. ' +
      'Limits — our caps; reached → paid models stop till next day/month; ✎ Edit: admin only, logged, push. ' +
      'Key limit — OpenRouter\'s cap, set on openrouter.ai. Per account — Spent in Registered Users (same money).',
    'turso-card':
      'База каталога: три учётки, L1 — боевая. В строке — худший из пяти счётчиков учётки, ⛔ — Turso её закрыл. С 80 % каталог переезжает на запасную. Reload — обновить сейчас.',
    'cloudinary-card':
      'Учётки Cloudinary — здесь хранятся оригиналы фото Библиотеки. prod — учётка используется приложением, spare — запасная. Кредиты — это место, трафик и обработка вместе: если один из них упрётся в предел, учётка закроется целиком. Цифры на время снимка, которое указано внизу блока. Reload — обновить сейчас.',
    'imagekit-card':
      'Учётки ImageKit. Через них приложение получает фото, здесь же лежат каталог Доктора (IK1) и копии первых фото (IK2, IK3). prod — учётка используется приложением, spare — запасная. Цифры на время снимка, которое указано внизу блока. Reload — обновить сейчас.',
    'modules-card':
      'Части продукта и их версии на сервере. Модуль — жирным, подмодуль — «└». Красным — модуль выключен или откачен.',
    'catalog-growth-card':
      'Виды, которые люди сохранили, а в каталоге их не было. waiting for card — ночное задание ещё не собрало карточку; card built — карточка в каталоге, в раскрытии видно, что в ней осталось проверить. Цифры на время снимка; Reload — обновить сейчас.',
    'devices-card':
      'Поливалки: выбери устройство — ниже откроются его разделы (статистика, телеметрия, ' +
      'настройки, история). В шапке — сколько устройств и какое выбрано. Reload — перечитать.',
    'device-stats-card':
      'Сводка по выбранной Поливалке: прошивка, растение, перезапуски, вода и время работы ' +
      'Pump 1 (J4) и Pump 2 (J5) — или Valve (J5) / Fan (J5) по типу, Level Switch (J8). Reset — обнуляет ' +
      'счётчик в облаке и на устройстве.',
    'dev-periodic':
      'Как часто устройство шлёт обычные показания. Справка: значения зашиты в ' +
      'прошивку, отсюда не меняются.',
    'dev-event':
      'Что устройство шлёт вне расписания, по событию. Тоже справка, зашито в прошивку.',
    'dev-presets':
      'Заводские значения для неоткалиброванного устройства: Pump 1 (J4), Capacitive Sensor 1 (J7), ' +
      'Capacitive Sensor 2 (J6). Калибровка человека на странице Calibration важнее. Set — пишет в устройство.',
    'dev-wifi':
      'Как устройство ищет сеть, когда связь пропала. Set — пишет в устройство.',
    'dev-lpm':
      'Режим сбережения батареи: при 10 % устройство спит и просыпается раз в N часов. ' +
      'Цена — показания приходят реже. Set — пишет в устройство.',
    'dev-microprime':
      'Импульс Pump 1 (J4) 4 с — профилактика, не полив. 0 — выключено. Пропуск, если Level Switch (J8) ' +
      'говорит «нет воды». Смена пресета полива на устройстве возвращает 24 ч — 0 тогда ставить заново.',
    'device-history-card':
      'История выбранного устройства по времени: привязка, передача и отзыв, растения на нём, архив и удаление.',
    'pending-claims-card':
      'Заявки на привязку устройства, ожидающие решения: человек ввёл код Поливалки, ' +
      'но привязка ещё не подтверждена. Ноль в заголовке — очередь пуста.',
    'waitlist-card':
      'Очередь на Поливалку. Два входа: форма «Join Waitlist» на главной сайта (в очередь — только после ' +
      'подтверждения почты, Landing page) и ссылка в письме об отказе в заявке на устройство (Rejected claim).',
    'users-card':
      'Spent — всё, что потрачено на аккаунт за всё время (наведи — за этот месяц). Те же деньги, что в Wallets, ' +
      'в разрезе по аккаунтам: каждый платный вызов пишется сразу в оба. Строка под таблицей — сверка за месяц: ' +
      'аккаунты + без аккаунта = журнал Wallets. С поставщиком (not in journal) сверяет Wallets.',
    'archived-card':
      'Устройства, убранные кнопкой Archive (Danger Zone): их нет на Fleet и в выборе устройства на админке, но они ' +
      'ЖИВЫЕ — если включены, данные продолжают приходить. Restore возвращает в оба списка.',
    'deleted-card':
      'Удалённые кнопкой Delete (Danger Zone): сертификат отключён, подключиться к облаку они не могут. Запись и ' +
      'история не стираются. Restore включает сертификат обратно. Это не то же, что архив.',
    'danger-card':
      'Два действия над ВЫБРАННЫМ устройством, оба обратимы. Archive — скрывает с Fleet у всех, включая его владельца; ' +
      'устройство работает; вернуть — Restore в Archived Devices. Delete — отключает сертификат, к облаку не ' +
      'подключится; запись и история сохраняются; вернуть — Restore в Deleted Devices.',
  };

  function ключ(карточка) {
    if (карточка.id) return карточка.id;
    var з = карточка.querySelector('h2, h3');
    return з ? (з.textContent || '').trim() : '';
  }

  function закрыть_все(корень) {
    var открытые = корень.querySelectorAll('.инфо-текст');
    for (var i = 0; i < открытые.length; i++) открытые[i].style.display = 'none';
  }

  function поставить(документ) {
    //: 09.12.2026: и разделы внутри блока Devices (`.dev-sec`) — у каждого своя ⓘ.
    var карточки = [].slice.call(документ.querySelectorAll('.card'))
      .concat([].slice.call(документ.querySelectorAll('.dev-sec')));
    var поставлено = 0;
    for (var i = 0; i < карточки.length; i++) {
      var карточка = карточки[i];
      if (карточка.querySelector('.инфо-значок')) continue;
      var текст = ТЕКСТЫ[ключ(карточка)];
      if (!текст) continue;

      //: 🔴 Карточке нужна точка отсчёта, иначе значок улетит в угол страницы.
      if (!карточка.style.position) карточка.style.position = 'relative';

      var значок = документ.createElement('button');
      значок.className = 'инфо-значок';
      значок.type = 'button';
      значок.textContent = 'i';
      значок.setAttribute('aria-label', 'что это');
      значок.style.cssText =
        'position:absolute;' + ((' ' + (карточка.className || '') + ' ').indexOf(' dev-sec ') >= 0 ? 'top:6px;right:8px;' : 'top:10px;right:12px;') +
        'width:20px;height:20px;' +
        'border-radius:50%;border:1px solid var(--c-border);background:var(--c-surface-alt);color:var(--c-text-secondary);' +
        'font-family:inherit;font-size:13px;font-weight:600;line-height:1;cursor:pointer;padding:0;z-index:5';   // 23.12: her font, her caption size

      var поле = документ.createElement('div');
      поле.className = 'инфо-текст';
      поле.textContent = текст;
      поле.style.cssText =
        'display:none;position:absolute;top:34px;right:12px;z-index:6;' +
        'max-width:min(340px,86vw);background:var(--c-surface-alt);border:1px solid var(--c-border);' +
        'border-radius:10px;padding:12px 12px;font-size:13px;line-height:1.45;font-family:inherit;color:var(--c-text);' +
        //: 🔴 `pre-line` — чтобы абзацы в тексте оставались абзацами. Без него
        //: переводы строк схлопываются в пробелы и пояснение читается кашей.
        'white-space:pre-line;box-shadow:var(--ob-surface-shadow)';

      (function (значок, поле, документ) {
        function переключить(с) {
          if (с && с.stopPropagation) с.stopPropagation();
          var было = поле.style.display === 'block';
          //: 🔴 Открыто не больше одного: иначе панель зарастает окошками.
          закрыть_все(документ);
          поле.style.display = было ? 'none' : 'block';
        }
        значок.addEventListener('click', переключить);
        значок.addEventListener('mouseenter', function () {
          закрыть_все(документ); поле.style.display = 'block';
        });
        значок.addEventListener('mouseleave', function () {
          //: на телефоне mouseleave не приходит — там закрывает нажатие
          поле.style.display = 'none';
        });
        поле.addEventListener('click', function (с) { с.stopPropagation(); });
      })(значок, поле, документ);

      //: 🔴 В начало карточки, чтобы не попасть внутрь таблицы с данными.
      карточка.insertBefore(поле, карточка.firstChild);
      карточка.insertBefore(значок, карточка.firstChild);
      поставлено++;
    }
    //: нажатие мимо закрывает открытое
    if (!документ.__инфо_закрывалка) {
      документ.addEventListener('click', function () { закрыть_все(документ); });
      документ.__инфо_закрывалка = true;
    }
    return поставлено;
  }

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = { поставить: поставить, ТЕКСТЫ: ТЕКСТЫ, ключ: ключ };
  } else {
    if (глоб.document.readyState === 'loading') {
      глоб.document.addEventListener('DOMContentLoaded', function () {
        поставить(глоб.document);
      });
    } else {
      поставить(глоб.document);
    }
  }
})(typeof window !== 'undefined' ? window : globalThis);
