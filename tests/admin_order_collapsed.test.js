/**
 * Порядок групп админки и свёрнутость (09.12.2026, макет одобрен владельцем):
 * GENERAL (Automatic tasks, Wallets, Modules) → APP (Turso, Cloudinary, ImageKit, Library growth) → USERS →
 * DEVICES (Devices с разделами устройства, Pending Claims, Waitlist, Archived, Deleted) → Danger Zone.
 * Каждый блок и раздел свёрнут в разметке и раскрывается сам; разделы устройства — только после выбора;
 * старых `toggle*Section` нет; у каждого блока и раздела — ⓘ.
 * Запуск: node tests/admin_order_collapsed.test.js
 */
const fs = require('fs');
const path = require('path');
const html = fs.readFileSync(path.join(__dirname, '..', 'admin.html'), 'utf8');
const { ТЕКСТЫ } = require('../admin-info.js');
let ok = 0, bad = 0;
const check = (n, c, i) => { if (c) { ok++; console.log('  ✅ ' + n); } else { bad++; console.log('  ❌ ' + n + (i ? ' — ' + i : '')); } };
const тело = html.slice(html.indexOf('<body')).replace(/<script[\s\S]*?<\/script>/g, '').replace(/<!--[\s\S]*?-->/g, '');

const ПОРЯДОК = ['GENERAL', 'jobs-state-card', 'pushes-card', 'wallets-card', 'modules-card',
  'APP', 'turso-card', 'cloudinary-card', 'imagekit-card', 'catalog-growth-card',
  'USERS', 'users-card',
  'DEVICES', 'devices-card', 'pending-claims-card', 'waitlist-card', 'archived-card', 'deleted-card', 'danger-card'];
const где = к => /^[A-Z]+$/.test(к) ? тело.indexOf(`<div class="admin-group">${к}</div>`) : тело.search(new RegExp(`<div class="card(?: [^"]*)?" id="${к}"`))   //: 23.12: её вид — у карточки и другие классы;
const места = ПОРЯДОК.map(где);
check('все группы и блоки на месте', места.every(x => x >= 0), ПОРЯДОК.filter((к, i) => места[i] < 0).join(', '));
check('порядок групп и блоков — как в макете', места.every((x, i) => i === 0 || x > места[i - 1]),
  ПОРЯДОК.filter((к, i) => i > 0 && места[i] < места[i - 1]).join(', '));
const карточек = [...тело.matchAll(/<div class="card(?: [^"]*)?"/g)].length;
check('карточек ровно столько, сколько блоков', карточек === ПОРЯДОК.filter(к => !/^[A-Z]+$/.test(к)).length, 'нашли ' + карточек);

// свёрнутость: ни одна строка не раскрыта в разметке
check('ни одна строка не раскрыта по умолчанию', !/class="turso-row[^"]*\bopen\b/.test(тело));
const РАЗДЕЛЫ = ['device-stats-card', 'dev-periodic', 'dev-event', 'dev-presets', 'dev-wifi', 'dev-lpm', 'dev-microprime',
  'device-history-card'];
const разд = [...тело.matchAll(/<div class="turso-row dev-sec(?: [^"]*)?" id="([^"]+)"/g)].map(м => м[1]);
check('восемь разделов устройства, по порядку', JSON.stringify(разд) === JSON.stringify(РАЗДЕЛЫ), JSON.stringify(разд));
const devices = тело.slice(тело.indexOf('id="devices-card"'), тело.indexOf('id="pending-claims-card"'));
check('разделы внутри блока Devices, за выбором устройства',
  devices.indexOf('id="device-select"') >= 0 && devices.indexOf('id="device-select"') < devices.indexOf('id="device-sections"')
  && РАЗДЕЛЫ.every(р => devices.includes(`id="${р}"`)));
check('без выбранного устройства разделов не видно', /<div id="device-sections" style="display:none">/.test(тело));
const js = html.slice(html.indexOf('<script>\nlet selectedDeviceId'));
check('разделы появляются и прячутся вместе с выбором устройства',
  (js.match(/getElementById\('device-sections'\)\.style\.display = '(none|block)'/g) || []).length
  === (js.match(/getElementById\('device-info'\)\.style\.display = '(none|block)'/g) || []).length);
check('старых раскрывалок toggle*Section нет', !/toggle(History|Pending|Waitlist)Section/.test(html));

// ⓘ у каждого блока и раздела
const без = ПОРЯДОК.filter(к => !/^[A-Z]+$/.test(к)).concat(РАЗДЕЛЫ).filter(к => !ТЕКСТЫ[к]);
check('у каждого блока и раздела есть ⓘ', без.length === 0, без.join(', '));
check('тексты ⓘ не длиннее 320 знаков', Object.values(ТЕКСТЫ).every(т => т.length <= 320));

console.log('\n' + (bad ? '❌ ' + bad + ' не прошло, ' : '') + ok + ' прошло');
process.exit(bad ? 1 : 0);
