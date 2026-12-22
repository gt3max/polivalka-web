/**
 * Library growth (29.11.2026): одна очередь «на разбор» — заявка без карточки и черновик с разделами «заполнено /
 * пусто» и ответами голосов; блок свёрнут; открытие — снимок, Reload — `?refresh=1`. Блок «IoT Messages Estimate»
 * снят. Запуск: node tests/admin_catalog_growth_block.test.js
 */
const fs = require('fs');
const path = require('path');
const html = fs.readFileSync(path.join(__dirname, '..', 'admin.html'), 'utf8');
let ok = 0, bad = 0;
const check = (n, c, i) => { if (c) { ok++; console.log('  ✅ ' + n); } else { bad++; console.log('  ❌ ' + n + (i ? ' — ' + i : '')); } };
const кусок = нач => { const i = html.indexOf(нач); if (i < 0) throw new Error('нет: ' + нач); const х = html.slice(i); return х.slice(0, х.indexOf('\n}\n') + 3); };
const код = ['function _tursoAgo', 'function _cloudFooter', 'function _growthDays', 'function renderCatalogGrowth'].map(кусок).join('\n');
const els = {};
const document = { getElementById: id => (els[id] = els[id] || { innerHTML: '', textContent: '' }) };
const esc = s => String(s).replace(/</g, '&lt;');
const render = new Function('document', 'esc', код + '\nreturn renderCatalogGrowth;')(document, esc);
render({ has_data: true, updated_at: new Date().toISOString(), items: [
  { scientific: 'Ficus microcarpa', stage: 'draft', origin: 'people', since: '2026-07-12T18:30:10Z',
    voices: { iNat: 'genus', 'Pl@ntNet': 'genus' }, filled: ['names', 'watering'], empty: ['toxicity', 'light'] },
  { scientific: 'Rosa rugosa', stage: 'draft', origin: 'test', since: '2026-11-04T11:38:20Z', voices: {}, filled: [], empty: [] },
  { scientific: 'Begonia maculata', stage: 'waiting', origin: 'people', people: 3, since: Math.floor(Date.now() / 1000) - 2 * 86400 } ] });
const все = els['catalog-growth'].innerHTML;
check('свёрнутая строка: сколько на разбор', els['catalog-growth-summary'].innerHTML.includes('3 to review'));
check('стадии понятными словами', все.includes('waiting for card') && все.includes('card built — review'));
check('заявки — первыми', все.indexOf('Begonia') < все.indexOf('Ficus'));
check('откуда: люди / тест', все.includes('people: 3') && все.includes('from a test (not a person)'));
check('что заполнено и что пусто', все.includes('names, watering') && все.includes('toxicity, light'));
check('ответы голосов по фото', все.includes('iNat genus'));
check('сколько дней ждёт', все.includes('2 days'));
render({ has_data: true, items: [] });
check('пусто — 0 серым', els['catalog-growth-summary'].innerHTML.includes('0 to review') && els['catalog-growth-summary'].innerHTML.includes('muted'));
//: 23.12 (её вид): у строки и другие классы (u-…); свёрнута = есть строка с таким id и в её классах нет open
const свёрнута = id => { const m = html.match(new RegExp('<div class="turso-row((?: [^"]*)?)" id="' + id + '"')); return !!m && !/(^| )open( |$)/.test(m[1]); };
check('блок свёрнут в одну строку', свёрнута('catalog-growth-row'));
check('открытие — без refresh, Reload — с ним', html.includes("/admin/catalog-growth`+(fresh===true?'?refresh=1':'')")
  && html.includes('loadCatalogGrowth(true)') && html.includes('  loadCatalogGrowth();'));
check('блока IoT Messages Estimate нет', !html.includes('id="est-messages"') && !html.includes('updateCostEstimate'));
console.log('\n' + (bad ? '❌ ' + bad + ' не прошло, ' : '') + ok + ' прошло');
process.exit(bad ? 1 : 0);
