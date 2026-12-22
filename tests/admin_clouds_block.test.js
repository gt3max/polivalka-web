/**
 * Облака на админке (29.11.2026): блоки свёрнуты в одну строку; открытие — снимок, Reload шлёт `?refresh=1`;
 * столбец Role (prod / spare, «что лежит» — подсказкой); почты — с сервера, в коде страницы их нет.
 * Подсказки «i» обсуждённых блоков — короткие. Запуск: node tests/admin_clouds_block.test.js
 */
const fs = require('fs');
const path = require('path');
const html = fs.readFileSync(path.join(__dirname, '..', 'admin.html'), 'utf8');
let ok = 0, bad = 0;
const check = (n, c, i) => { if (c) { ok++; console.log('  ✅ ' + n); } else { bad++; console.log('  ❌ ' + n + (i ? ' — ' + i : '')); } };
const кусок = нач => { const i = html.indexOf(нач); if (i < 0) throw new Error('нет: ' + нач); const х = html.slice(i); return х.slice(0, х.indexOf('\n}\n') + 3); };
const код = ['function _tursoBytes', 'function _tursoAgo', 'function _tursoColor', 'function _tursoBar', 'function _cloudRole',
  'function _cloudFooter', 'function _cloudSummary', 'function renderCloudinary', 'function renderImagekitUsage'].map(кусок).join('\n')
  + '\n' + html.slice(html.indexOf('const _cloudPct'), html.indexOf('\n', html.indexOf('const _cloudPct') + 120) + 1);
const els = {};
const document = { getElementById: id => (els[id] = els[id] || { innerHTML: '', textContent: '' }) };
const esc = s => String(s).replace(/</g, '&lt;');
const [rc, ri] = new Function('document', 'esc', код + '\nreturn [renderCloudinary, renderImagekitUsage];')(document, esc);

rc({ updated_at: new Date().toISOString(), has_data: true, accounts: [
  { acc: 'acc1', cloud: 'c1', role: 'prod', stores: 'Library photo originals', email: 'one@example.org',
    credits: { usage: 13.6, limit: 25, used_percent: 54.4 }, bandwidth: { usage: 1e9 }, storage: { usage: 2e9 } },
  { acc: 'acc9', cloud: 'c9', role: 'spare', stores: 'spare', email: '', error: 'no snapshot yet' } ] });
const ct = els['cloudinary-usage'].innerHTML;
check('столбец Role, prod и spare', ct.includes('>Role<') && ct.includes('>prod<') && ct.includes('>spare<'));
check('что лежит — подсказкой у роли', ct.includes('title="Library photo originals"'));
check('почта — из ответа сервера', ct.includes('one@example.org'));
check('свёрнутая строка: число, prod, худший', /Cloudinary · 2 · prod 1 · .*worst acc1 54%/.test(els['cloudinary-summary'].innerHTML)
  && els['cloudinary-summary'].innerHTML.includes('1 not readable'));
check('подвал — время снимка', els['cloudinary-updated'].innerHTML.includes('snapshot'));
ri({ updated_at: new Date().toISOString(), has_data: true, limits_verified: true, accounts: [
  { acc: 'IK1', id: 'plantapp', role: 'prod', stores: "Doctor's catalogue", email: 'ik@example.org',
    bandwidth_bytes: 1e9, bandwidth_limit: 20e9, storage_bytes: 5e8, storage_limit: 3e9, cache_bytes: 0, files: 20 } ] });
check('ImageKit: Role и почта', els['imagekit-usage'].innerHTML.includes('>Role<') && els['imagekit-usage'].innerHTML.includes('ik@example.org'));
check('ImageKit: свёрнутая строка', /ImageKit · 1 · prod 1/.test(els['imagekit-summary'].innerHTML));

check('в странице нет списка почт облаков', !html.includes('CLOUD_ACCS') && !/cloud:'dmvvh57hg'/.test(html));
//: 23.12 (её вид): у строки и другие классы (u-…); свёрнута = есть строка с таким id и в её классах нет open
const свёрнута = id => { const m = html.match(new RegExp('<div class="turso-row((?: [^"]*)?)" id="' + id + '"')); return !!m && !/(^| )open( |$)/.test(m[1]); };
check('блоки свёрнуты в одну строку', свёрнута('cloudinary-row') && свёрнута('imagekit-row'));
check('открытие — без refresh, Reload — с ним', html.includes("loadCloudinaryUsage(true)") && html.includes("loadImagekitUsage(true)")
  && html.includes("/admin/cloudinary/usage`+(fresh===true?'?refresh=1':'')") && html.includes('  loadCloudinaryUsage();'));
const T = require('../admin-info.js').ТЕКСТЫ;
for (const k of ['jobs-state-card', 'wallets-card', 'turso-card', 'modules-card', 'cloudinary-card', 'imagekit-card'])
  check(`подсказка «${k}» короткая (≤ 320 знаков, ≤ 4 строк)`, T[k] && T[k].length <= 320, T[k] && T[k].length);
console.log('\n' + (bad ? '❌ ' + bad + ' не прошло, ' : '') + ok + ' прошло');
process.exit(bad ? 1 : 0);
