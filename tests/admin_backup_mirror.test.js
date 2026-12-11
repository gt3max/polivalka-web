/**
 * Backup & mirror (11.12.2026, W50): when the last DB backup was taken and how old the laptop mirror is.
 * Thresholds match the AWS watcher (silence_watch.бэкап_и_зеркало): dump > 27 h or failed → red; mirror ≤ 48 h green,
 * 48–72 orange, > 72 red; laptop off (mirror beat older than 4 h) → «laptop off»; no beat → «no data yet».
 * Age is computed by the page (grows by itself while the laptop is off). Run: node tests/admin_backup_mirror.test.js
 */
const fs = require('fs');
const path = require('path');
const html = fs.readFileSync(path.join(__dirname, '..', 'admin.html'), 'utf8');
const info = fs.readFileSync(path.join(__dirname, '..', 'admin-info.js'), 'utf8');
let ok = 0, bad = 0;
const check = (n, c, i) => { if (c) { ok++; console.log('  ✅ ' + n); } else { bad++; console.log('  ❌ ' + n + (i ? ' — ' + i : '')); } };

const код = html.slice(html.indexOf('const BM_DUMP_H'), html.indexOf('function renderJobsState(d){'));
const els = { 'bm-dump': { innerHTML: '' }, 'bm-mirror': { innerHTML: '' } };
const document = { getElementById: id => els[id] || null };
const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const render = new Function('document', 'esc', код + '; return renderBackupMirror;')(document, esc);

const NOW = Date.UTC(2026, 11, 12, 9, 0);
const sec = h => Math.round((NOW - h * 3600000) / 1000);
const iso = h => new Date(NOW - h * 3600000).toISOString();
const текст = id => els[id].innerHTML.replace(/<[^>]+>/g, '');
const run = b => { render(b, NOW); return [текст('bm-dump'), текст('bm-mirror'), els['bm-dump'].innerHTML, els['bm-mirror'].innerHTML]; };

let [d, m, dh, mh] = run({ dump: { ok: true, at: iso(5.7), numbers: { 'снят': sec(6) } }, copies: { ok: true },
  mirror: { ok: true, at: iso(1), numbers: { 'данные_на': sec(6), 'собрано_в': sec(1.5) } } });
check('backup: time · age ago · ok · spare copies ok', /^Backup \(S3\) \d\d\.\d\d \d\d:\d\d · 6 h ago · ok · spare copies ok$/.test(d), d);
check('backup green under 27 h', dh.includes('class="ok"'), dh);
check('mirror: data as of · old · rebuilt', /^Mirror \(laptop\) data as of \d\d\.\d\d \d\d:\d\d · 6 h old · rebuilt \d\d\.\d\d \d\d:\d\d$/.test(m), m);
check('mirror green under 48 h', mh.includes('#4f4'), mh);

[d, m, dh, mh] = run({ dump: { ok: true, numbers: { 'снят': sec(28) } }, copies: { ok: false },
  mirror: { at: iso(1), numbers: { 'данные_на': sec(60) } } });
check('backup red over 27 h', dh.includes('class="danger"') && d.includes('28 h ago'), d);
check('spare copies failed — orange word only', /spare copies <span style="color:#ffb74d">failed<\/span>/.test(dh), dh);
check('mirror orange 48–72 h', mh.includes('#ffb74d') && m.includes('60 h old'), m);

[d, m, dh, mh] = run({ dump: { ok: false, numbers: { 'снят': sec(2) } },
  mirror: { at: iso(30), numbers: { 'данные_на': sec(80) } } });
check('failed dump → red «failed»', dh.includes('class="danger"') && d.endsWith('failed'), d);
check('no copies beat → no copies part', !d.includes('spare copies'), d);
check('mirror red over 72 h', mh.includes('#f44') && m.includes('80 h old'), m);
check('laptop off when mirror beat older than 4 h', m.endsWith(' · laptop off'), m);

[d, m] = run({});
check('no beats → no data yet', d === 'Backup (S3) no data yet' && m === 'Mirror (laptop) no data yet', d + ' / ' + m);

check('block above Automatic tasks', html.indexOf('id="backup-mirror-card"') > 0 && html.indexOf('id="backup-mirror-card"') < html.indexOf('id="jobs-state-card"'));
check('rendered from /admin/jobs/state', /renderJobsState\(d\);\n\s*renderBackupMirror\(d&&d\.backup\);/.test(html));
check('font ≥ 12 px in the block', !/backup-mirror-card[\s\S]{0,600}font-size:(1[01]|[0-9])px/.test(html));
const инфо = (info.match(/'backup-mirror-card':\s*\n\s*'([^']*)' \+\s*\n\s*'([^']*)'/) || []);
check('ⓘ — approved text, ≤ 320 chars', инфо.length === 3 && (инфо[1] + инфо[2]) === 'Бэкап — копия базы в S3, раз в сутки в 03:00 UTC, без ноутбука. Зеркало — копия на ноутбуке из того же бэкапа; по ней работают проверки, чтобы не тратить базу. Норма зеркала — до 48 ч' && (инфо[1] + инфо[2]).length <= 320);
check('thresholds = AWS watcher', /BM_DUMP_H=27, BM_MIRROR_OK_H=48, BM_MIRROR_H=72, BM_LAPTOP_H=4/.test(html));

console.log(`\n${ok} ok, ${bad} failed`);
process.exit(bad ? 1 : 0);
