/**
 * Backup and mirror inside Automatic tasks (11.12.2026, W50): rows `turso-backup-actions` and `mirror-refresh` show the
 * freshness of their RESULT (when the dump was taken; data date of the mirror), not «the job reported». The separate
 * «Backup & mirror» card is gone (one entity — one place). Owner: «не вздумай сломать то, что мы уже сделали» — so the
 * panel is drawn by the OLD code and the NEW code on the same data and compared row by row: without `backup` data
 * everything is identical; with it only these two rows change. Run: node tests/admin_backup_mirror.test.js
 */
const fs = require('fs');
const path = require('path');
const html = fs.readFileSync(path.join(__dirname, '..', 'admin.html'), 'utf8');
const info = fs.readFileSync(path.join(__dirname, '..', 'admin-info.js'), 'utf8');
// The reference is admin.html BEFORE the change (commit 3e3438b, parent of 3dbe2fb), taken from git history — never
// from a session temp folder (15.12: that folder was gone, the test failed and blocked every site commit).
const BEFORE_SRC = process.env.ADMIN_BEFORE ? fs.readFileSync(process.env.ADMIN_BEFORE, 'utf8')
  : require('child_process').execFileSync('git', ['show', '3e3438b:admin.html'], { cwd: path.join(__dirname, '..'), encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
let ok = 0, bad = 0;
const check = (n, c, i) => { if (c) { ok++; console.log('  ✅ ' + n); } else { bad++; console.log('  ❌ ' + n + (i ? ' — ' + i : '')); } };

// 23.12 (the page moved to Maria's look): the old code drew literal colours, the new one her variables, and a fixed colour
// is a class now. Both outputs go through the same fixed table below, so only the LOOK is equated — every word, mark,
// order and which colour role a row gets are still compared exactly. A colour missing from the table stays as it is and
// makes the comparison fail (never a silent pass).
const ЕЁ_ЦВЕТ = { '#4f4': 'accent', '#5cd98a': 'accent', '#aab': 'text-secondary', '#f44': 'destructive', '#ff8a80': 'destructive',
                  '#ffb74d': 'gold-dark', '#ffcc66': 'gold-dark' };
const вид = s => s.replace(/#[0-9a-fA-F]{3,6}\b/g, c => ЕЁ_ЦВЕТ[c.toLowerCase()] ? 'var(--c-' + ЕЁ_ЦВЕТ[c.toLowerCase()] + ')' : c)
  .replace(/class="u-c-([\w-]+)"/g, 'style="color:var(--c-$1)"')
  .replace(/ data-nobusy/g, '');   // 24.12: a fold row is exempt from the double-press guard — a marker, not content
function панель(исходник) {
  const код = исходник.slice(исходник.indexOf('function _tursoAgo('), исходник.indexOf('\n', исходник.indexOf('function _tursoAgo(')))
    + '\n' + исходник.slice(исходник.indexOf('const BM_DUMP_H'), исходник.indexOf('function renderJobsStateOld('));
  return (d) => {
    const els = { 'jobs-state-summary': { innerHTML: '' }, 'jobs-state-list': { innerHTML: '' }, 'jobs-state-updated': { textContent: '', style: {} } };
    const document = { getElementById: id => els[id] || null };
    const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
    new Function('document', 'esc', 'Date', код + '; renderJobsPanel(arguments[3]);')(document, esc, FixedDate, d);
    return { sum: вид(els['jobs-state-summary'].innerHTML), rows: вид(els['jobs-state-list'].innerHTML).split('<div class="rt-row" ') };
  };
}
const NOW = Date.UTC(2026, 11, 12, 9, 0);
class FixedDate extends Date { constructor(...a) { a.length ? super(...a) : super(NOW); } static now() { return NOW; } }
const iso = h => new Date(NOW - h * 3600000).toISOString();
const sec = h => Math.round((NOW - h * 3600000) / 1000);
const jobs = [
  { name: 'turso-backup-actions', label: 'nightly catalog DB copy to S3 + spares', at: iso(5), ok: true, numbers: {}, rank: 1 },
  { name: 'mirror-refresh', label: 'prod mirror on the laptop', at: iso(1), ok: true, numbers: {}, rank: 1 },
  { name: 'turso-rotation', label: 'Turso rotation', at: iso(3), ok: true, numbers: {}, rank: 0 },
  { name: 'aws-free-tier-guard', label: 'AWS guard', trouble: 'silent', hours_ago: 40, due_hours: 30, at: iso(40), numbers: {}, rank: 2 },
  { name: 'ssk-on-mount', label: 'SSK copy', trouble: 'offline', hours_ago: 10, numbers: {}, rank: 3 },
  { name: 'old-job', label: 'off job', off: '2026-11-01', numbers: {}, rank: 4 },
];
const старая = панель(BEFORE_SRC), новая = панель(html);

const без = { jobs, updated_at: iso(2) };
const s0 = старая(без), n0 = новая(без);
check('without backup data: summary identical', s0.sum === n0.sum);
check('without backup data: every row identical', JSON.stringify(s0.rows) === JSON.stringify(n0.rows));

const backup = { dump: { ok: true, at: iso(5.7), numbers: { 'снят': sec(6) } }, copies: { ok: true },
                 mirror: { ok: true, at: iso(0.5), numbers: { 'данные_на': sec(6), 'собрано_в': sec(1.5) } } };
const n1 = новая({ jobs, updated_at: iso(2), backup });
const разные = n1.rows.map((r, i) => r === s0.rows[i] ? null : i).filter(i => i !== null);
const имена = разные.map(i => (n1.rows[i].match(/rt-name">[^ ]+ ([^<]+)</) || [])[1]);
check('with backup data: only the two rows differ', JSON.stringify(имена.sort()) === JSON.stringify(['mirror-refresh', 'turso-backup-actions']), имена.join(','));
const ряд = имя => n1.rows.find(r => r.includes('rt-name">') && r.includes(' ' + имя + '</div>')) || '';
const текст = r => r.replace(/<[^>]+>/g, '|');
check('backup row: last = dump age (short, like other rows)', /rt-status[^>]*>6 h ago</.test(ряд('turso-backup-actions')), ряд('turso-backup-actions'));
check('backup row: detail = dump time · spare copies ok', /\d\d\.\d\d \d\d:\d\d · spare copies ok/.test(ряд('turso-backup-actions')));
check('mirror row: last = data age', /rt-status[^>]*>6 h old</.test(ряд('mirror-refresh')), ряд('mirror-refresh'));
check('mirror row: detail = data as of · rebuilt', /data as of \d\d\.\d\d \d\d:\d\d · rebuilt \d\d\.\d\d \d\d:\d\d/.test(ряд('mirror-refresh')));
check('summary unchanged with backup data', n1.sum === s0.sum, n1.sum);

const red = новая({ jobs, updated_at: iso(2), backup: { dump: { ok: true, numbers: { 'снят': sec(30) } }, copies: { ok: false },
  mirror: { at: iso(1), numbers: { 'данные_на': sec(60) } } } });
const рядR = имя => red.rows.find(r => r.includes(' ' + имя + '</div>')) || '';
check('dump older than 27 h → 🔴', рядR('turso-backup-actions').includes('🔴'));
check('mirror 48–72 h → 🟡', рядR('mirror-refresh').includes('🟡'));
const off = новая({ jobs, updated_at: iso(2), backup: { mirror: { at: iso(6), numbers: { 'данные_на': sec(80) } } } });
check('laptop off → mirror row stays as before', (off.rows.find(r => r.includes(' mirror-refresh</div>')) || '') === (s0.rows.find(r => r.includes(' mirror-refresh</div>')) || ''));

check('separate card removed', !html.includes('backup-mirror-card') && !info.includes('backup-mirror-card') && !html.includes('renderBackupMirror'));
check('thresholds = AWS watcher', /BM_DUMP_H=27, BM_MIRROR_OK_H=48, BM_MIRROR_H=72, BM_LAPTOP_H=4/.test(html));
console.log(`\n${ok} ok, ${bad} failed`);
process.exit(bad ? 1 : 0);
