/**
 * Guard (15.12.2026, W51): no test or script of the site reads a Claude session temp folder. Such a folder disappears
 * with the session — admin_backup_mirror.test.js did it, failed with ENOENT and blocked every site commit.
 * Run: node tests/no_session_paths.test.js
 */
const fs = require('fs');
const path = require('path');
const root = path.join(__dirname, '..');
const ЗАПРЕТ = new RegExp(['/private/tmp/' + 'claude', 'claude-501/' + 's/', 'scr' + 'atchpad/'].join('|'));
const файлы = [];
for (const dir of ['tests', 'scripts']) {
  const d = path.join(root, dir);
  if (!fs.existsSync(d)) continue;
  for (const f of fs.readdirSync(d, { recursive: true })) {
    const p = path.join(d, String(f));
    if (fs.statSync(p).isFile() && /\.(js|mjs|cjs|py|sh)$/.test(p)) файлы.push(p);
  }
}
const плохие = файлы.filter(p => ЗАПРЕТ.test(fs.readFileSync(p, 'utf8')));
if (плохие.length) {
  console.log('  ❌ session temp path in: ' + плохие.map(p => path.relative(root, p)).join(', '));
  process.exit(1);
}
console.log(`  ✅ no session temp paths in ${файлы.length} files`);
