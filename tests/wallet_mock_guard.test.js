/**
 * Кошелёк админки = макет, одобренный владельцем 04.12.2026. Сам сторож — в закрытом репо plantapp-cloud
 * (`tests/test_wallet_mock_match.py`: в макете суммы счетов и имена плательщиков, этот репо публичный). Здесь —
 * запуск при каждом коммите сайта: правка admin.html, уводящая кошелёк от макета, не проходит.
 * Нет соседнего репо — пропуск с пометкой. Запуск: node tests/wallet_mock_guard.test.js
 */
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const облако = path.join(__dirname, '..', '..', 'plantapp-cloud');
const сторож = path.join(облако, 'tests', 'test_wallet_mock_match.py');
if (!fs.existsSync(сторож)) { console.log('  ⏭  plantapp-cloud is not next to this repo — wallet mock guard skipped'); process.exit(0); }
const р = spawnSync('python3', ['-m', 'pytest', '-q', сторож, '-p', 'no:cacheprovider'],
  { cwd: облако, encoding: 'utf8', env: Object.assign({}, process.env, { JWT_SECRET: process.env.JWT_SECRET || 'x' }) });
const хвост = (р.stdout || '').trim().split('\n').slice(-1)[0];
if (р.status !== 0) { console.log((р.stdout || '').slice(-3000) + (р.stderr || '').slice(-1000)); console.log('❌ wallet ≠ mock: ' + хвост); process.exit(1); }
console.log('  ✅ wallet = mock: ' + хвост);
