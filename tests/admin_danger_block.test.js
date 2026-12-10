/**
 * Danger Zone (10.12.2026): texts match reality — both actions reversible (Restore), certificate deactivated not revoked,
 * Archive hides the device for everyone including its owner; buttons disabled until a device is selected.
 * Run: node tests/admin_danger_block.test.js
 */
const fs = require('fs');
const path = require('path');
const html = fs.readFileSync(path.join(__dirname, '..', 'admin.html'), 'utf8');
const { ТЕКСТЫ } = require('../admin-info.js');
let ok = 0, bad = 0;
const check = (n, c, i) => { if (c) { ok++; console.log('  ✅ ' + n); } else { bad++; console.log('  ❌ ' + n + (i ? ' — ' + i : '')); } };
const i = ТЕКСТЫ['danger-card'];
const блок = html.slice(html.indexOf('<!-- Danger Zone -->'), html.indexOf('<!-- Danger Zone -->') + 2500);
const archive = html.slice(html.indexOf('async function archiveDevice('), html.indexOf('async function deleteDevice('));
const del = html.slice(html.indexOf('async function deleteDevice('), html.indexOf('async function deleteDevice(') + 2500);
check('ⓘ: оба обратимы, не «необратимые», не «отозвать»', /оба обратимы/.test(i) && !/Необратим/i.test(i) && !/отозвать/.test(i));
check('ⓘ: архив скрывает и у владельца; Restore у обоих', /включая его владельца/.test(i) && /Restore в Archived Devices/.test(i) && /Restore в Deleted Devices/.test(i));
check('подпись: владелец и Restore', /including its owner\. Keeps working\. Restore in Archived Devices/.test(блок) && /Record and history kept\. Restore in Deleted Devices/.test(блок));
check('окно Archive называет владельца', /hidden from Fleet for everyone, including its owner/.test(archive));
check('окно Delete: запись сохраняется, Restore', /Record and history are kept\. Restore in Deleted Devices/.test(del));
check('кнопки неактивны до выбора', /id="btn-archive" disabled/.test(блок) && /id="btn-delete" disabled/.test(блок));
console.log('\n' + (bad ? '❌ ' + bad + ' не прошло, ' : '') + ok + ' прошло');
process.exit(bad ? 1 : 0);
