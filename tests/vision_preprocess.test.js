/**
 * Guard: the site prepares a photo for Vision bit-identically to the app (contract 78, 16.12.2026, W51).
 *
 * Why. vision-web.js runs the app's Vision pack in the browser. The model is calibrated on exactly the app's preparation
 * (Dart package:image cubic resize to 518, centre crop, ImageNet mean/std, CHW); a different resize gives different
 * Vision answers with no other red test. The reference is the app's own: plantapp
 * test/fixtures/vision_preprocess/reference.json, copied byte-for-byte to tests/fixtures/vision_preprocess.json (the app
 * test checks the copy). Its tensor sha256 values are produced by the app code; its preprocess = the app pack manifest.
 *
 * Run: node tests/vision_preprocess.test.js
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const root = path.join(__dirname, '..');

require(path.join(root, 'vision-web.js'));
const V = globalThis.VisionWeb;
const fx = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures', 'vision_preprocess.json'), 'utf8'));

let bad = 0;
const fail = m => { console.log('  ❌ ' + m); bad++; };

function sha(rgb, w, h, prep) {
  const t = prep(rgb, w, h);
  return crypto.createHash('sha256').update(Buffer.from(t.buffer, t.byteOffset, t.byteLength)).digest('hex');
}

for (const m of fx.images) {
  const rgb = new Uint8Array(Buffer.from(m.rgb_b64, 'base64'));
  const got = sha(rgb, m.w, m.h, V.preprocess);
  if (got !== m.tensor_sha256) fail(`${m.name}: tensor differs from the app (vision-web.js preprocess changed?)`);
}

const p = fx.preprocess;
if (p.resize !== V.K || p.crop !== V.K || p.interpolation !== 'bicubic' || p.crop_mode !== 'center')
  fail(`size/interpolation differ from the pack manifest: ${JSON.stringify(p)} vs K=${V.K}`);
if (JSON.stringify(p.mean) !== JSON.stringify(V.MEAN) || JSON.stringify(p.std) !== JSON.stringify(V.STD))
  fail('mean/std differ from the pack manifest');

// top-5: max over the prototypes of each plant_id, best first.
const t = V.top5([0.1, 0.9, 0.5, 0.95, 0.2, 0.3, 0.4], ['a', 'b', 'a', 'c', 'd', 'e', 'f'], { c: 'C c' });
if (t.map(x => x.plant_id).join() !== 'c,b,a,f,e' || t[0].scientific !== 'C c' || t[2].score !== 0.5)
  fail('top5 is not max-per-plant, best first: ' + JSON.stringify(t));

// The detector itself: a bilinear resize must not pass for the app's cubic one.
function bilinear(rgb, w, h) {
  const K = V.K; let rw, rh;
  if (w <= h) { rw = K; rh = Math.round(h * K / w); } else { rh = K; rw = Math.round(w * K / h); }
  const r = new Uint8Array(rw * rh * 3);
  for (let y = 0; y < rh; y++) for (let x = 0; x < rw; x++) for (let c = 0; c < 3; c++)
    r[(y * rw + x) * 3 + c] = rgb[(Math.min(h - 1, Math.floor(y * h / rh)) * w + Math.min(w - 1, Math.floor(x * w / rw))) * 3 + c];
  return V.preprocess(r, rw, rh);
}
const m0 = fx.images[0];
if (sha(new Uint8Array(Buffer.from(m0.rgb_b64, 'base64')), m0.w, m0.h, bilinear) === m0.tensor_sha256)
  fail('detector blind: another resize gives the same tensor');

if (bad) process.exit(1);
console.log(`  ✅ Vision preprocessing = the app's (${fx.images.length} reference images, pack manifest constants)`);
