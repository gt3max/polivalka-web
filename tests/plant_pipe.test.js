/**
 * Guard: the device site shows only what the app Library gives (contracts 8, 78, 80 — plantapp/documentation/
 * PlantApp_Description.md §2.1). 15.12.2026, W51.
 *
 * Why. Plant data flows ONE way: Library (catalog) → device site. No invented care values («no data — no display»),
 * no board thresholds pushed from a plant (they are the board's own settings until stage 2), the identify request
 * carries the person's login. Today the pages still hold such values — they are frozen below and the list only shrinks:
 * a new one is red, a removed one must be crossed out (also red until then). Fable review:
 * plantapp/documentation/Fable/2026-12-15_device_pipe_leaks_review.md.
 *
 * Run: node tests/plant_pipe.test.js
 */
const fs = require('fs');
const path = require('path');
const root = path.join(__dirname, '..');

//: What each page must not hold. home.html Plant row belongs to the device terminal (step 1.7), admin.html — to us.
const TOKENS = {
  'identify.html': ["'Standard'", "'standard'", '|| 35', '|| 55', 'Every 7-10 days', '18-24°C', '40-60%', "'Unknown'",
                    'Bright indirect light', 'PlantNet.org', 'sensor_preset_set', 'sensor_set',
                    // step 1.4a: no outside photos, no outside «verified» stamps
                    'wikipedia.org', 'Verified by Google', 'serpapi'],
  'home.html': ['35-55%', 'Every 7-10 days', '18-24°C', '40-60%'],
  'admin.html': ["plant.preset || 'Standard'", "plant.scientific || 'Unknown'"],
};

//: Known, 15.12.2026. Only shrinks.
const FROZEN = {
  //: 16.12 (step 1.4a): the identify result and the card hold none; what is left is the current plant block (1.6),
  //: the device binding (1.5) and the My Plants photo fallback (1.6).
  'identify.html': {"'Standard'": 2, "'standard'": 1, '|| 35': 3, '|| 55': 3,
                    'sensor_preset_set': 1, 'sensor_set': 1, 'wikipedia.org': 1},
  'home.html': {'35-55%': 1, 'Every 7-10 days': 2, '18-24°C': 1, '40-60%': 1},
  'admin.html': {"plant.preset || 'Standard'": 1, "plant.scientific || 'Unknown'": 1},
};

function count(text, file) {
  const found = {};
  for (const t of TOKENS[file]) {
    const n = text.split(t).length - 1;
    if (n) found[t] = n;
  }
  if (file === 'identify.html') {
    // The request to /plants/identify must send the login: getAuthHeaders inside the same fetch(...) call.
    // API.fetchGlobal adds it itself; a bare fetch(...) must carry it explicitly.
    const calls = text.match(/\bfetch\([^;]*?\/plants\/identify[`'"][\s\S]*?\}\s*\)/g) || [];
    const bare = calls.filter(c => !c.includes('getAuthHeaders')).length;
    if (bare) found['identify without login token'] = bare;
    // Step 1.4a: who the plant is comes from the Library card, read at view time; its photo only from our cloud.
    if (!/fetch\(`\$\{CONFIG\.apiUrl\}\/plants\/db\/\$\{/.test(text)) found['card not read from /plants/db'] = 1;
    if (!text.includes('ourCloudPhoto(card.image_url)')) found['card photo not filtered to our cloud'] = 1;
    if (!text.includes("flagToxic(care && care.toxic_to_humans)")) found['toxicity not from the card'] = 1;
  }
  return found;
}

let bad = 0;
function check(file, found, frozen) {
  for (const k of new Set([...Object.keys(found), ...Object.keys(frozen)])) {
    const now = found[k] || 0, was = frozen[k] || 0;
    if (now > was) { console.log(`  ❌ ${file}: «${k}» ×${now} (frozen ×${was}) — new invented value or leak`); bad++; }
    if (now < was) { console.log(`  ❌ ${file}: «${k}» ×${now} (frozen ×${was}) — fixed: cross it out of FROZEN`); bad++; }
  }
}

for (const file of Object.keys(TOKENS)) {
  check(file, count(fs.readFileSync(path.join(root, file), 'utf8'), file), FROZEN[file]);
}

// The detector itself: a sample with every kind fires, a clean sample stays quiet.
const dirty = "x || 35 'Standard' fetch(`${a}/plants/identify`, { method: 'POST', headers: {} })";
const d = count(dirty, 'identify.html');
if (!d['|| 35'] || !d["'Standard'"] || !d['identify without login token'] || !d['card not read from /plants/db']
    || !d['card photo not filtered to our cloud']) { console.log('  ❌ detector blind'); bad++; }
const clean = count("fetch(`${a}/plants/identify`, { method: 'POST', headers: API.getAuthHeaders() }) "
                  + "API.fetchGlobal('/plants/identify', { method: 'POST', body: x }) "
                  + "fetch(`${CONFIG.apiUrl}/plants/db/${id}`) ourCloudPhoto(card.image_url) "
                  + "flagToxic(care && care.toxic_to_humans)", 'identify.html');
if (Object.keys(clean).length) { console.log('  ❌ detector fires on clean code: ' + JSON.stringify(clean)); bad++; }

if (bad) process.exit(1);
console.log('  ✅ device plant pipe: no new invented values; frozen debts unchanged');
