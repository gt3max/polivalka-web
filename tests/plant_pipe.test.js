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
    // Step 1.4b: a care row gets the card's value or nothing — any literal text is an invented value
    const literal = (text.match(/setCareRow\('[\w-]+',\s*['"`][^'"`]+['"`]/g) || []).length;
    if (literal) found['care row with a fixed value'] = literal;
    // Step 1.4c: no copy of the card on the site — a card edit is seen at the next opening. No browser storage writes.
    const stored = (text.match(/\.setItem\(|sessionStorage|indexedDB|caches\.open|document\.cookie\s*=/g) || []).length;
    if (stored) found['card copy kept in the browser'] = stored;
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
const dirty = "x || 35 'Standard' fetch(`${a}/plants/identify`, { method: 'POST', headers: {} }) "
            + "setCareRow('care-moisture', '35-55%') localStorage.setItem('card', JSON.stringify(card))";
const d = count(dirty, 'identify.html');
if (!d['|| 35'] || !d["'Standard'"] || !d['identify without login token'] || !d['card not read from /plants/db']
    || !d['card photo not filtered to our cloud'] || !d['care row with a fixed value']
    || !d['card copy kept in the browser']) { console.log('  ❌ detector blind'); bad++; }
const clean = count("fetch(`${a}/plants/identify`, { method: 'POST', headers: API.getAuthHeaders() }) "
                  + "API.fetchGlobal('/plants/identify', { method: 'POST', body: x }) "
                  + "fetch(`${CONFIG.apiUrl}/plants/db/${id}`) ourCloudPhoto(card.image_url) "
                  + "flagToxic(care && care.toxic_to_humans) setCareRow('care-moisture', '') "
                  + "setCareRow('care-light', careText(care, 'light'))", 'identify.html');
if (Object.keys(clean).length) { console.log('  ❌ detector fires on clean code: ' + JSON.stringify(clean)); bad++; }

// Step 1.4b: care on the card — the app's own fields (plant_detail_screen.dart _dbCareStr, plant_card_values.dart
// idealTempRange, watering.dart waterDemandScale), read from the app repo next door, as the Vision pack guard does.
// A field renamed on either side is red.
const APP = path.join(root, '..', 'plantapp', 'lib');
const appFile = f => fs.readFileSync(path.join(APP, f), 'utf8');
function careFieldsCheck(site, detail, values, watering) {
  const out = [];
  const map = {};
  const fm = (detail.match(/String _dbCareStr\(String key\) \{[\s\S]*?const fieldMap = \{([\s\S]*?)\};/) || [])[1] || '';
  for (const m of fm.matchAll(/'(\w+)':\s*'(\w+)'/g)) map[m[1]] = m[2];
  const temp = (values.match(/idealTempRange[\s\S]*?care\['(\w+)'\][\s\S]*?care\['(\w+)'\]/) || []).slice(1);
  const want = { light: map.light, humidity: map.humidity, watering_demand: map.watering_demand, soil: map.soil,
                 temp_low: temp[0], temp_high: temp[1] };
  const siteMap = {};
  const sm = (site.match(/const APP_CARE_FIELDS = \{([\s\S]*?)\};/) || [])[1] || '';
  for (const m of sm.matchAll(/(\w+):\s*'(\w+)'/g)) siteMap[m[1]] = m[2];
  for (const [k, v] of Object.entries(want)) {
    if (!v) out.push(`app field for «${k}» not found in the app code`);
    else if (siteMap[k] !== v) out.push(`«${k}»: site reads «${siteMap[k]}», the app reads «${v}»`);
  }
  const scale = [...((watering.match(/const waterDemandScale = <String, int>\{([\s\S]*?)\};/) || [])[1] || '')
    .matchAll(/'([^']+)':/g)].map(m => m[1]).sort().join('|');
  const siteScale = [...((site.match(/const WATER_DEMAND_SCALE = \[([^\]]*)\]/) || [])[1] || '').matchAll(/'([^']+)'/g)]
    .map(m => m[1]).sort().join('|');
  if (!scale || scale !== siteScale) out.push(`water demand scale: site «${siteScale}», app «${scale}»`);
  // Plant Info / Propagation: every card field the site reads there is one the app's card reads
  const info = {};
  const im = (site.match(/const APP_INFO_FIELDS = \{([\s\S]*?)\};/) || [])[1] || '';
  for (const m of im.matchAll(/(\w+):\s*'(\w+)'/g)) info[m[1]] = m[2];
  if (Object.keys(info).length < 9) out.push('APP_INFO_FIELDS not found or shrunk');
  const appText = detail + values;
  for (const [k, f] of Object.entries(info)) {
    if (!new RegExp(`(_dbStr|_dbList|_dbInt)\\('${f}'\\)|care\\['${f}'\\]`).test(appText)) {
      out.push(`«${k}»: site reads «${f}», the app's card does not`);
    }
  }
  // nothing about the plant from the identifier's answer: only its name, score and the catalog id/cover
  const fromIdentifier = (site.match(/result\.(details|toxicity|care\.(light|watering|temperature|humidity|tips))\b|enrichment\.(?!turso\b)\w+/g) || []);
  const feeds = (site.match(/\bshow(InfoRows|CareRows|Safety)\((?!\{\}\)|card\.care \|\| \{\}\)|care\))[^)]*\)/g) || []);
  if (feeds.length) out.push(`card blocks fed with something other than the card: ${feeds.join(', ')}`);
  if (fromIdentifier.length) out.push(`card data taken from the identifier answer: ${[...new Set(fromIdentifier)].join(', ')}`);
  return out;
}
const detailDart = appFile('screens/plant_detail_screen.dart');
const valuesDart = appFile('utils/plant_card_values.dart');
const wateringDart = appFile('utils/watering.dart');
const siteText = fs.readFileSync(path.join(root, 'identify.html'), 'utf8');
for (const p of careFieldsCheck(siteText, detailDart, valuesDart, wateringDart)) { console.log('  ❌ identify.html care: ' + p); bad++; }
// detector: a renamed field on the site is caught
if (!careFieldsCheck(siteText.replace("light: 'light_preferred'", "light: 'light'"), detailDart, valuesDart, wateringDart).length
    || !careFieldsCheck(siteText.replace("pruning: 'pruning_info'", "pruning: 'pruning_month'"), detailDart, valuesDart, wateringDart).length
    || !careFieldsCheck(siteText + ' x = result.details.cycle; y = enrichment.growth_rate;', detailDart, valuesDart, wateringDart).length
    || !careFieldsCheck(siteText + ' showInfoRows(result.enrichment || {});', detailDart, valuesDart, wateringDart).length) {
  console.log('  ❌ care detector blind'); bad++;
}

if (bad) process.exit(1);
console.log('  ✅ device plant pipe: no new invented values; frozen debts unchanged');
