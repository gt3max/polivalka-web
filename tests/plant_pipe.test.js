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
 * 16.12.2026 (step 1.4e): the Plant tab shows the app's own card (built from the app's code, Pages of
 * gt3max/plantapp-web-card); the site's own card blocks are gone and may not come back.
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
  //: 16.12 (step 1.4a): the identify result and the card hold none. 29.12 (step 1.5): the binding sends only the
  //: card's pair (one sensor_set, guarded below), no preset, no 35/55. 29.12 (step 1.6): no outside photo fallback.
  'identify.html': {'sensor_set': 1},
  'home.html': {'35-55%': 1, 'Every 7-10 days': 2, '18-24°C': 1, '40-60%': 1},
  'admin.html': {"plant.preset || 'Standard'": 1, "plant.scientific || 'Unknown'": 1},
};

//: The app side of the card (step 1.4e): where it is published and the words of the handshake — read from the app repo
//: next door, so a change on either side is red here.
const APP = path.join(root, '..', 'plantapp');
const appText = f => fs.readFileSync(path.join(APP, f), 'utf8');
const APP_CARD_URL = (appText('scripts/web_card.py').match(/^PAGES = '([^']+)'/m) || [])[1] + '/';
const APP_WORDS = ['plantapp-card-ready', 'plantapp-card'];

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
    // Step 1.5: the one sensor_set goes only when the card has both numbers (cardPair → pair)
    if (/command: 'sensor_set'/.test(text) && !/if \(pair\) \{\s*await API\.post\('\/command', \{\s*command: 'sensor_set'/.test(text))
      found['sensor_set outside the card-pair check'] = 1;
    if (!text.includes('ourCloudPhoto(card.image_url)')) found['card photo not filtered to our cloud'] = 1;
    // Step 1.6: Current Plant takes its range from the Library card by reference, never from the saved copy; the
    // board's thresholds are read from the board.
    if (/cardPair\(plant\)|plant\.(start_pct|stop_pct)/.test(text) || !/rangeLine\(card\.care\)/.test(text))
      found['current plant range not from the card'] = 1;
    if (!/cardPair\(await API\.get\('\/sensor\/preset'\)\)/.test(text)) found['board thresholds not read from the board'] = 1;
    // Step 1.4e: the card IS the app's card (PlantCardFull built for the web) — the site keeps no blocks of its own,
    // and the Library card goes only to that frame.
    const own = (text.match(/id="(safety-section|info-section|propagation-section|care-tips|care-watering|care-light)"|function (showCareRows|showInfoRows|showSafety|setCareRow)\b/g) || []).length;
    if (own) found['site card blocks of its own'] = own;
    if (!text.includes(`const APP_CARD_URL = '${APP_CARD_URL}'`) || !/^\s+showAppCard\(card\);/m.test(text)) found['app card not embedded'] = 1;
    const wide = (text.match(/postMessage\([^;]*,\s*['"]\*['"]\s*\)/g) || []).length;
    if (wide) found['card sent to any origin'] = wide;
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
            + "function showCareRows(care) {} <div id=\"info-section\"> frame.contentWindow.postMessage(msg, '*') "
            + "localStorage.setItem('card', JSON.stringify(card)) const curPair = cardPair(plant);";
const d = count(dirty, 'identify.html');
if (!d['|| 35'] || !d["'Standard'"] || !d['identify without login token'] || !d['card not read from /plants/db']
    || !d['card photo not filtered to our cloud'] || d['site card blocks of its own'] !== 2
    || !d['app card not embedded'] || !d['card sent to any origin']
    || !d['card copy kept in the browser'] || !d['current plant range not from the card']
    || !d['board thresholds not read from the board']) { console.log('  ❌ detector blind'); bad++; }
const clean = count("fetch(`${a}/plants/identify`, { method: 'POST', headers: API.getAuthHeaders() }) "
                  + "API.fetchGlobal('/plants/identify', { method: 'POST', body: x }) "
                  + "fetch(`${CONFIG.apiUrl}/plants/db/${id}`) ourCloudPhoto(card.image_url) "
                  + `const APP_CARD_URL = '${APP_CARD_URL}';\n  showAppCard(card); `
                  + "frame.contentWindow.postMessage(JSON.stringify(m), APP_CARD_ORIGIN) "
                  + "lines.range = rangeLine(card.care); return cardPair(await API.get('/sensor/preset'));", 'identify.html');
if (Object.keys(clean).length) { console.log('  ❌ detector fires on clean code: ' + JSON.stringify(clean)); bad++; }

// Step 1.4e: both sides speak the same words — the site and lib/web/plant_card_web.dart + plant_card_message.dart.
const siteText = fs.readFileSync(path.join(root, 'identify.html'), 'utf8');
function handshakeCheck(site, appSide) {
  const p = [];
  for (const w of APP_WORDS) {
    if (!site.includes(`'${w}'`)) p.push(`site does not speak «${w}»`);
    if (!appSide.includes(`'${w}'`) && !appSide.includes(`"${w}"`)) p.push(`app card does not speak «${w}»`);
  }
  if (!/^https:\/\/[\w.-]+\/[\w-]+\/$/.test(APP_CARD_URL)) p.push(`app card URL not found in web_card.py: ${APP_CARD_URL}`);
  return p;
}
const appSide = appText('lib/web/plant_card_web.dart') + appText('lib/web/plant_card_message.dart');
for (const p of handshakeCheck(siteText, appSide)) { console.log('  ❌ app card handshake: ' + p); bad++; }
if (!handshakeCheck(siteText.split("'plantapp-card-ready'").join("'card-ready'"), appSide).length
    || !handshakeCheck(siteText, appSide.split('plantapp-card').join('plant-card')).length) {
  console.log('  ❌ handshake detector blind'); bad++;
}

// 16.12: the frame takes up to a minute on a slow network — the page's spinner shows while it loads and goes when the
// frame says it listens (otherwise the owner sees an empty box under the plant name).
function loadingCheck(site) {
  const p = [];
  if (!/<div id="app-card-loading" class="spinner"/.test(site)) p.push('no spinner in the card frame');
  const show = (site.match(/function showAppCard\(card\) \{[\s\S]*?\n\}/) || [''])[0];
  if (!/appCardLoading\(true\);\s*frame\.src = APP_CARD_URL/.test(show)) p.push('spinner not shown while the frame loads');
  if (!/'plantapp-card-ready'\) \{[^}]*appCardLoading\(false\)/.test(site)) p.push('spinner not hidden when the frame is ready');
  return p;
}
for (const p of loadingCheck(siteText)) { console.log('  ❌ app card loading: ' + p); bad++; }
if (!loadingCheck(siteText.replace('id="app-card-loading" class="spinner"', 'id="app-card-loading"')).length
    || !loadingCheck(siteText.replace('appCardLoading(true); frame.src', 'frame.src')).length
    || !loadingCheck(siteText.replace('appCardReady = true; appCardLoading(false);', 'appCardReady = true;')).length) {
  console.log('  ❌ loading detector blind'); bad++;
}

if (bad) process.exit(1);
console.log('  ✅ device plant pipe: no new invented values; frozen debts unchanged');
