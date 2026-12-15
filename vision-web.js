/**
 * Vision in the browser — the same voice the app computes on the phone (contract 78, 16.12.2026, W51).
 *
 * Why. The identifier is the server cascade plus the Vision voice. In the app the phone runs the Vision pack and sends
 * its top-5 as `on_device_predictions` with `vision_pack_version`; the site sent only the photo, so a device owner got
 * the identifier without one of its strongest voices. Here the browser runs the very same pack with the very same
 * preparation of the photo and sends the same fields. The server is unchanged.
 *
 * Sources of truth, nothing invented:
 *  - the pack: GitHub Pages of plantapp-vision-packs (the newest release, the one the app carries); files checked
 *    against the sha256 of its manifest, kept in the browser cache by version;
 *  - the preparation: a verbatim port of the app's visionPreprocess (Dart package:image 4.8.0: cubic resize of the
 *    short side to 518, centre crop, ImageNet mean/std, CHW float32). Guard: tests/vision_preprocess.test.js against
 *    the shared reference of the app (plantapp test/fixtures/vision_preprocess/reference.json, bit-identical tensor);
 *  - the engine: onnxruntime-web, pinned version, every file checked by its sha384 (SRI).
 * Any failure (old browser, no memory, no network) → null: identification goes on without the Vision voice, as before.
 * Browser check 16.12: plantapp documentation/PlantApp_Vision_Usage.md «Vision в браузере».
 */
(function (root) {
  'use strict';

  const PACK_URL = 'https://gt3max.github.io/plantapp-vision-packs/';
  const ORT_URL = 'https://cdn.jsdelivr.net/npm/onnxruntime-web@1.31.1/dist/';
  const ORT_FILES = {
    js: ['ort.webgpu.min.js', 'sha384-vdDj+w5K0qlH8UgWJk1y/VQKvheIizpzLGonwCzeCc+ch0GiyjYbnJQvPvRKkbxn'],
    mjs: ['ort-wasm-simd-threaded.asyncify.mjs', 'sha384-MZXSqYGZtrCJ8cYZ26C4RYRYYoYtDVV2GnAEL1cLiD+oOr3MrUSe3Hur4S7NidC1'],
    wasm: ['ort-wasm-simd-threaded.asyncify.wasm', 'sha384-Da9/alSN2rEHI5XIgPPOp70/HfJ82/URSSpUwy1h4UmGMPkJtb6PoMwvcBHy5h8P'],
  };

  // ---- preparation of the photo: verbatim port of the app (do not "improve": the model is calibrated on it) ----
  const K = 518, MEAN = [0.485, 0.456, 0.406], STD = [0.229, 0.224, 0.225];

  function cubic(d, ipp, icp, inp, iap) {
    return icp + 0.5 * (d * (-ipp + inp) + d * d * (2 * ipp - 5 * icp + 4 * inp - iap)
      + d * d * d * (-ipp + 3 * icp - 3 * inp + iap));
  }
  function clamp255(v) { v = Math.trunc(v); return v < 0 ? 0 : v > 255 ? 255 : v; }

  // package:image copyResize(interpolation: cubic) → getPixelCubic; out-of-range pixel = 0, as getPixelSafe does.
  function resizeCubic(rgb, w, h, rw, rh) {
    const out = new Uint8Array(rw * rh * 3);
    const dx = w / rw, dy = h / rh;
    const px = (x, y, c) => (x < 0 || x >= w || y < 0 || y >= h) ? 0 : rgb[(y * w + x) * 3 + c];
    for (let oy = 0; oy < rh; oy++) {
      const fy = oy * dy;
      const y = Math.trunc(fy) - (fy >= 0 ? 0 : 1), py = y - 1, ny = y + 1, ay = y + 2, ddy = fy - y;
      for (let ox = 0; ox < rw; ox++) {
        const fx = ox * dx;
        const x = Math.trunc(fx) - (fx >= 0 ? 0 : 1), pX = x - 1, nx = x + 1, ax = x + 2, ddx = fx - x;
        for (let c = 0; c < 3; c++) {
          const icc = px(x, y, c);
          const ipp = pX < 0 || py < 0 ? icc : px(pX, py, c);
          const icp = pX < 0 ? icc : px(x, py, c);
          const inp = py < 0 || nx >= w ? icc : px(nx, py, c);
          const iap = ax >= w || py < 0 ? icc : px(ax, py, c);
          const ip = cubic(ddx, ipp, icp, inp, iap);
          const ipc = pX < 0 ? icc : px(pX, y, c);
          const inc = nx >= w ? icc : px(nx, y, c);
          const iac = ax >= w ? icc : px(ax, y, c);
          const ic = cubic(ddx, ipc, icc, inc, iac);
          const ipn = pX < 0 || ny >= h ? icc : px(pX, ny, c);
          const icn = ny >= h ? icc : px(x, ny, c);
          const inn = nx >= w || ny >= h ? icc : px(nx, ny, c);
          const ian = ax >= w || ny >= h ? icc : px(ax, ny, c);
          const iN = cubic(ddx, ipn, icn, inn, ian);
          const ipa = pX < 0 || ay >= h ? icc : px(pX, ay, c);
          const ica = ay >= h ? icc : px(x, ay, c);
          const ina = nx >= w || ay >= h ? icc : px(nx, ay, c);
          const iaa = ax >= w || ay >= h ? icc : px(ax, ay, c);
          const ia = cubic(ddx, ipa, ica, ina, iaa);
          out[(oy * rw + ox) * 3 + c] = clamp255(cubic(ddy, ip, ic, iN, ia));
        }
      }
    }
    return out;
  }

  /** rgb: Uint8Array w*h*3 → Float32Array 3*518*518 (CHW), bit-identical to the app. */
  function preprocess(rgb, w, h) {
    let rw, rh;
    if (w <= h) { rw = K; rh = Math.round(h * K / w); } else { rh = K; rw = Math.round(w * K / h); }
    const r = (rw === w && rh === h) ? rgb : resizeCubic(rgb, w, h, rw, rh);
    const cx = Math.floor((rw - K) / 2), cy = Math.floor((rh - K) / 2);
    const hw = K * K, out = new Float32Array(3 * hw);
    for (let y = 0; y < K; y++) {
      for (let x = 0; x < K; x++) {
        const s = ((y + cy) * rw + (x + cx)) * 3, i = y * K + x;
        for (let c = 0; c < 3; c++) out[c * hw + i] = ((r[s + c] / 255.0) - MEAN[c]) / STD[c];
      }
    }
    return out;
  }

  /** Max over the prototypes of each plant_id, top-5 — as the app does. */
  function top5(sims, protoIds, plants) {
    const best = new Map();
    for (let i = 0; i < sims.length && i < protoIds.length; i++) {
      const p = protoIds[i], s = sims[i];
      if (!best.has(p) || s > best.get(p)) best.set(p, s);
    }
    return [...best.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5)
      .map(([plant_id, score]) => ({ plant_id, scientific: plants[plant_id] || plant_id, score }));
  }

  // ---- engine and pack (browser only) ----
  let ready = null; // Promise<{enc, pro, idx, version}>

  function hexToB64(hex) {
    let s = '';
    for (let i = 0; i < hex.length; i += 2) s += String.fromCharCode(parseInt(hex.substr(i, 2), 16));
    return btoa(s);
  }

  async function blobUrl(name, integrity, type) {
    const r = await fetch(ORT_URL + name, { integrity, mode: 'cors' });
    if (!r.ok) throw new Error(name + ' ' + r.status);
    return URL.createObjectURL(new Blob([await r.arrayBuffer()], { type }));
  }

  function loadScript(src, integrity) {
    return new Promise((res, rej) => {
      const s = document.createElement('script');
      s.src = src; s.integrity = integrity; s.crossOrigin = 'anonymous';
      s.onload = res; s.onerror = () => rej(new Error('engine script'));
      document.head.appendChild(s);
    });
  }

  // A pack file from the browser cache of this version, else from Pages, checked by its manifest sha256.
  async function packFile(cache, name, sha256hex, onDownload) {
    const url = PACK_URL + name;
    let r = cache ? await cache.match(url) : null;
    if (!r) {
      onDownload();
      r = await fetch(url, { integrity: 'sha256-' + hexToB64(sha256hex), mode: 'cors' });
      if (!r.ok) throw new Error(name + ' ' + r.status);
      if (cache) await cache.put(url, r.clone());
    }
    return r.arrayBuffer();
  }

  async function load(onDownload) {
    if (!root.ort) await loadScript(ORT_URL + ORT_FILES.js[0], ORT_FILES.js[1]);
    const ort = root.ort;
    ort.env.wasm.numThreads = 1; // GitHub Pages sends no COOP/COEP → no threads
    ort.env.wasm.wasmPaths = {
      mjs: await blobUrl(ORT_FILES.mjs[0], ORT_FILES.mjs[1], 'text/javascript'),
      wasm: await blobUrl(ORT_FILES.wasm[0], ORT_FILES.wasm[1], 'application/wasm'),
    };
    const man = await (await fetch(PACK_URL + 'manifest.json', { cache: 'no-cache', mode: 'cors' })).json();
    const version = String(man.version);
    const name = 'plantapp-vision-v' + version;
    let cache = null;
    if (root.caches) {
      cache = await caches.open(name);
      for (const k of await caches.keys()) if (k.startsWith('plantapp-vision-v') && k !== name) await caches.delete(k);
    }
    let told = false;
    const tell = () => { if (!told) { told = true; onDownload(); } };
    const f = man.files;
    const [encBuf, proBuf, idxBuf] = await Promise.all([
      packFile(cache, 'encoder.onnx', f['encoder.onnx'].sha256, tell),
      packFile(cache, 'prototypes.onnx', f['prototypes.onnx'].sha256, tell),
      packFile(cache, 'species_index.json', f['species_index.json'].sha256, tell),
    ]);
    const idx = JSON.parse(new TextDecoder().decode(idxBuf));
    const providers = navigator.gpu ? ['webgpu', 'wasm'] : ['wasm'];
    const opt = { executionProviders: providers, graphOptimizationLevel: 'all' };
    const enc = await ort.InferenceSession.create(new Uint8Array(encBuf), opt);
    const pro = await ort.InferenceSession.create(new Uint8Array(proBuf), opt);
    return { enc, pro, idx, version };
  }

  async function imageRgb(src) {
    const blob = typeof src === 'string' ? await (await fetch(src)).blob() : src;
    const bmp = await createImageBitmap(blob); // EXIF orientation applied, as the app does
    const c = document.createElement('canvas'); c.width = bmp.width; c.height = bmp.height;
    const g = c.getContext('2d'); g.drawImage(bmp, 0, 0);
    const d = g.getImageData(0, 0, c.width, c.height).data, rgb = new Uint8Array(c.width * c.height * 3);
    for (let i = 0, j = 0; i < d.length; i += 4, j += 3) { rgb[j] = d[i]; rgb[j + 1] = d[i + 1]; rgb[j + 2] = d[i + 2]; }
    return { rgb, w: c.width, h: c.height };
  }

  /**
   * The Vision voice for one photo (a Blob or a data: URL — the very image sent to the server).
   * onDownload() is called once when the pack is fetched from the network (not from the cache).
   * Returns {predictions:[{plant_id, scientific, score}], packVersion} or null on any failure.
   */
  async function identify(src, onDownload) {
    try {
      if (!ready) ready = load(onDownload || (() => {}));
      const v = await ready;
      const { rgb, w, h } = await imageRgb(src);
      const ort = root.ort;
      const e = await v.enc.run({ img: new ort.Tensor('float32', preprocess(rgb, w, h), [1, 3, K, K]) });
      const s = await v.pro.run({ emb: e.emb });
      return { predictions: top5(s.sims.data, v.idx.proto_plant_ids, v.idx.plants), packVersion: v.version };
    } catch (err) {
      console.warn('[Vision] not available, identification goes on without it:', err);
      ready = null;
      return null;
    }
  }

  root.VisionWeb = { identify, preprocess, top5, K, MEAN, STD };
})(typeof window !== 'undefined' ? window : globalThis);
