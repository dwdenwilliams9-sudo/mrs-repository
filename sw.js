/* MRS Repository – works offline. The latest version is fetched when online; with no internet, or when it does not answer within
   5 seconds, the app opens from this device. After login the page sends the list of documents (message 'keep') and they are stored here,
   still encrypted, so the access code is needed offline too. */
const VERSION = 4;
const CORE = ['index.html', 'app.js', 'keys.json', 'library.enc.json', 'manifest.webmanifest', 'assets/mrs-badge.png', 'assets/sfr-badge.png', 'assets/icon-192.png', 'assets/icon-512.png', 'assets/apple-touch-icon.png', 'assets/favicon-32.png'];
// Offline store of this app only. It is kept in this app's own database, not in the shared browser cache:
// all apps on this web address share that cache, and another app's update could empty it.
const DBN = 'offline ' + new URL(self.registration.scope).pathname;
const db = () => new Promise((ok, no) => { const r = indexedDB.open(DBN, 1); r.onupgradeneeded = () => r.result.createObjectStore('f'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
const tx = async (mode, fn) => { const d = await db(); try { return await new Promise((ok, no) => { const t = d.transaction('f', mode), q = fn(t.objectStore('f')); t.oncomplete = () => ok(q && q.result); t.onerror = t.onabort = () => no(t.error); }); } finally { d.close(); } };
const getF = k => tx('readonly', s => s.get(k)).catch(() => undefined), keysF = () => tx('readonly', s => s.getAllKeys()).catch(() => []);
const asRes = f => new Response(f.b, { headers: { 'Content-Type': f.t || 'application/octet-stream', 'X-Offline-Copy': '1' } });
async function putF(k, res) { const e = res.headers.get('etag') || '', t = res.headers.get('content-type') || ''; if (e) { const old = await getF(k); if (old && old.e === e) return; } const b = await res.arrayBuffer(); await tx('readwrite', s => s.put({ b, t, e }, k)); }
const within = (p, ms) => Promise.race([p, new Promise((_, no) => setTimeout(() => no(new Error('slow')), ms))]);
const font = u => /^fonts\.(googleapis|gstatic)\.com$/.test(u.hostname), own = u => u.origin === self.location.origin;
const keyOf = u => own(u) ? u.pathname.replace(/\/$/, '/index.html') : u.href, at = f => new URL(f, self.registration.scope);
let slow = 0;   // after one request got no answer, the rest of the page does not wait 5 seconds each
async function save1(f) { const u = at(f), res = await fetch(u.href, own(u) ? { cache: 'no-cache' } : { mode: 'cors', credentials: 'omit' }); if (!res.ok) throw new Error(f); await putF(keyOf(u), res); }
async function heal() { const have = new Set(await keysF()); await Promise.all(CORE.filter(f => !have.has(keyOf(at(f)))).map(f => save1(f).catch(() => {}))); }
self.addEventListener('install', e => e.waitUntil(Promise.all(CORE.map(save1)).then(() => self.skipWaiting())));
self.addEventListener('activate', e => e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k.startsWith('mrs-repository-')).map(k => caches.delete(k)))).then(() => self.clients.claim())));   // only this app's own old copies
self.addEventListener('message', e => { const d = e.data || {}; if (d.type !== 'keep' || !Array.isArray(d.files)) return;
  e.waitUntil((async () => { const want = d.files.map(f => at(f)).filter(u => own(u) && u.href.startsWith(self.registration.scope + 'files/')), keys = new Set(want.map(keyOf)), have = await keysF(), dir = at('files/').pathname;
    const gone = have.filter(k => String(k).startsWith(dir) && !keys.has(k)); if (gone.length) await tx('readwrite', s => { gone.forEach(k => s.delete(k)); });   // removed documents leave the device too
    let ok = 0, bad = 0; for (const u of want) try { await save1(u.href); ok++; } catch (x) { bad++; }
    if (e.source) e.source.postMessage({ type: 'kept', ok, bad }); })()); });
self.addEventListener('fetch', e => {
  const r = e.request, u = new URL(r.url);
  if (r.method !== 'GET' || !(own(u) || font(u))) return;                     // saves, logins and everything else go straight to the network
  const k = keyOf(u);
  e.respondWith((async () => {
    const hit = await getF(k);
    if (font(u)) { if (hit) return asRes(hit); try { const res = await fetch(u.href, { mode: 'cors', credentials: 'omit' }); if (res.ok) e.waitUntil(putF(k, res.clone()).catch(() => {})); return res; } catch (x) { return Response.error(); } }
    if (r.mode === 'navigate') e.waitUntil(heal());
    if (hit && !navigator.onLine) return asRes(hit);
    const net = fetch(r.mode === 'navigate' ? u.href : r, { cache: 'no-store' }).then(res => { if (res.ok) e.waitUntil(putF(k, res.clone()).catch(() => {})); return res; });
    try { const res = await (hit ? within(net, Date.now() < slow ? 300 : 5000) : net); return hit && res.status >= 500 ? asRes(hit) : res; }
    catch (x) { net.catch(() => {}); if (hit) { if (x.message === 'slow') slow = Date.now() + 20000; return asRes(hit); } const home = r.mode === 'navigate' && await getF(keyOf(at('index.html'))); return home ? asRes(home) : Response.error(); }
  })());
});
