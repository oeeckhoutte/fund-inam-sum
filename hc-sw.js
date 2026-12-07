// headlesscrypt — Service Worker: decrypts every same-origin response on the fly.
//
// * raw blobs ("HCv1" header) → decrypted, original Content-Type kept;
// * shell pages (HTML with the hc-data block) → the embedded page is decrypted;
// * anything else → passed through.
// When no valid key is stored, the encrypted response is returned untouched,
// so shell pages show the password form again.
'use strict';

const BASE = new URL('./', self.location).pathname;
const ASSETS = BASE + '__headlesscrypt/';
const SELF = self.location.pathname;
const MAGIC = [0x48, 0x43, 0x76, 0x31]; // "HCv1"
const DATA_OPEN = '<script type="application/json" id="hc-data">';
const DATA_CLOSE = '</script>';
const DB_NAME = 'headlesscrypt';
const STORE = 'keys';
const KEY_ID = 'site';

let cached; // undefined = not loaded, null = no key, else { key, exp }

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (event) => event.waitUntil(self.clients.claim()));
self.addEventListener('message', (event) => {
  if (event.data === 'hc-key-changed') cached = undefined;
});

function withStore(mode, fn) {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open(DB_NAME, 1);
    open.onupgradeneeded = () => open.result.createObjectStore(STORE);
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const db = open.result;
      const tx = db.transaction(STORE, mode);
      const req = fn(tx.objectStore(STORE));
      tx.oncomplete = () => { db.close(); resolve(req && req.result); };
      tx.onerror = tx.onabort = () => { db.close(); reject(tx.error); };
    };
  });
}

async function getKey(reload) {
  if (reload || cached === undefined) {
    try { cached = (await withStore('readonly', (s) => s.get(KEY_ID))) || null; } catch { cached = null; }
  }
  if (cached && !(cached.exp > Date.now())) {
    cached = null;
    await withStore('readwrite', (s) => s.delete(KEY_ID)).catch(() => {});
  }
  return cached ? cached.key : null;
}

function b64decode(s) {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function isBlob(bytes) {
  return bytes.length >= 32 && MAGIC.every((b, i) => bytes[i] === b);
}

function extractBlob(bytes, contentType) {
  if (isBlob(bytes)) return bytes;
  if (!contentType || !contentType.includes('text/html')) return null;
  const text = new TextDecoder().decode(bytes);
  const start = text.indexOf(DATA_OPEN);
  if (start < 0) return null;
  const end = text.indexOf(DATA_CLOSE, start + DATA_OPEN.length);
  if (end < 0) return null;
  try {
    return b64decode(JSON.parse(text.slice(start + DATA_OPEN.length, end)).blob);
  } catch {
    return null;
  }
}

async function tryDecrypt(key, blob) {
  try {
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: blob.subarray(4, 16), additionalData: new Uint8Array(MAGIC), tagLength: 128 },
      key,
      blob.subarray(16),
    );
    return plain;
  } catch {
    return null;
  }
}

function rebuild(res, body) {
  const headers = new Headers();
  const type = res.headers.get('content-type');
  if (type) headers.set('content-type', type);
  headers.set('cache-control', 'no-store');
  headers.set('x-content-type-options', 'nosniff');
  return new Response(body, { status: res.status, statusText: res.statusText, headers });
}

async function handle(request) {
  const res = await fetch(request);
  if (res.type === 'opaqueredirect' || !(res.ok || res.status === 404)) return res;
  const bytes = new Uint8Array(await res.arrayBuffer());
  const blob = extractBlob(bytes, res.headers.get('content-type'));
  if (!blob) return rebuild(res, bytes);

  let key = await getKey(false);
  let plain = key && (await tryDecrypt(key, blob));
  if (!plain) {
    // The key may have changed in another tab (new login, logout).
    key = await getKey(true);
    plain = key && (await tryDecrypt(key, blob));
  }
  return rebuild(res, plain || bytes);
}

self.addEventListener('fetch', (event) => {
  const request = event.request;
  if (request.method !== 'GET' || request.headers.has('range')) return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;
  if (!url.pathname.startsWith(BASE) || url.pathname.startsWith(ASSETS) || url.pathname === SELF) return;
  event.respondWith(handle(request));
});
