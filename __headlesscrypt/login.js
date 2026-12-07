// headlesscrypt — password form shown by every protected page.
//
// 1. Argon2id(password, salt) in a Web Worker (WASM) → 256-bit key.
// 2. The key is imported into WebCrypto as a NON-EXTRACTABLE AES-GCM key and
//    checked by decrypting the page's own blob.
// 3. The CryptoKey (never the password, never raw bytes) is stored in
//    IndexedDB with an expiry, a Service Worker is registered, the page reloads
//    and the Service Worker transparently decrypts every request.
// Without Service Worker support (e.g. Firefox private browsing), the page is
// decrypted in place: text is readable but images/CSS stay encrypted.
(() => {
  'use strict';

  const ASSETS = new URL('./', document.currentScript.src); // …/__headlesscrypt/
  const BASE = new URL('../', ASSETS);
  const MAGIC = [0x48, 0x43, 0x76, 0x31]; // "HCv1"
  const DB_NAME = 'headlesscrypt';
  const STORE = 'keys';
  const KEY_ID = 'site';
  const GUARD = 'hc-reload-guard';

  const form = document.getElementById('hc-form');
  const input = document.getElementById('hc-pw');
  const button = form.querySelector('button');
  const msg = document.getElementById('hc-msg');
  const data = JSON.parse(document.getElementById('hc-data').textContent);
  const blob = b64decode(data.blob);

  function b64decode(s) {
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function say(text, isError) {
    msg.textContent = text;
    msg.classList.toggle('err', !!isError);
  }

  // ---------- IndexedDB ----------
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
  const loadKey = () => withStore('readonly', (s) => s.get(KEY_ID));
  const saveKey = (rec) => withStore('readwrite', (s) => s.put(rec, KEY_ID));
  const deleteKey = () => withStore('readwrite', (s) => s.delete(KEY_ID));

  // ---------- crypto ----------
  async function decryptBlob(key, bytes) {
    if (bytes.length < 32 || MAGIC.some((b, i) => bytes[i] !== b)) throw new Error('format');
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: bytes.subarray(4, 16), additionalData: new Uint8Array(MAGIC), tagLength: 128 },
      key,
      bytes.subarray(16),
    );
    return new Uint8Array(plain);
  }

  function deriveRawKey(password) {
    return new Promise((resolve, reject) => {
      const worker = new Worker(new URL('kdf-worker.js', ASSETS));
      const pw = new TextEncoder().encode(password.normalize('NFC'));
      worker.onmessage = (e) => {
        worker.terminate();
        if (e.data.ok) resolve(e.data.key);
        else reject(new Error(e.data.error));
      };
      worker.onerror = (e) => {
        worker.terminate();
        reject(new Error(e.message || 'erreur du worker'));
      };
      const { m, t, p, salt } = data.kdf;
      worker.postMessage(
        { password: pw, salt: b64decode(salt), m, t, p, wasm: new URL('kdf.wasm', ASSETS).href },
        [pw.buffer],
      );
    });
  }

  // ---------- reload-loop guard ----------
  function guardTripped() {
    try {
      const g = JSON.parse(sessionStorage.getItem(GUARD) || '{"n":0,"t":0}');
      return Date.now() - g.t < 15000 && g.n >= 2;
    } catch { return false; }
  }
  function bumpGuard() {
    try {
      const g = JSON.parse(sessionStorage.getItem(GUARD) || '{"n":0,"t":0}');
      const fresh = Date.now() - g.t > 15000;
      sessionStorage.setItem(GUARD, JSON.stringify({ n: fresh ? 1 : g.n + 1, t: Date.now() }));
    } catch { /* storage disabled */ }
  }

  // ---------- Service Worker ----------
  async function activateServiceWorker() {
    if (!('serviceWorker' in navigator)) return false;
    try {
      await navigator.serviceWorker.register(new URL('hc-sw.js', BASE), {
        scope: BASE.pathname,
        updateViaCache: 'none',
      });
      await navigator.serviceWorker.ready;
    } catch (e) {
      console.warn('headlesscrypt: Service Worker indisponible', e);
      return false;
    }
    if (navigator.serviceWorker.controller) {
      navigator.serviceWorker.controller.postMessage('hc-key-changed');
    } else {
      await new Promise((resolve) => {
        navigator.serviceWorker.addEventListener('controllerchange', resolve, { once: true });
        setTimeout(resolve, 4000);
      });
    }
    return !!navigator.serviceWorker.controller;
  }

  function renderInPlace(plain) {
    console.warn('headlesscrypt: affichage sans Service Worker (images et styles indisponibles)');
    const html = new TextDecoder().decode(plain);
    document.open();
    document.write(html);
    document.close();
  }

  async function unlocked(plain, stored) {
    if (stored && !guardTripped() && (await activateServiceWorker())) {
      bumpGuard();
      location.reload();
      return;
    }
    renderInPlace(plain);
  }

  // ---------- flows ----------
  async function tryStoredKey() {
    let rec;
    try { rec = await loadKey(); } catch { return; }
    if (!rec || !rec.key) return;
    if (!(rec.exp > Date.now())) { await deleteKey().catch(() => {}); return; }
    let plain;
    try { plain = await decryptBlob(rec.key, blob); } catch {
      await deleteKey().catch(() => {}); // stale key: the password was changed
      return;
    }
    say('Déverrouillage…');
    await unlocked(plain, true);
  }

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const password = input.value;
    if (!password) return;
    input.value = '';
    button.disabled = true;
    say('Dérivation de la clé…');
    try {
      const raw = await deriveRawKey(password);
      const key = await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['decrypt']);
      raw.fill(0);
      let plain;
      try { plain = await decryptBlob(key, blob); } catch {
        say('Mot de passe incorrect.', true);
        input.focus();
        return;
      }
      say('Déverrouillage…');
      let stored = false;
      try {
        await saveKey({ key, exp: Date.now() + data.remember * 60000 });
        stored = true;
      } catch (e) { console.warn('headlesscrypt: IndexedDB indisponible', e); }
      try { sessionStorage.removeItem(GUARD); } catch { /* ignore */ }
      await unlocked(plain, stored);
    } catch (e) {
      say('Erreur : ' + e.message, true);
    } finally {
      button.disabled = false;
    }
  });

  if (!window.isSecureContext || !crypto.subtle) {
    say('Cette page doit être servie en HTTPS.', true);
    button.disabled = true;
    return;
  }
  tryStoredKey();
})();
