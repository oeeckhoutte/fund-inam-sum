// headlesscrypt — Argon2id in a Web Worker (keeps the page responsive).
// Receives { password: Uint8Array, salt: Uint8Array, m, t, p, wasm: url }
// and replies { ok: true, key: Uint8Array(32) } or { ok: false, error }.
'use strict';

self.onmessage = async (event) => {
  const { password, salt, m, t, p, wasm } = event.data;
  let ex = null;
  const allocs = [];
  try {
    // Instantiating from bytes works whatever MIME type the host sends.
    const bytes = await (await fetch(wasm, { cache: 'no-cache' })).arrayBuffer();
    const { instance } = await WebAssembly.instantiate(bytes, {});
    ex = instance.exports;

    const put = (arr) => {
      const len = Math.max(arr.length, 1);
      const ptr = ex.hc_alloc(len);
      if (!ptr) throw new Error('allocation WASM impossible');
      new Uint8Array(ex.memory.buffer, ptr, arr.length).set(arr);
      allocs.push([ptr, len]);
      return ptr;
    };
    const pwPtr = put(password);
    const saltPtr = put(salt);
    const outPtr = put(new Uint8Array(32));

    const rc = ex.hc_argon2id(pwPtr, password.length, saltPtr, salt.length, m, t, p, outPtr);
    if (rc !== 0) throw new Error('Argon2id a échoué (code ' + rc + ')');

    // The memory may have grown during hashing: take a fresh view.
    const key = new Uint8Array(ex.memory.buffer, outPtr, 32).slice();
    self.postMessage({ ok: true, key }, [key.buffer]);
  } catch (err) {
    self.postMessage({ ok: false, error: String((err && err.message) || err) });
  } finally {
    password.fill(0);
    if (ex) for (const [ptr, len] of allocs) ex.hc_free(ptr, len); // zeroes before freeing
  }
};
