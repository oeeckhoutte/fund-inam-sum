// headlesscrypt — forgets the stored key and removes the Service Worker.
(async () => {
  'use strict';
  const msg = document.getElementById('msg');
  const base = new URL('../', location.href);
  document.getElementById('back').href = base.pathname;
  try {
    await new Promise((resolve) => {
      const req = indexedDB.deleteDatabase('headlesscrypt');
      req.onsuccess = req.onerror = req.onblocked = () => resolve();
    });
    if ('serviceWorker' in navigator) {
      const regs = await navigator.serviceWorker.getRegistrations();
      for (const reg of regs) {
        if (new URL(reg.scope).pathname !== base.pathname) continue;
        if (reg.active) reg.active.postMessage('hc-key-changed');
        await reg.unregister();
      }
    }
    msg.textContent = 'Vous êtes déconnecté : la clé a été effacée de ce navigateur.';
  } catch (e) {
    msg.textContent = 'Erreur pendant la déconnexion : ' + e.message;
  }
})();
