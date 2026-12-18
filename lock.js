// Tech Ops Training Lab access gate. One code unlocks every locked page on this browser.
// Each locked page is an encrypted bundle (*.enc) made by tools/lock.py; nothing readable is in the repo.
(async () => {
  const me = document.currentScript, root = me.dataset.root || './', bundle = me.dataset.bundle;
  const KEY = 'tol-key';
  const $ = id => document.getElementById(id);
  const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const toB64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
  const norm = s => s.toUpperCase().replace(/[^A-Z0-9]/g, '');
  const store = {
    get() { try { return localStorage.getItem(KEY) } catch { return null } },
    set(v) { try { localStorage.setItem(KEY, v) } catch {} },
    del() { try { localStorage.removeItem(KEY) } catch {} }
  };

  async function deriveKey(code) {
    const cfg = await (await fetch(root + 'lock.json', { cache: 'no-cache' })).json();
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(norm(code)), 'PBKDF2', false, ['deriveBits']);
    return toB64(await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: b64(cfg.salt), iterations: cfg.iter, hash: 'SHA-256' }, base, 256));
  }

  async function openPage(rawKey) {
    const d = await (await fetch(bundle, { cache: 'no-cache' })).json();
    const key = await crypto.subtle.importKey('raw', b64(rawKey), 'AES-GCM', false, ['decrypt']);
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64(d.iv) }, key, b64(d.ct));
    const files = JSON.parse(new TextDecoder().decode(pt));
    let html = files[d.page];
    html = html.replace(/<link rel="stylesheet" href="([^"]+)">/g, (m, f) => f in files ? '<style>\n' + files[f] + '\n</style>' : m);
    html = html.replace(/<script src="([^"]+)"><\/script>/g, (m, f) => f in files ? '<script>\n' + files[f].replace(/<\/script/gi, '<\\/script') + '\n<\/script>' : m);
    return html;
  }

  function show(html) { document.open(); document.write(html); document.close(); }

  const saved = store.get();
  if (saved) {
    try { show(await openPage(saved)); return } catch { store.del() }
  }
  $('gate').hidden = false;
  $('gcode').focus();
  $('gf').addEventListener('submit', async e => {
    e.preventDefault();
    const btn = $('gf').querySelector('button');
    btn.disabled = true; $('gmsg').textContent = 'Checking...';
    try {
      const k = await deriveKey($('gcode').value);
      const html = await openPage(k);
      store.set(k);
      show(html);
    } catch {
      $('gmsg').textContent = "That code didn't work. Check it and try again.";
      btn.disabled = false; $('gcode').focus();
    }
  });
})();
