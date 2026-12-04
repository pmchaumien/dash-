/* ad3.js : chiffrement de la console d'arrêt à distance.
   Protocole « ad3 » (messages) et coffre « av3 » (clés des machines, chiffrées par le mot de passe).
   Même spécification que crypto_ad3.py (référence), crypto-ad3.zsh (Mac) et crypto-ad3.ps1 (PC) :
   au chargement, AD3.autotest() rejoue un vecteur fixe ; s'il diffère, la console refuse de fonctionner.

   Enveloppe : ad3.<sens>.<ts>.<nonce>.<iv>.<ct>.<mac>
     sens 'c' console -> machine, 'm' machine -> console ; ts en secondes Unix ; nonce 8 octets, iv 16 octets (hex)
     ct  = base64url( AES-256-CBC-PKCS7(K_enc, iv, UTF-8(texte)) )
     mac = hex( HMAC-SHA256(UTF-8(K_mac), "ad3|<canal>|<sens>|<ts>|<nonce>|<iv>|<ct>") )
     K_mac = hex(HMAC-SHA256(UTF-8(S), "ad3-mac")) ; K_enc = SHA-256(UTF-8(hex(HMAC-SHA256(UTF-8(S), "ad3-enc"))))
   Réception : signature vérifiée avant tout déchiffrement ; |heure du relais - ts| <= 90 s.
   Coffre : av3.<itérations>.<sel>.<iv>.<ct>, clé PBKDF2-SHA256(mot de passe, sel, 600 000), AES-256-GCM. */
'use strict';
(function () {
  const SU = crypto.subtle, te = new TextEncoder(), td = new TextDecoder('utf-8', { fatal: true });
  const b64e = u => { let s = ''; for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
  const b64d = s => {
    if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error('base64url');
    s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '=';
    const b = atob(s), u = new Uint8Array(b.length); for (let i = 0; i < b.length; i++) u[i] = b.charCodeAt(i); return u;
  };
  const hex = u => Array.from(u, x => x.toString(16).padStart(2, '0')).join('');
  const unhex = s => { const u = new Uint8Array(s.length >> 1); for (let i = 0; i < u.length; i++) u[i] = parseInt(s.substr(2 * i, 2), 16); return u; };
  const rnd = n => crypto.getRandomValues(new Uint8Array(n));
  const hmac = async (cle, texte) => new Uint8Array(await SU.sign('HMAC', await SU.importKey('raw', cle, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']), te.encode(texte)));

  /* Clés de travail d'un secret : non extractibles, gardées en mémoire tant que la console est ouverte. */
  async function cles(secret) {
    const s = te.encode(secret);
    const kmac = hex(await hmac(s, 'ad3-mac')), x = hex(await hmac(s, 'ad3-enc'));
    const kenc = new Uint8Array(await SU.digest('SHA-256', te.encode(x)));
    return {
      mac: await SU.importKey('raw', te.encode(kmac), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']),
      enc: await SU.importKey('raw', kenc, { name: 'AES-CBC' }, false, ['encrypt', 'decrypt'])
    };
  }

  const RX = /^ad3\.([cm])\.([0-9]{9,11})\.([0-9a-f]{16})\.([0-9a-f]{32})\.([A-Za-z0-9_-]{22,5500})\.([0-9a-f]{64})$/;

  async function sceller(K, canal, sens, texte, ts, nonce, iv) {
    ts = ts == null ? Math.floor(Date.now() / 1000) : ts;
    nonce = nonce || hex(rnd(8)); iv = iv || hex(rnd(16));
    const ct = b64e(new Uint8Array(await SU.encrypt({ name: 'AES-CBC', iv: unhex(iv) }, K.enc, te.encode(texte))));
    const mac = hex(new Uint8Array(await SU.sign('HMAC', K.mac, te.encode(`ad3|${canal}|${sens}|${ts}|${nonce}|${iv}|${ct}`))));
    return `ad3.${sens}.${ts}.${nonce}.${iv}.${ct}.${mac}`;
  }

  /* Renvoie {texte, nonce, ts} ou null : format, sens, fraîcheur, signature, puis déchiffrement. */
  async function ouvrir(K, canal, sens, corps, tempsRelais) {
    const m = RX.exec(String(corps || ''));
    if (!m || m[1] !== sens) return null;
    const ts = Number(m[2]);
    if (!(Math.abs(Number(tempsRelais) - ts) <= 90)) return null;
    const ok = await SU.verify('HMAC', K.mac, unhex(m[6]), te.encode(`ad3|${canal}|${sens}|${m[2]}|${m[3]}|${m[4]}|${m[5]}`));
    if (!ok) return null;
    try {
      return { texte: td.decode(await SU.decrypt({ name: 'AES-CBC', iv: unhex(m[4]) }, K.enc, b64d(m[5]))), nonce: m[3], ts };
    } catch (_) { return null; }
  }

  const nouveauSecret = () => b64e(rnd(32));

  /* Coffre */
  const ITER = 600000;
  const RXC = /^av3\.(\d{6,8})\.([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{16})\.([A-Za-z0-9_-]{22,})$/;
  async function cleCoffre(mdp, sel, iter) {
    const base = await SU.importKey('raw', te.encode(mdp), 'PBKDF2', false, ['deriveKey']);
    return SU.deriveKey({ name: 'PBKDF2', salt: sel, iterations: iter, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  async function coffreNouveau(mdp) { const sel = rnd(16); return { cle: await cleCoffre(mdp, sel, ITER), sel, iter: ITER }; }
  async function coffreSceller(c, obj) {
    const iv = rnd(12);
    const ct = new Uint8Array(await SU.encrypt({ name: 'AES-GCM', iv }, c.cle, te.encode(JSON.stringify(obj))));
    return `av3.${c.iter}.${b64e(c.sel)}.${b64e(iv)}.${b64e(ct)}`;
  }
  const coffreValide = s => { const m = RXC.exec(String(s || '')); return !!m && +m[1] >= 100000 && +m[1] <= 10000000; };
  /* Renvoie {c, obj} si le mot de passe est bon, null sinon ; lève une erreur si le texte n'est pas un coffre. */
  async function coffreOuvrir(mdp, blob) {
    if (!coffreValide(blob)) throw new Error('format');
    const m = RXC.exec(blob), iter = +m[1], sel = b64d(m[2]);
    const cle = await cleCoffre(mdp, sel, iter);
    let clair;
    try { clair = await SU.decrypt({ name: 'AES-GCM', iv: b64d(m[3]) }, cle, b64d(m[4])); } catch (_) { return null; }
    const obj = JSON.parse(td.decode(new Uint8Array(clair)));
    if (!obj || obj.v !== 3 || !Array.isArray(obj.m)) throw new Error('format');
    return { c: { cle, sel, iter }, obj };
  }

  /* Vecteur fixe, identique à vecteurs.json (cas 0) et aux auto-tests des installateurs. */
  async function autotest() {
    const S = 'Q2xhdWRlLWFkMy12ZWN0ZXVyLWRlLXRlc3QtMDAwMDE', canal = 'ad-00112233445566778899aabbccddeeff';
    const attendu = 'ad3.c.1796400000.0011223344556677.000102030405060708090a0b0c0d0e0f.m6vw054MwenkuPPCYcO29g.0236eee3ba39b0ee46f8c5ec2c0cb5469410aa641d0a0be3e01397ed53f071e3';
    const K = await cles(S);
    const env = await sceller(K, canal, 'c', 'ARRET', 1796400000, '0011223344556677', '000102030405060708090a0b0c0d0e0f');
    if (env !== attendu) return false;
    const r = await ouvrir(K, canal, 'c', env, 1796400030);
    if (!r || r.texte !== 'ARRET') return false;
    if (await ouvrir(K, canal, 'c', env, 1796400200)) return false;                              // trop vieux
    if (await ouvrir(K, canal, 'm', env, 1796400030)) return false;                              // mauvais sens
    if (await ouvrir(K, canal, 'c', env.slice(0, -1) + (env.endsWith('0') ? '1' : '0'), 1796400030)) return false; // signature altérée
    return true;
  }

  window.AD3 = Object.freeze({ cles, sceller, ouvrir, nouveauSecret, coffreNouveau, coffreSceller, coffreOuvrir, coffreValide, autotest, b64e, b64d, ITER });
})();
