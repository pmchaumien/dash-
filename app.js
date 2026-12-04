/* app.js : console d'arrêt à distance, version 3.
   - Coffre : les clés des machines sont chiffrées dans ce navigateur par le mot de passe (voir ad3.js) ;
     rien n'est déchiffré tant que la console est verrouillée.
   - Messages : chaque ordre est chiffré et signé avec la clé de la machine ; chaque réponse est vérifiée
     avant d'être lue. Un message sans signature valide est compté puis ignoré.
   - Appairage : l'installateur de la machine affiche un lien à usage unique (#a=canal.secret-d'appairage.nom) ;
     la console tire au sort la clé définitive, l'envoie chiffrée avec le secret d'appairage, la machine la garde
     et oublie le secret d'appairage. */
'use strict';
(function () {
if (window.top !== window.self) { try { window.top.location.replace(window.self.location.href); } catch (_) {} return; }
document.documentElement.classList.add('ok');

const RELAIS = 'https://ntfy.sh', LSV = 'ad3-coffre', LSE = 'ad3-essais', C = 289.03;
const RXT = /^ad-[0-9a-f]{32}$/, RXS = /^[A-Za-z0-9_-]{43}$/;
const INACTIF = 5 * 60 * 1000, CACHE = 30 * 1000;
const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const now = () => Date.now() / 1000;
const lire = k => { try { return localStorage.getItem(k); } catch (_) { return null; } };
const ecrire = (k, v) => { try { if (v == null) localStorage.removeItem(k); else localStorage.setItem(k, v); return true; } catch (_) { return false; } };

// Version 2 : les canaux étaient en clair dans ce navigateur. Ils sont effacés ; ils ne servent plus à rien.
for (const k of ['console-pc-cles', 'console-pc-cle', 'console-pc-choix']) ecrire(k, null);

let coffre = null, machines = [];
const K = new Map(), box = {};
let cur = '', es = null, opened = 0, net = true, loaded = false, uiArm = 0, armT = null, toastT = null, sig = '', fleetSig = null, forgetArm = 0;
let attente = null, actif = Date.now(), cache = 0, chaine = Promise.resolve(), gen = 0, scanFlux = null, scanOn = false;

const CMD = { ARRET: 'ARRET', ANNULER: 'ANNULER', ETAT: 'ETAT' };
const REPLY = { ARRET: ['armed', 'dup', 'error', 'stale'], ANNULER: ['cancelled', 'nothing', 'error', 'stale'], ETAT: ['etat', 'error', 'stale'] };
const NAME = { ARRET: 'Arrêt', ANNULER: 'Annulation', ETAT: 'Vérification' };
const norm = s => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').trim().toUpperCase();
const num = s => parseFloat(String(s).replace(',', '.'));
const hm = s => new Date(s * 1000).toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' });
const hms = s => new Date(s * 1000).toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
function dayWord(s) { const d = new Date(s * 1000), n = new Date(), y = new Date(); y.setDate(n.getDate() - 1); return d.toDateString() === n.toDateString() ? 'aujourd’hui' : d.toDateString() === y.toDateString() ? 'hier' : 'le ' + d.toLocaleDateString('fr-FR', { day: 'numeric', month: 'long' }); }
function dur(x) { x = Math.max(0, Math.round(x)); if (x < 60) return x + ' s'; const m = Math.floor(x / 60); if (m < 60) return m + ' min'; const h = Math.floor(m / 60); if (h < 48) return h + ' h ' + String(m % 60).padStart(2, '0'); return Math.floor(h / 24) + ' j ' + (h % 24) + ' h'; }
const ago = s => 'il y a ' + dur(now() - s);

const entree = k => machines.find(e => e.t === k);
const valide = e => !!e && RXT.test(e.t) && RXS.test(e.s) && typeof e.n === 'string' && (!e.pend || RXS.test(e.p || ''));
const fresh = k => ({ key: k, msgs: new Map(), vus: new Set(), nonces: new Set(), rejets: 0, os: '', pending: null, silentAt: 0, confirmed: '', tried: new Set(), pairT: null, pairEchec: false });
const B = k => box[k] || (box[k] = fresh(k));
const label = b => { const e = entree(b.key); return e ? e.n : 'Machine'; };
const kind = b => { const n = label(b); return /mac/i.test(b.os) || /mac/i.test(n) ? 'Mac' : /windows/i.test(b.os) || /^(DESKTOP|LAPTOP)-/i.test(n) ? 'PC' : ''; };
const le = b => ({ Mac: 'le Mac', PC: 'le PC' })[kind(b)] || 'la machine';
const Le = b => { const s = le(b); return s[0].toUpperCase() + s.slice(1); };
const du = b => ({ Mac: 'du Mac', PC: 'du PC' })[kind(b)] || 'de la machine';
const who = b => machines.length > 1 ? label(b) + ' · ' : '';

/* Liens : #a=<canal>.<secret d'appairage>.<nom en base64url> (appairage) ; #v=av3.… (coffre chiffré). */
function lireLien(s) {
  s = String(s || '').trim();
  let m = s.match(/(?:^|[#&])a=(ad-[0-9a-f]{32})\.([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]{0,120})/);
  if (m) {
    let n = '';
    try { n = new TextDecoder('utf-8', { fatal: true }).decode(AD3.b64d(m[3])); } catch (_) { n = ''; }
    n = n.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 40) || 'Machine';
    return { type: 'a', t: m[1], p: m[2], n };
  }
  m = s.match(/(?:^|[#&])v=(av3\.[A-Za-z0-9_.-]+)/) || s.match(/^(av3\.[A-Za-z0-9_.-]+)$/);
  if (m && AD3.coffreValide(m[1])) return { type: 'v', blob: m[1] };
  return null;
}

/* ---------- Messages ---------- */
function classify(x) {
  const t = String(x.message || '');
  if (x.dir === 'c') { const c = CMD[norm(t)]; return c ? { k: 'cmd', c } : { k: 'other' }; }
  let r;
  if (/^Appairage r[ée]ussi/.test(t)) return { k: 'paired' };
  if (/^En ligne/.test(t)) return { k: 'boot' };
  if (/^Allum/.test(t)) return { k: 'etat', boot: bootOf(t, x.time), mx: measures(t) };
  if ((r = t.match(/^Arr[eê]t dans (\d+) s/))) return { k: 'armed', n: +r[1] };
  if (/^Un arr[eê]t est d/.test(t)) return { k: 'dup' };
  if (/^Arr[eê]t annul/.test(t)) return { k: 'cancelled' };
  if (/^Aucun arr/.test(t)) return { k: 'nothing' };
  if ((r = t.match(/^Commande (\w+) re.ue avec (\d+) min/))) return { k: 'stale', c: r[1], min: +r[2] };
  if (/^[ÉE]chec/.test(t)) return { k: 'error' };
  return { k: 'other' };
}
function bootOf(t, ts) {
  const r = t.match(/le (\d{2})\/(\d{2}) [àa] (\d{2})h(\d{2})/); if (!r) return null;
  const ref = new Date(ts * 1000); let y = ref.getFullYear(); if (+r[2] - 1 > ref.getMonth()) y--;
  return new Date(y, +r[2] - 1, +r[1], +r[3], +r[4]).getTime() / 1000;
}
function measures(t) {
  const o = {}; let r;
  if ((r = t.match(/Processeur (\d+) ?%/))) o.cpu = +r[1];
  if ((r = t.match(/M[ée]moire (\d+) ?% \(([\d.,]+) ?\/ ?([\d.,]+) Go\)/))) { o.mem = +r[1]; o.mu = num(r[2]); o.mt = num(r[3]); }
  if ((r = t.match(/Disque (C: )?([\d.,]+) Go libres sur ([\d.,]+) Go/))) { o.dl = r[1] ? 'Disque C:' : 'Disque'; o.df = num(r[2]); o.dt = num(r[3]); }
  if ((r = t.match(/Session\s*: ([^·\n]+?)(?: · ([^\n]+))?$/m))) { o.ses = r[1].trim(); if (r[2]) o.os = r[2].trim(); }
  return Object.keys(o).length ? o : null;
}

/* Un message du relais n'entre dans la console que si sa signature est valide. */
async function add(m) {
  if (!m || m.event !== 'message' || !m.id || typeof m.time !== 'number') return false;
  const kk = K.get(m.topic), e = entree(m.topic);
  if (!kk || !e) return false;
  const b = B(m.topic);
  if (b.vus.has(m.id)) return false;
  b.vus.add(m.id);
  const corps = String(m.message || '');
  let r = null, dir = '';
  if (kk.s) {
    r = await AD3.ouvrir(kk.s, m.topic, 'm', corps, m.time);
    if (r) dir = 'm';
    else if ((r = await AD3.ouvrir(kk.s, m.topic, 'c', corps, m.time))) dir = 'c';
  }
  if (!r && kk.p && await AD3.ouvrir(kk.p, m.topic, 'c', corps, m.time)) return false;   // notre demande d'appairage
  if (K.get(m.topic) !== kk) return false;                                               // verrouillée entre-temps
  if (!r) { if (!(e.a && m.time <= e.a)) b.rejets++; return false; }
  if (b.nonces.has(r.nonce)) { b.rejets++; return false; }                                 // message rejoué
  b.nonces.add(r.nonce);
  const x = { id: m.id, time: m.time, topic: m.topic, message: r.texte, dir };
  x.c = classify(x);
  b.msgs.set(m.id, x);
  if (x.c.k === 'etat' && x.c.mx && x.c.mx.os) b.os = x.c.mx.os;
  if (x.c.k === 'paired' && e.pend) terminerAppairage(e);
  if (b.pending && dir === 'm' && REPLY[b.pending.cmd].includes(x.c.k) && x.time >= b.pending.t0 - 2) answered(b, x);
  return true;
}
function answered(b, m) {
  const p = b.pending, k = m.c.k; b.pending = null; clearTimeout(p.timer); b.silentAt = 0;
  const t = k === 'armed' ? `Ordre reçu : arrêt dans ${m.c.n} s.` : k === 'dup' ? 'Un arrêt était déjà programmé.' : k === 'cancelled' ? `Arrêt annulé : ${le(b)} reste allumé.` : k === 'nothing' ? 'Aucun arrêt n’était en cours.'
    : k === 'etat' && p.verify ? `${Le(b)} répond encore : l’arrêt n’a pas eu lieu.` : k === 'etat' && !p.auto ? `${Le(b)} répond : il est allumé.` : k === 'stale' || k === 'error' ? m.message : '';
  if (t) toast(who(b) + t);
}
function timeout(k) {
  const b = B(k), p = b.pending; b.pending = null; if (!p) return; b.silentAt = now();
  if (p.verify) b.confirmed = p.verify;
  else if (p.cmd === 'ETAT') { if (!p.auto) toast(who(b) + 'Pas de réponse : éteint, en veille ou hors ligne.'); }
  else toast(who(b) + 'Pas d’accusé de réception. Si la machine est éteinte ou hors ligne, l’ordre expirera de lui-même dans 3 min.');
  render(true);
}
async function send(cmd, o = {}) {
  const k = o.key || cur; if (!k) { ouvrirAjout(); return; }
  const e = entree(k), kk = K.get(k); if (!e || !kk || e.pend) return;
  const b = B(k); if (b.pending) clearTimeout(b.pending.timer);
  b.pending = { cmd, t0: now(), auto: !!o.auto, verify: o.verify || '', timer: setTimeout(() => timeout(k), (cmd === 'ETAT' ? 30 : 40) * 1000) };
  render(true);
  try {
    const corps = await AD3.sceller(kk.s, k, 'c', cmd);
    const r = await fetch(`${RELAIS}/${k}`, { method: 'POST', body: corps, cache: 'no-store' });
    if (!r.ok) throw new Error(String(r.status));
    const j = await r.json(); if (b.pending && b.pending.cmd === cmd) b.pending.t0 = j.time;
    await add(j); net = true;
  } catch (err) {
    if (b.pending) { clearTimeout(b.pending.timer); b.pending = null; }
    net = false; setRelay('off');
    if (!o.auto) toast(err.message === '429' ? 'Relais saturé : réessaie dans une minute.' : 'Envoi impossible : pas de connexion au relais.');
  }
  render(true);
}
async function pull(since) {
  if (!machines.length) return false;
  const g = gen;
  try {
    const r = await fetch(`${RELAIS}/${machines.map(e => e.t).join(',')}/json?poll=1&since=${since}`, { cache: 'no-store' });
    if (!r.ok) throw new Error(String(r.status));
    for (const l of (await r.text()).split('\n')) {
      if (g !== gen) return false;
      if (!l.trim()) continue;
      let m; try { m = JSON.parse(l); } catch (_) { continue; }
      await add(m);
    }
    net = true; return true;
  } catch (e) { net = false; setRelay('off'); return false; }
}
function live() {
  if (es) { es.close(); es = null; }
  if (!machines.length) return;
  const g = gen;
  try {
    const src = new EventSource(`${RELAIS}/${machines.map(e => e.t).join(',')}/sse`); es = src;
    src.onopen = () => { setRelay('on'); net = true; if (opened++) pull('1h').then(() => render(true)); };
    src.onerror = () => setRelay(src.readyState === 2 ? 'off' : 'wait');
    src.onmessage = ev => {
      let m; try { m = JSON.parse(ev.data); } catch (_) { return; }
      chaine = chaine.then(() => (g === gen ? add(m) : false)).then(ch => { if (ch) render(true); }).catch(() => {});
    };
  } catch (e) { setRelay('off'); }
}
function setRelay(s) {
  const r = $('relay'), t = s === 'on' ? 'Relais connecté' : s === 'off' ? 'Relais coupé' : 'Connexion…';
  r.dataset.s = s; r.title = t; r.setAttribute('aria-label', t); r.querySelector('b').textContent = t; lamp('l-relay', s === 'on' ? 'ok' : s === 'off' ? 'bad' : '');
}
function lamp(id, v, blink) { const e = $(id); if (v) e.dataset.on = v; else delete e.dataset.on; if (blink) e.dataset.blink = ''; else delete e.dataset.blink; }

/* ---------- Appairage ---------- */
async function appairer(l) {
  let e = entree(l.t);
  if (e && !e.pend) { cur = e.t; await enregistrer(); toast(`${e.n} est déjà appairé à cette console.`); restart(); return; }
  if (!e) { e = { t: l.t, n: l.n, s: AD3.nouveauSecret(), a: 0, pend: 1, p: l.p }; machines.push(e); }
  else { e.p = l.p; e.n = l.n; }
  K.set(e.t, { s: await AD3.cles(e.s), p: await AD3.cles(e.p) });
  cur = e.t; await enregistrer();
  restart();
  await envoyerPair(e);
}
async function envoyerPair(e) {
  const kk = K.get(e.t), b = B(e.t); if (!kk || !kk.p) return;
  clearTimeout(b.pairT); b.pairT = null; b.pairEchec = false; render(true);
  try {
    const corps = await AD3.sceller(kk.p, e.t, 'c', 'PAIR ' + e.s);
    const r = await fetch(`${RELAIS}/${e.t}`, { method: 'POST', body: corps, cache: 'no-store' });
    if (!r.ok) throw new Error(String(r.status));
    const j = await r.json(); b.vus.add(j.id); e.a = j.time; await enregistrer();
    b.pairT = setTimeout(() => { b.pairT = null; b.pairEchec = true; render(true); }, 90000);
  } catch (err) { b.pairEchec = true; toast('Envoi impossible : pas de connexion au relais.'); }
  render(true);
}
function terminerAppairage(e) {
  const b = B(e.t), kk = K.get(e.t);
  delete e.pend; delete e.p; if (kk) kk.p = null;
  clearTimeout(b.pairT); b.pairT = null; b.pairEchec = false;
  const avant = machines.length;
  machines = machines.filter(x => x === e || x.pend || x.n !== e.n);      // l'ancien canal d'une machine ré-appairée disparaît
  for (const k of [...K.keys()]) if (!entree(k)) { K.delete(k); delete box[k]; }
  enregistrer();
  toast(`Appairage réussi : ${e.n} est piloté par cette console, avec sa propre clé.`);
  if (machines.length !== avant) setTimeout(restart, 0);
  setTimeout(() => { if (entree(e.t)) send('ETAT', { auto: true, key: e.t }); }, 1500);
}
function abandonner(e) {
  machines = machines.filter(x => x !== e); K.delete(e.t); if (box[e.t]) { clearTimeout(box[e.t].pairT); delete box[e.t]; }
  cur = (machines[0] || {}).t || ''; enregistrer(); restart();
}

/* ---------- État dérivé et affichage ---------- */
function derive(k) {
  const t = now(), b = k ? B(k) : fresh(''), e = k ? entree(k) : null, L = [...b.msgs.values()].sort((a, c) => a.time - c.time), lat = new Map(), open = [];
  let alive = null, boot = null, mx = null, mxAt = 0, armed = null, last = null, lastN = 60;
  for (const m of L) {
    const c = m.c; if (c.k === 'other') continue;
    if (c.k === 'cmd') { last = { m, r: null }; open.push(last); continue; }
    const o = open.find(x => !x.r && m.time >= x.m.time - 1 && m.time - x.m.time <= 120 && REPLY[x.m.c.c].includes(c.k));
    if (o) { o.r = m; lat.set(m.id, Math.max(0, Math.round(m.time - o.m.time))); }
    alive = m;
    if (c.k === 'boot') { boot = m.time; armed = null; }
    else if (c.k === 'etat') { if (c.boot) boot = c.boot; if (c.mx) { mx = c.mx; mxAt = m.time; } }
    else if (c.k === 'armed') { armed = { t: m.time, n: c.n, id: m.id }; lastN = c.n; }
    else if (c.k === 'cancelled' || c.k === 'nothing') armed = null;
  }
  let offAt = armed ? armed.t + armed.n : 0;
  if (armed && alive && alive.time > offAt + 5) { armed = null; offAt = 0; }
  let mode;
  if (!k || !e) mode = 'nokey';
  else if (e.pend) mode = 'pairing';
  else if (!loaded) mode = 'loading';
  else if (armed && t < offAt) mode = 'count';
  else if (armed) mode = 'off';
  else if (b.pending && b.pending.cmd === 'ARRET') mode = 'sending';
  else if (b.pending && b.pending.cmd === 'ETAT') mode = 'checking';
  else if (!net && !b.msgs.size) mode = 'nonet';
  else if (b.silentAt && (!alive || b.silentAt > alive.time)) mode = 'silent';
  else if (alive && t - alive.time < 1200) mode = 'online';
  else if (alive) mode = 'stale';
  else mode = 'unknown';
  return { t, b, L, lat, mode, alive, boot, mx, mxAt, armed, offAt, last, lastN };
}

function render(full) {
  const d = derive(cur), t = d.t, b = d.b;
  $('clock').textContent = hms(t);
  $('lbl').textContent = cur ? 'État ' + du(b) : 'État';
  $('sub').textContent = cur ? label(b) + ' · arrêt à distance' : 'Arrêt à distance';
  let h, s;
  switch (d.mode) {
    case 'nokey': h = 'Aucune machine'; s = 'Lance l’installateur sur une machine, puis « + Machine » pour scanner son QR code.'; break;
    case 'pairing': h = b.pairEchec ? 'Appairage sans réponse' : 'Appairage…'; s = b.pairEchec ? `${label(b)} n’a pas répondu. L’installateur doit encore tourner sur la machine : relance l’appairage, ou abandonne et relance l’installateur.` : `Demande chiffrée envoyée à ${label(b)} ; réponse attendue en 15 secondes environ.`; break;
    case 'loading': h = 'Connexion…'; s = 'Lecture des canaux.'; break;
    case 'nonet': h = 'Hors connexion'; s = 'Le relais ne répond pas depuis cet appareil.'; break;
    case 'count': h = `Arrêt dans ${Math.max(0, Math.ceil(d.offAt - t))} s`; s = `Ordre accusé à ${hms(d.armed.t)}. Annule si quelqu’un travaille dessus.`; break;
    case 'off': h = 'Éteint'; s = `Depuis ${hm(d.offAt)}` + (b.confirmed === d.armed.id ? ' · vérifié, plus de réponse.' : b.pending && b.pending.verify ? ' · vérification…' : '.'); break;
    case 'sending': h = 'Ordre envoyé…'; s = `${Le(b)} le lit dans les 15 secondes.`; break;
    case 'checking': h = 'Vérification…'; s = 'Réponse attendue en 15 secondes au plus.'; break;
    case 'silent': h = 'Sans réponse'; s = 'Éteint, en veille ou hors ligne' + (d.alive ? ` · dernier contact ${ago(d.alive.time)}` : '') + '.'; break;
    case 'online': h = 'En ligne'; s = d.boot ? `Allumé depuis ${dur(t - d.boot)} · démarré ${dayWord(d.boot)} à ${hm(d.boot)}.` : `Dernier contact ${ago(d.alive.time)}.`; break;
    case 'stale': h = 'À vérifier'; s = `Dernier contact ${ago(d.alive.time)}.`; break;
    default: h = 'Inconnu'; s = 'Aucun échange récent sur le canal de cette machine.';
  }
  $('state').textContent = h; $('stateSub').textContent = s;
  $('stateAct').hidden = !(d.mode === 'pairing' && b.pairEchec);

  const sw = $('sw'), blocked = ['nokey', 'loading', 'nonet', 'pairing'].includes(d.mode);
  let ui = 'guarded', hint = `Lève la garde, puis appuie pour arrêter ${le(b)}.`;
  if (d.mode === 'count') { ui = 'count'; hint = 'Extinction programmée : les applications seront fermées de force à zéro.'; }
  else if (d.mode === 'off') { ui = 'off'; hint = 'Extinction faite. Le rallumage se fait sur place.'; }
  else if (d.mode === 'sending') { ui = 'busy'; hint = `Ordre envoyé, en attente ${du(b)}.`; }
  else if (blocked) hint = d.mode === 'nokey' ? 'Ajoute d’abord une machine.' : d.mode === 'pairing' ? 'Disponible dès l’appairage confirmé.' : 'En attente du relais.';
  else if (Date.now() < uiArm) { ui = 'armed'; hint = `Garde levée : appuie pour arrêter ${le(b)}.`; }
  sw.dataset.ui = ui; sw.disabled = blocked || ['count', 'off', 'busy'].includes(ui);
  sw.setAttribute('aria-label', ui === 'armed' ? `Arrêter ${le(b)} maintenant` : ui === 'count' ? 'Arrêt programmé' : ui === 'off' ? 'Machine éteinte' : 'Lever la garde de l’interrupteur d’arrêt');
  $('hint').textContent = hint;
  const frac = d.mode === 'count' ? Math.max(0, (d.offAt - t) / d.armed.n) : 0;
  $('pg').style.strokeDashoffset = ui === 'busy' ? '' : String(ui === 'armed' ? 0 : ui === 'count' ? C * (1 - frac) : C);
  $('num').textContent = d.mode === 'count' ? Math.max(0, Math.ceil(d.offAt - t)) : '';
  const busy = b.pending ? b.pending.cmd : '', dead = !cur || blocked && d.mode !== 'nonet';
  $('check').disabled = dead || !!b.pending; $('check').textContent = busy === 'ETAT' && !b.pending.auto ? 'Vérification…' : 'Vérifier l’état';
  $('cancel').disabled = dead || busy === 'ANNULER'; $('cancel').textContent = busy === 'ANNULER' ? 'Annulation…' : 'Annuler l’arrêt';
  $('cancel').classList.toggle('hot', d.mode === 'count');

  lamp('l-on', ['online', 'count'].includes(d.mode) ? 'ok' : '');
  lamp('l-arm', d.mode === 'count' ? 'bad' : d.mode === 'sending' ? 'warn' : '', d.mode === 'count');
  lamp('l-off', d.mode === 'off' ? 'info' : '');
  lamp('l-silent', d.mode === 'silent' ? 'warn' : '');
  lamp('l-ses', d.mx && d.mx.ses === 'ouverte' && t - d.mxAt < 1800 && ['online', 'count', 'stale', 'checking'].includes(d.mode) ? 'warn' : '');

  drawFleet();
  const g = [cur, d.L.length, d.mode, Math.floor(t / 30), busy, machines.length, label(b), b.rejets, b.pairEchec].join('|');
  if (full || g !== sig) { sig = g; drawFacts(d); drawMeters(d); drawRuler(d); drawLog(d); drawFoot(); }
}

function fleetState(d) {
  switch (d.mode) {
    case 'pairing': return ['warn', d.b.pairEchec ? 'appairage sans réponse' : 'appairage…'];
    case 'count': return ['bad', `arrêt dans ${Math.max(0, Math.ceil(d.offAt - d.t))} s`];
    case 'off': return ['', 'éteint'];
    case 'online': return ['ok', 'en ligne'];
    case 'sending': return ['warn', 'ordre envoyé'];
    case 'checking': return ['', 'vérification…'];
    case 'silent': return ['warn', 'sans réponse'];
    case 'stale': return ['', 'à vérifier'];
    case 'loading': return ['', 'connexion…'];
    default: return ['', 'inconnu'];
  }
}
function drawFleet() {
  const F = $('fleet'), ks = machines.map(e => e.t).join(',');
  if (ks !== fleetSig) {
    fleetSig = ks;
    F.innerHTML = machines.map(e => `<button class="mc" type="button" data-k="${esc(e.t)}"><i></i><b></b><small></small></button>`).join('') + '<button class="mc add" type="button" data-add="1">+ Machine</button>';
  }
  for (const el of F.querySelectorAll('.mc[data-k]')) {
    const d = derive(el.dataset.k), [s, txt] = fleetState(d);
    el.setAttribute('aria-pressed', String(el.dataset.k === cur));
    if (s) el.dataset.s = s; else delete el.dataset.s;
    el.querySelector('b').textContent = label(d.b);
    el.querySelector('small').textContent = txt;
  }
}
function drawFacts(d) {
  const b = d.b, K_ = kind(b), alerte = b.rejets > 0;
  const F = [
    ['Machine', cur ? label(b) : '—', d.mx && d.mx.os || (K_ === 'Mac' ? 'macOS' : K_ === 'PC' ? 'Windows' : 'en attente de son premier message'), ''],
    ['Démarré', d.boot ? hm(d.boot) : '—', d.boot ? dayWord(d.boot) : 'pas encore connu', ''],
    ['Dernier contact', d.alive ? hm(d.alive.time) : '—', d.alive ? ago(d.alive.time) : 'aucun en 12 h', ''],
    ['Dernier ordre', d.last ? NAME[d.last.m.c.c] + ' · ' + hm(d.last.m.time) : '—', d.last ? (d.last.r ? `accusé en ${Math.round(d.last.r.time - d.last.m.time)} s` : b.pending ? 'en attente de réponse' : 'sans accusé') : 'aucun en 12 h', ''],
    ['Délai d’arrêt', d.lastN + ' s', 'puis fermeture forcée des applications', ''],
    ['Sécurité', !cur ? '—' : alerte ? `${b.rejets} rejeté${b.rejets > 1 ? 's' : ''}` : 'Chiffré, signé', !cur ? 'aucune machine' : alerte ? 'messages sans signature valide sur ce canal : ignorés' : 'aucun message suspect sur ce canal', alerte ? 'alert' : '']];
  $('facts').innerHTML = F.map(([a, v, c, cl]) => `<div class="fact${cl ? ' ' + cl : ''}"><dt>${esc(a)}</dt><dd>${esc(v)}<small>${esc(c)}</small></dd></div>`).join('');
}
function meter(n, p, v) { return `<div class="meter"><em>${esc(n)}</em><div class="trk"><div class="fil${p >= 85 ? ' hot' : ''}" data-w="${p == null ? 0 : Math.min(100, Math.max(0, p))}"></div></div><output>${esc(v)}</output></div>`; }
function poser(root) {   // positions et largeurs posées par le CSSOM : la politique de sécurité interdit les attributs style
  for (const el of root.querySelectorAll('[data-l],[data-w]')) {
    if (el.dataset.l != null) el.style.left = el.dataset.l + '%';
    if (el.dataset.w != null) el.style.width = el.dataset.w + '%';
  }
}
function drawMeters(d) {
  const x = d.mx, M = $('meters'), b = d.b;
  if (!x) { M.innerHTML = `<div class="mh"><b>Mesures ${esc(du(b))}</b></div><p class="note">Processeur, mémoire, disque et session s’afficheront ici à la prochaine vérification.</p>`; return; }
  const dp = x.dt ? Math.round(100 * (x.dt - x.df) / x.dt) : null, f = v => String(Math.round(v * 10) / 10).replace('.', ',');
  M.innerHTML = `<div class="mh"><b>Mesures ${esc(du(b))}</b><span>relevées à ${hm(d.mxAt)}</span></div>`
    + meter('Processeur', x.cpu, x.cpu != null ? x.cpu + ' %' : '—')
    + meter('Mémoire', x.mem, x.mem != null ? x.mem + ' %' + (x.mt ? ` · ${f(x.mu)}/${Math.round(x.mt)} Go` : '') : '—')
    + meter(x.dl || 'Disque', dp, x.df != null ? Math.round(x.df) + ' Go libres' : '—')
    + `<p class="note">Session ${kind(b) === 'Mac' ? 'macOS' : 'Windows'} : <b>${esc(x.ses || 'inconnue')}</b>${x.ses === 'ouverte' ? ' · quelqu’un travaille peut-être dessus.' : ''}</p>`;
  poser(M);
}
function drawRuler(d) {
  const t = d.t, from = t - 43200, P = x => Math.max(0, Math.min(100, (x - from) / 432)), segs = [];
  let on = null, devine = false, offAt = 0, seen = null;   // devine : début de période supposé, corrigé par l'heure de démarrage annoncée
  for (const m of d.L) {
    const c = m.c; if (c.k === 'cmd' || c.k === 'other') continue;
    if (offAt && m.time >= offAt) { segs.push([on, offAt, 0]); on = null; offAt = 0; }
    if (c.k === 'boot') { if (on !== null) segs.push([on, seen, 1]); on = m.time; devine = false; offAt = 0; }
    else {
      if (c.k === 'etat' && c.boot && (on === null || devine)) { on = Math.max(from, Math.min(c.boot, m.time)); devine = false; }
      else if (on === null) { on = c.k === 'paired' ? m.time : from; devine = true; }
      if (c.k === 'armed') offAt = m.time + c.n; if (c.k === 'cancelled' || c.k === 'nothing') offAt = 0;
    }
    seen = m.time;
  }
  if (on !== null) {
    if (offAt && t >= offAt) segs.push([on, offAt, 0]);
    else if (['online', 'count', 'checking', 'sending'].includes(d.mode)) segs.push([on, t, 0]);
    else { segs.push([on, seen, 0]); segs.push([seen, t, 1]); }
  }
  let h = ''; const z = new Date(from * 1000); z.setMinutes(0, 0, 0); let x = z.getTime() / 1000; if (x < from) x += 3600;
  for (; x <= t; x += 3600) { const H = new Date(x * 1000).getHours(); h += `<div class="tick${H % 2 ? ' odd' : ''}${H % 4 ? ' q' : ''}" data-l="${P(x)}"><b>${String(H).padStart(2, '0')} h</b></div>`; }
  for (const [a, c, u] of segs) { if (c <= from) continue; h += `<div class="seg${u ? ' unk' : ''}" data-l="${P(a)}" data-w="${Math.max(.4, P(c) - P(a))}"></div>`; }
  for (const m of d.L) {
    if (m.time < from) continue;
    if (m.c.k === 'cmd' && m.c.c === 'ARRET') h += `<div class="mk" data-l="${P(m.time)}" title="Arrêt demandé à ${hm(m.time)}"></div>`;
    else if (m.c.k === 'boot') h += `<div class="mk boot" data-l="${P(m.time)}" title="Démarrage à ${hm(m.time)}"></div>`;
  }
  const R = $('ruler'); R.innerHTML = h + `<div class="needle"><i>${hm(t)}</i></div>`; poser(R);
  const onSec = segs.filter(s => !s[2]).reduce((a, [p, q]) => a + Math.max(0, Math.min(q, t) - Math.max(p, from)), 0);
  $('uptime').textContent = d.L.length ? `Allumé ${dur(onSec)} sur les 12 dernières heures` : '';
}
function drawLog(d) {
  const b = d.b;
  const rows = d.L.filter(m => m.c.k !== 'other').slice(-40).reverse().map(m => {
    const c = m.c, l = d.lat.get(m.id); let cls = 'ok', a, s = '';
    if (c.k === 'cmd') { cls = 'cmd'; a = { ARRET: 'Arrêt demandé', ANNULER: 'Annulation demandée', ETAT: 'Vérification demandée' }[c.c]; s = 'Ordre chiffré et signé'; }
    else if (c.k === 'paired') { a = 'Appairage réussi'; s = 'Clé de chiffrement propre à cette machine, en place des deux côtés'; }
    else if (c.k === 'boot') { a = `${Le(b)} a démarré`; s = 'Écoute active, prêt à recevoir les ordres'; }
    else if (c.k === 'etat') { a = `${Le(b)} répond : allumé`; s = [c.boot ? 'démarré ' + dayWord(c.boot) + ' à ' + hm(c.boot) : '', c.mx && c.mx.cpu != null ? 'processeur ' + c.mx.cpu + ' %' : '', c.mx && c.mx.ses ? 'session ' + c.mx.ses : ''].filter(Boolean).join(' · '); }
    else if (c.k === 'armed') { cls = 'bad'; a = `Arrêt programmé dans ${c.n} s`; s = 'Accusé de réception ' + du(b); }
    else if (c.k === 'dup') { cls = 'warn'; a = 'Arrêt déjà programmé'; }
    else if (c.k === 'cancelled') { a = 'Arrêt annulé'; s = `${Le(b)} reste allumé`; }
    else if (c.k === 'nothing') { cls = 'warn'; a = 'Aucun arrêt en cours'; }
    else if (c.k === 'stale') { cls = 'warn'; a = `Ordre ${c.c} ignoré`; s = `Reçu avec ${c.min} min de retard`; }
    else { cls = 'bad'; a = 'Erreur signalée par ' + le(b); s = m.message; }
    if (l != null) s += (s ? ' · ' : '') + `réponse en ${l} s`;
    const dd = new Date(m.time * 1000), today = dd.toDateString() === new Date().toDateString();
    return `<li class="ev"><time>${hm(m.time)}${today ? '' : `<small>${dd.toLocaleDateString('fr-FR', { day: '2-digit', month: '2-digit' })}</small>`}</time><i class="dot ${cls}"></i><p>${esc(a)}${s ? `<small>${esc(s)}</small>` : ''}</p></li>`;
  });
  $('log').innerHTML = rows.join('') || `<li class="empty">${coffre ? 'Aucun échange dans les 12 dernières heures.' : 'Console verrouillée.'}</li>`;
  $('logCount').textContent = rows.length ? `${rows.length} événement${rows.length > 1 ? 's' : ''}` : '';
}
function drawFoot() {
  $('forget').hidden = !cur;
  $('forget').textContent = Date.now() < forgetArm ? 'Confirmer le retrait' : 'Retirer cette machine';
  $('exportBtn').disabled = !coffre;
}

function toast(m) { const e = $('toast'); e.textContent = m; e.hidden = false; clearTimeout(toastT); toastT = setTimeout(() => { e.hidden = true; }, 6500); }
function say(m) { $('say').textContent = m; }

/* ---------- Coffre ---------- */
async function enregistrer() {
  if (!coffre) return;
  coffre.obj = { v: 3, u: Date.now(), c: cur, m: machines.map(e => { const o = { t: e.t, s: e.s, n: e.n, a: e.a || 0 }; if (e.pend) { o.pend = 1; o.p = e.p; } return o; }) };
  const blob = await AD3.coffreSceller(coffre.c, coffre.obj);
  if (!ecrire(LSV, blob)) toast('Impossible d’enregistrer le coffre sur cet appareil (navigation privée ?).');
}
async function preparerCles() {
  K.clear();
  for (const e of machines) K.set(e.t, { s: await AD3.cles(e.s), p: e.pend ? await AD3.cles(e.p) : null });
}
function qualite(p) {
  if (p.length < 12) return 'Au moins 12 caractères.';
  if (/^(.)\1+$/.test(p) || /^(?:0123456789|1234567890|azertyuiop|qwertyuiop)/i.test(p)) return 'Mot de passe trop prévisible.';
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter(r => r.test(p)).length;
  if (p.length < 16 && classes < 2) return 'Mélange lettres, chiffres ou symboles, ou passe à 16 caractères.';
  return '';
}
function essais() { try { const o = JSON.parse(lire(LSE) || '{}'); return { n: +o.n || 0, t: +o.t || 0 }; } catch (_) { return { n: 0, t: 0 }; } }
function attenteRestante() { const e = essais(); if (e.n < 5) return 0; return Math.max(0, e.t + Math.min(30000 * 2 ** (e.n - 5), 3600000) - Date.now()); }
const occupe = (id, t) => { const b = $(id); if (!b.dataset.t) b.dataset.t = b.textContent; b.textContent = t; b.disabled = true; };
const libre = id => { const b = $(id); if (b.dataset.t) { b.textContent = b.dataset.t; delete b.dataset.t; } b.disabled = false; };
const foc = id => setTimeout(() => { try { $(id).focus({ preventScroll: true }); } catch (_) {} }, 60);

function porte(v, o = {}) {
  const g = $('gate'), bar = document.querySelector('.bar');
  if (!v) { g.hidden = true; $('main').inert = false; bar.inert = false; return; }
  g.hidden = false; $('main').inert = true; bar.inert = true;
  for (const p of g.querySelectorAll('.gp')) p.hidden = p.dataset.v !== v;
  const pend = attente && attente.type === 'a' ? `Appairage en attente : ${attente.n}. Il se fera dès le coffre ouvert.` : attente && attente.type === 'v' ? 'Un coffre à importer est en attente : ses machines rejoindront ce coffre dès son ouverture.' : '';
  for (const p of g.querySelectorAll('[data-pend]')) { p.textContent = pend; p.hidden = !pend; }
  if (v === 'ouvrir') { $('oRaison').textContent = o.raison || 'Saisis ton mot de passe pour ouvrir le coffre.'; $('oErr').textContent = ''; foc('oMdp'); }
  if (v === 'creer') { $('cErr').textContent = ''; foc('cMdp'); }
  if (v === 'importer') {
    $('iErr').textContent = '';
    if (o.blob) $('iBlob').value = o.blob;
    $('iTexte').textContent = coffre ? 'Les machines de ce coffre rejoindront le tien. Saisis le mot de passe du coffre importé.' : lire(LSV) ? 'Le coffre de cet appareil sera remplacé par celui-ci. Colle le lien de sauvegarde, puis saisis son mot de passe.' : 'Colle le lien de sauvegarde du coffre (il contient « #v=av3. »), puis saisis son mot de passe.';
    foc(o.blob ? 'iMdp' : 'iBlob');
  }
  if (v === 'panne') $('panneTexte').textContent = o.raison || $('panneTexte').textContent;
  g.scrollTop = 0;
}

async function ouvert() {
  machines = (coffre.obj.m || []).filter(valide).map(e => Object.assign({}, e));
  await preparerCles();
  cur = entree(coffre.obj.c) ? coffre.obj.c : (machines[0] || {}).t || '';
  porte(null); actif = Date.now(); cache = 0;
  try { if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(() => {}); } catch (_) {}
  const a = attente; attente = null;
  if (a && a.type === 'a') { await appairer(a); return; }
  restart();
  if (a && a.type === 'v') porte('importer', { blob: a.blob });
}
function verrouiller(raison) {
  if (!coffre) return;
  gen++; coffre = null; machines = []; K.clear();
  for (const k of Object.keys(box)) { clearTimeout(box[k].pairT); if (box[k].pending) clearTimeout(box[k].pending.timer); delete box[k]; }
  if (es) { es.close(); es = null; }
  cur = ''; loaded = false; uiArm = 0; sig = ''; fleetSig = null; forgetArm = 0;
  finScan(); for (const id of ['dAjout', 'dExport', 'dMdp']) $(id).hidden = true;
  $('exportQr').removeAttribute('src');
  setRelay('wait'); render(true);
  porte('ouvrir', { raison });
}
function restart() { gen++; if (es) { es.close(); es = null; } opened = 0; fleetSig = null; sig = ''; chaine = Promise.resolve(); start(); }
async function start() {
  if (!coffre) return;
  if (!machines.length) { loaded = true; render(true); return; }
  loaded = false; render(true);
  const g = gen;
  await pull('12h'); if (g !== gen) return;
  loaded = true;
  for (const e of machines) if (e.pend && !B(e.t).pairT) B(e.t).pairEchec = true;
  render(true);
  live();
  for (const e of machines) {
    if (e.pend) continue;
    const d = derive(e.t);
    if (!['count', 'off', 'nonet'].includes(d.mode) && !d.b.pending && (!d.alive || now() - d.alive.time > 60)) send('ETAT', { auto: true, key: e.t });
  }
}

function traiterLien(l) {
  if (!l) return;
  if (l.type === 'a') { if (coffre) appairer(l); else { attente = l; porte(lire(LSV) ? 'ouvrir' : 'creer'); } return; }
  if (coffre || !lire(LSV)) porte('importer', { blob: l.blob });
  else { attente = l; porte('ouvrir'); }
}

/* ---------- Lecteur de QR code (caméra) ---------- */
function charger(src, nom) {
  return new Promise((ok, ko) => {
    if (window[nom]) return ok(window[nom]);
    const s = document.createElement('script'); s.src = src;
    s.onload = () => (window[nom] ? ok(window[nom]) : ko(new Error(nom)));
    s.onerror = () => { s.remove(); ko(new Error(nom)); };
    document.head.appendChild(s);
  });
}
async function scanner() {
  $('dAjout').hidden = true; $('scan').hidden = false; $('scanMsg').textContent = 'Ouverture de la caméra…';
  let lib;
  try { lib = await charger('jsqr.js', 'jsQR'); } catch (_) { return finScan('Lecteur de QR code indisponible : colle le lien à la place.'); }
  try { scanFlux = await navigator.mediaDevices.getUserMedia({ video: { facingMode: { ideal: 'environment' } }, audio: false }); }
  catch (_) { return finScan('Caméra refusée ou indisponible : colle le lien à la place.'); }
  if ($('scan').hidden) return finScan();
  const v = $('scanV'); v.srcObject = scanFlux;
  try { await v.play(); } catch (_) {}
  $('scanMsg').textContent = 'Vise le QR code : l’appairage part tout seul.';
  const cv = document.createElement('canvas'), cx = cv.getContext('2d', { willReadFrequently: true });
  scanOn = true;
  const tour = () => {
    if (!scanOn) return;
    if (v.readyState >= 2 && v.videoWidth) {
      const k = Math.min(1, 720 / Math.max(v.videoWidth, v.videoHeight));
      cv.width = Math.round(v.videoWidth * k); cv.height = Math.round(v.videoHeight * k);
      cx.drawImage(v, 0, 0, cv.width, cv.height);
      const img = cx.getImageData(0, 0, cv.width, cv.height), r = lib(img.data, img.width, img.height, { inversionAttempts: 'attemptBoth' });
      if (r && r.data) {
        const l = lireLien(r.data);
        if (l) { finScan(); traiterLien(l); return; }
        $('scanMsg').textContent = 'Ce QR code n’est ni un appairage ni un coffre de la console.';
      }
    }
    setTimeout(tour, 150);
  };
  tour();
}
function finScan(msg) {
  scanOn = false;
  if (scanFlux) { for (const t of scanFlux.getTracks()) t.stop(); scanFlux = null; }
  $('scanV').srcObject = null; $('scan').hidden = true;
  if (msg) { ouvrirAjout(); $('ajoutErr').textContent = msg; }
}
function ouvrirAjout() {
  $('dAjout').hidden = false; $('ajoutIn').value = ''; $('ajoutErr').textContent = '';
  $('scanBtn').hidden = !(navigator.mediaDevices && navigator.mediaDevices.getUserMedia);
}

/* ---------- Commandes de l'interface ---------- */
$('fCreer').addEventListener('submit', async ev => {
  ev.preventDefault();
  const a = $('cMdp').value, b = $('cMdp2').value, q = qualite(a);
  if (q) { $('cErr').textContent = q; return; }
  if (a !== b) { $('cErr').textContent = 'Les deux saisies diffèrent.'; return; }
  occupe('cGo', 'Création…');
  try {
    coffre = { c: await AD3.coffreNouveau(a), obj: { v: 3, u: Date.now(), c: '', m: [] } };
    machines = []; await enregistrer();
  } catch (_) { libre('cGo'); $('cErr').textContent = 'Création impossible sur ce navigateur.'; coffre = null; return; }
  libre('cGo'); $('cMdp').value = ''; $('cMdp2').value = ''; ecrire(LSE, null);
  await ouvert();
  if (!machines.length) toast('Coffre créé. Ajoute maintenant une machine : « + Machine ».');
});
$('fOuvrir').addEventListener('submit', async ev => {
  ev.preventDefault();
  const w = attenteRestante();
  if (w > 0) { $('oErr').textContent = `Trop d’essais : réessaie dans ${dur(w / 1000)}.`; return; }
  const blob = lire(LSV);
  if (!blob) { porte('creer'); return; }
  occupe('oGo', 'Vérification…');
  let r = null;
  try { r = await AD3.coffreOuvrir($('oMdp').value, blob); } catch (_) { libre('oGo'); $('oErr').textContent = 'Le coffre de cet appareil est illisible : efface-le, puis importe une sauvegarde ou ré-appaire tes machines.'; return; }
  libre('oGo');
  if (!r) {
    const e = essais(), n = e.n + 1; ecrire(LSE, JSON.stringify({ n, t: Date.now() }));
    $('oErr').textContent = n >= 5 ? `Mot de passe incorrect. Prochain essai possible dans ${dur(Math.min(30 * 2 ** (n - 5), 3600))}.` : n >= 3 ? `Mot de passe incorrect. Encore ${5 - n} essai${5 - n > 1 ? 's' : ''} avant un délai d’attente.` : 'Mot de passe incorrect.';
    $('oMdp').select(); return;
  }
  ecrire(LSE, null); $('oMdp').value = ''; coffre = r;
  await ouvert();
});
$('fImporter').addEventListener('submit', async ev => {
  ev.preventDefault();
  const l = lireLien($('iBlob').value);
  if (!l || l.type !== 'v') { $('iErr').textContent = 'Ce texte n’est pas un coffre complet : il doit contenir « av3. ».'; return; }
  occupe('iGo', 'Vérification…');
  let r = null;
  try { r = await AD3.coffreOuvrir($('iMdp').value, l.blob); } catch (_) { libre('iGo'); $('iErr').textContent = 'Coffre illisible : lien incomplet ?'; return; }
  libre('iGo');
  if (!r) { $('iErr').textContent = 'Mot de passe incorrect pour ce coffre.'; return; }
  $('iMdp').value = ''; $('iBlob').value = '';
  if (coffre) {
    let n = 0;
    for (const e of r.obj.m.filter(valide)) if (!entree(e.t)) { machines.push(Object.assign({}, e)); n++; }
    await preparerCles(); await enregistrer(); porte(null); restart();
    toast(n ? `${n} machine${n > 1 ? 's' : ''} ajoutée${n > 1 ? 's' : ''} au coffre.` : 'Ces machines étaient déjà dans le coffre.');
    return;
  }
  coffre = r; ecrire(LSE, null);
  if (!ecrire(LSV, l.blob)) toast('Impossible d’enregistrer le coffre sur cet appareil (navigation privée ?).');
  else toast('Coffre importé : même mot de passe que sur l’autre appareil.');
  await ouvert();
});
$('iRetour').addEventListener('click', () => { if (coffre) porte(null); else porte(lire(LSV) ? 'ouvrir' : 'creer'); });
$('wipeGo').addEventListener('click', () => { ecrire(LSV, null); ecrire(LSE, null); attente = attente && attente.type === 'a' ? attente : null; porte('creer'); toast('Coffre effacé de cet appareil.'); });
for (const el of document.querySelectorAll('[data-gate]')) el.addEventListener('click', () => porte(el.dataset.gate));
for (const el of document.querySelectorAll('[data-close]')) el.addEventListener('click', () => { $(el.dataset.close).hidden = true; });

$('fAjout').addEventListener('submit', ev => {
  ev.preventDefault();
  const l = lireLien($('ajoutIn').value);
  if (!l) { $('ajoutErr').textContent = 'Lien non reconnu : il doit contenir « #a=ad- » (appairage) ou « #v=av3. » (coffre).'; return; }
  $('dAjout').hidden = true; traiterLien(l);
});
$('scanBtn').addEventListener('click', scanner);
$('scanX').addEventListener('click', () => finScan());
$('addBtn').addEventListener('click', ouvrirAjout);
$('exportBtn').addEventListener('click', async () => {
  const blob = lire(LSV); if (!coffre || !blob) return;
  const lien = location.origin + location.pathname + '#v=' + blob;
  $('dExport').hidden = false; $('exportErr').textContent = '';
  $('exportCopy').onclick = async () => { try { await navigator.clipboard.writeText(lien); toast('Lien du coffre chiffré copié.'); } catch (_) { toast('Copie impossible sur ce navigateur.'); } };
  try { const qrcode = await charger('qrcode.js', 'qrcode'); const q = qrcode(0, 'L'); q.addData(lien); q.make(); $('exportQr').src = q.createDataURL(4, 4); }
  catch (_) { $('exportErr').textContent = 'QR code indisponible : copie le lien.'; }
});
$('pwBtn').addEventListener('click', () => { $('dMdp').hidden = false; $('mErr').textContent = ''; foc('mAct'); });
$('fMdp').addEventListener('submit', async ev => {
  ev.preventDefault();
  const a = $('mAct').value, n1 = $('mNew').value, n2 = $('mNew2').value, q = qualite(n1);
  if (q) { $('mErr').textContent = q; return; }
  if (n1 !== n2) { $('mErr').textContent = 'Les deux saisies du nouveau mot de passe diffèrent.'; return; }
  occupe('mGo', 'Vérification…');
  let r = null; try { r = await AD3.coffreOuvrir(a, lire(LSV)); } catch (_) { r = null; }
  if (!r || !coffre) { libre('mGo'); $('mErr').textContent = 'Mot de passe actuel incorrect.'; return; }
  coffre.c = await AD3.coffreNouveau(n1); await enregistrer(); libre('mGo');
  for (const id of ['mAct', 'mNew', 'mNew2']) $(id).value = '';
  $('dMdp').hidden = true;
  toast('Mot de passe changé. Refais une sauvegarde du coffre : l’ancienne reste liée à l’ancien mot de passe.');
});
$('lockNow').addEventListener('click', () => verrouiller('Console verrouillée.'));
$('pairRetry').addEventListener('click', () => { const e = entree(cur); if (e && e.pend) envoyerPair(e); });
$('pairDrop').addEventListener('click', () => { const e = entree(cur); if (e && e.pend) { abandonner(e); toast('Appairage abandonné.'); } });

$('sw').addEventListener('click', () => {
  if ($('sw').disabled) return;
  if (Date.now() < uiArm) { uiArm = 0; clearTimeout(armT); say('Ordre d’arrêt envoyé.'); send('ARRET'); return; }
  uiArm = Date.now() + 6000; clearTimeout(armT); armT = setTimeout(() => { uiArm = 0; render(false); }, 6000);
  say('Garde levée. Appuie à nouveau dans les 6 secondes pour arrêter la machine.'); render(false);
});
document.addEventListener('keydown', e => {
  if (e.key !== 'Escape') return;
  if (!$('scan').hidden) { finScan(); return; }
  for (const id of ['dAjout', 'dExport', 'dMdp']) $(id).hidden = true;
  if (uiArm) { uiArm = 0; render(false); }
});
$('fleet').addEventListener('click', e => {
  const el = e.target.closest('.mc'); if (!el) return;
  if (el.dataset.add) { ouvrirAjout(); return; }
  if (el.dataset.k !== cur) { cur = el.dataset.k; uiArm = 0; forgetArm = 0; enregistrer(); render(true); }
});
$('check').addEventListener('click', () => send('ETAT'));
$('cancel').addEventListener('click', () => send('ANNULER'));
$('forget').addEventListener('click', () => {
  if (!cur) return;
  if (Date.now() > forgetArm) { forgetArm = Date.now() + 4000; drawFoot(); setTimeout(drawFoot, 4100); return; }
  forgetArm = 0; const k = cur; machines = machines.filter(x => x.t !== k); K.delete(k); delete box[k];
  cur = (machines[0] || {}).t || ''; enregistrer(); toast('Machine retirée de ce coffre. Sa clé reste sur la machine : ré-appaire-la si besoin.'); restart();
});

/* Verrouillage automatique : 5 minutes sans activité, ou 30 secondes en arrière-plan. */
for (const t of ['pointerdown', 'keydown', 'touchstart', 'wheel']) addEventListener(t, () => { actif = Date.now(); }, { passive: true, capture: true });
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'hidden') { cache = Date.now(); return; }
  const absent = cache ? Date.now() - cache : 0; cache = 0;
  if (!coffre) return;
  if (absent > CACHE) { verrouiller('Verrouillée : la console est restée en arrière-plan.'); return; }
  actif = Date.now();
  if (machines.length) { pull('1h').then(() => render(true)); if (!es || es.readyState === 2) live(); }
});
addEventListener('pageshow', e => { if (e.persisted && coffre && Date.now() - actif > CACHE) verrouiller('Console verrouillée.'); });
setInterval(() => {
  if (coffre && Date.now() - actif > INACTIF) { verrouiller('Verrouillée après 5 minutes sans activité.'); return; }
  render(false);
  for (const e of machines) {
    const d = derive(e.t), b = d.b;
    if (d.mode === 'off' && d.armed && !b.tried.has(d.armed.id) && !b.pending && d.t > d.offAt + 40 && d.t < d.offAt + 900 && document.visibilityState === 'visible') { b.tried.add(d.armed.id); send('ETAT', { auto: true, verify: d.armed.id, key: e.t }); }
  }
}, 1000);

/* ---------- Démarrage ---------- */
(async () => {
  const hash = location.hash;
  if (hash) { try { history.replaceState(null, '', location.pathname + location.search); } catch (_) {} }
  if (!window.isSecureContext || !window.crypto || !crypto.subtle || !window.AD3) { porte('panne', { raison: 'Ce navigateur ne fournit pas le chiffrement nécessaire (page non sécurisée ou navigateur trop ancien).' }); return; }
  let ok = false; try { ok = await AD3.autotest(); } catch (_) { ok = false; }
  if (!ok) { porte('panne', { raison: 'L’auto-test du chiffrement a échoué sur ce navigateur : la console refuse de fonctionner plutôt que de risquer une erreur. Essaie un autre navigateur à jour.' }); return; }
  if (/iPhone|iPad/.test(navigator.userAgent) && !navigator.standalone) { $('tip').hidden = false; $('cIos').hidden = false; }
  const l = lireLien(hash), blob = lire(LSV);
  render(true);
  if (l && l.type === 'v' && !blob) { porte('importer', { blob: l.blob }); return; }
  attente = l;
  porte(blob ? 'ouvrir' : 'creer');
})();
})();
