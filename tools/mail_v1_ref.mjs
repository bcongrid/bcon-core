// Unabhaengige Referenz fuer den bcon-mail-Umschlag v1 (SPEZ bcon-mail §4a): eigene Noise-X-Umsetzung nach der
// Noise-Spezifikation (Rev. 34, §5 und §7), nur mit Node/OpenSSL (SHA-256, HMAC, ChaCha20-Poly1305) und
// @noble/curves (secp256k1-Punkte). Kein Code aus bcon-core.
// Schreibt
//   test/test_mail_blob/mail_v1.vectors.json   (fuer die App, M3)
//   test/test_mail_blob/vektoren.h             (fuer test_mail_blob, MSVC/ASan)
// Aufruf: NOBLE_DIR=<Ordner mit node_modules/@noble/curves> node tools/mail_v1_ref.mjs
import { createCipheriv, createDecipheriv, createHash, createHmac } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire((process.env.NOBLE_DIR || '.') + '/');
const { secp256k1 } = require('@noble/curves/secp256k1');

const B = (...t) => Buffer.concat(t.map(x => Buffer.from(x)));
const sha = (...t) => createHash('sha256').update(B(...t)).digest();
const hmac = (k, ...t) => createHmac('sha256', k).update(B(...t)).digest();
const hx = b => Buffer.from(b).toString('hex');

// ---- Noise-Bausteine (Spezifikation §4/§5)
const DH = (priv, pub33) => sha(secp256k1.getSharedSecret(priv, pub33, true));  // SHA-256(komprimierter Punkt)
const HKDF2 = (ck, ikm) => {
  const t = hmac(ck, ikm);
  const o1 = hmac(t, [1]);
  return [o1, hmac(t, o1, [2])];
};
const nonce = n => { const b = Buffer.alloc(12); b.writeBigUInt64LE(BigInt(n), 4); return b; };
const ENC = (k, n, ad, pt) => {
  const c = createCipheriv('chacha20-poly1305', k, nonce(n), { authTagLength: 16 });
  c.setAAD(ad, { plaintextLength: pt.length });
  return B(c.update(pt), c.final(), c.getAuthTag());
};
const DEC = (k, n, ad, ct) => {
  const d = createDecipheriv('chacha20-poly1305', k, nonce(n), { authTagLength: 16 });
  d.setAAD(ad, { plaintextLength: ct.length - 16 });
  d.setAuthTag(ct.subarray(ct.length - 16));
  return B(d.update(ct.subarray(0, ct.length - 16)), d.final());
};
class Sym {
  constructor(name, prolog) {
    const n = Buffer.from(name);
    this.h = n.length <= 32 ? B(n, Buffer.alloc(32 - n.length)) : sha(n);
    this.ck = this.h;
    this.k = null;
    this.n = 0;
    this.mix(prolog);
  }
  mix(d) { this.h = sha(this.h, d); }
  key(ikm) { [this.ck, this.k] = HKDF2(this.ck, ikm); this.n = 0; }
  enc(pt) { const c = ENC(this.k, this.n++, this.h, pt); this.mix(c); return c; }
  dec(ct) { const p = DEC(this.k, this.n++, this.h, ct); this.mix(ct); return p; }
}
const NAME = 'Noise_X_secp256k1_ChaChaPoly_SHA256';
const pub33 = priv => Buffer.from(secp256k1.getPublicKey(priv, true));

// X als Absender: <- s ; -> e, es, s, ss ; Nutzlast
function xSchreiben(sPriv, rs, ePriv, prolog, m) {
  const st = new Sym(NAME, prolog);
  st.mix(rs);
  const e = pub33(ePriv);
  st.mix(e);
  st.key(DH(ePriv, rs));
  const s = st.enc(pub33(sPriv));
  st.key(DH(sPriv, rs));
  return B(e, s, st.enc(m));
}
function xLesen(sPriv, prolog, msg) {
  const st = new Sym(NAME, prolog);
  st.mix(pub33(sPriv));
  const e = msg.subarray(0, 33);
  st.mix(e);
  st.key(DH(sPriv, e));
  const rs = st.dec(msg.subarray(33, 82));
  st.key(DH(sPriv, rs));
  return { rs, m: st.dec(msg.subarray(82)) };
}

// ---- Umschlag v1 (SPEZ §4a)
const N = secp256k1.CURVE.n;
const gerade = priv => {  // privater Schluessel zu 02‖x
  if (pub33(priv)[0] === 2) return Buffer.from(priv);
  const k = (N - BigInt('0x' + hx(priv))) % N;
  return Buffer.from(k.toString(16).padStart(64, '0'), 'hex');
};
const kopf = (art, zeit, pubE) => { const k = Buffer.alloc(14); k[0] = 1; k[1] = art; k.writeUInt32LE(zeit, 2); pubE.copy(k, 6, 0, 8); return k; };
const prologVon = k => B('bcon-mail-v1', k);
function siegeln(privA, pubE, art, zeit, ePriv, brief) {
  const k = kopf(art, zeit, pubE);
  return B(k, xSchreiben(privA, B([2], pubE), ePriv, prologVon(k), brief));
}
function oeffnen(privE, u) {
  const { rs, m } = xLesen(gerade(privE), prologVon(u.subarray(0, 14)), u.subarray(14));
  return { absender: rs.subarray(1), brief: m };
}

// ---- Faelle
const sk = s => sha('bcon-mail-v1-test:' + s);
const xonly = priv => pub33(priv).subarray(1);
const mitParitaet = (name, p) => { for (let i = 0; ; ++i) { const k = sk(name + i); if (pub33(k)[0] === p) return k; } };
const faelle = [
  ['beide gerade, kurzer Text', mitParitaet('a-gerade-', 2), mitParitaet('e-gerade-', 2), 1, 1792500000, Buffer.from('Hallo Welt')],
  ['Empfaenger ungerade', mitParitaet('a-gerade-', 2), mitParitaet('e-ungerade-', 3), 1, 1792500001, Buffer.from('Gruss aus dem Dach')],
  ['Absender ungerade', mitParitaet('a-ungerade-', 3), mitParitaet('e-gerade-', 2), 1, 1792500002, Buffer.from('b:con')],
  ['beide ungerade, leerer Brief', mitParitaet('a-ungerade-', 3), mitParitaet('e-ungerade-', 3), 1, 0, Buffer.alloc(0)],
  ['Art 2, 300 B', sk('a-lang'), sk('e-lang'), 2, 4294967295, Buffer.from([...Array(300).keys()].map(i => (i * 31 + 7) & 0xff))],
];
const out = { beschreibung: 'bcon-mail Umschlag v1 (SPEZ §4a, Noise_X_secp256k1_ChaChaPoly_SHA256), erzeugt von bcon-core tools/mail_v1_ref.mjs', gueltig: [], ungueltig: [] };
faelle.forEach(([name, privA, privE, art, zeit, brief], i) => {
  const ePriv = sk('e-fluechtig-' + i);
  const u = siegeln(privA, xonly(privE), art, zeit, ePriv, brief);
  if (u.length !== 112 + brief.length) throw new Error('Laenge');
  const o = oeffnen(privE, u);
  if (!o.brief.equals(brief) || !o.absender.equals(xonly(privA))) throw new Error('Rundlauf ' + name);
  out.gueltig.push({ name, priv_a: hx(privA), pub_a: hx(xonly(privA)), priv_e: hx(privE), pub_e: hx(xonly(privE)),
    e_priv: hx(ePriv), art, zeit, brief: hx(brief), umschlag: hx(u), kennung: hx(sha(u).subarray(0, 8)) });
});
// Ungueltige: muessen beim Oeffnen scheitern
const g = out.gueltig[1];
const u0 = Buffer.from(g.umschlag, 'hex');
const kipp = (pos) => { const u = Buffer.from(u0); u[pos] ^= 1; return u; };
const ungueltig = [
  ['Kopf geaendert (zeit, Prolog)', kipp(2), g.priv_e],
  ['e geaendert', kipp(20), g.priv_e],
  ['Absenderteil geaendert', kipp(50), g.priv_e],
  ['Absender-Tag geaendert', kipp(95), g.priv_e],
  ['Brief geaendert', kipp(100), g.priv_e],
  ['Brief-Tag geaendert', kipp(u0.length - 1), g.priv_e],
  ['falscher Empfaenger', u0, out.gueltig[0].priv_e],
  ['abgeschnitten', u0.subarray(0, u0.length - 1), g.priv_e],
];
for (const [name, u, privE] of ungueltig) {
  let ok = true;
  try { oeffnen(Buffer.from(privE, 'hex'), u); } catch { ok = false; }
  if (ok) throw new Error('haette scheitern muessen: ' + name);
  out.ungueltig.push({ name, priv_e: privE, umschlag: hx(u) });
}
writeFileSync('test/test_mail_blob/mail_v1.vectors.json', JSON.stringify(out, null, 1) + '\n');

const c = s => JSON.stringify(s);
let h = '// Erzeugt von tools/mail_v1_ref.mjs (unabhaengige Noise-X-Umsetzung). Nicht von Hand aendern.\n#pragma once\n#include <stdint.h>\n';
h += 'struct VGut { const char *name, *priv_a, *pub_a, *priv_e, *pub_e, *e_priv; uint8_t art; uint32_t zeit; const char *brief, *umschlag, *kennung; };\nstatic const VGut kGut[] = {\n';
for (const v of out.gueltig) h += `  {${c(v.name)}, ${c(v.priv_a)}, ${c(v.pub_a)}, ${c(v.priv_e)}, ${c(v.pub_e)}, ${c(v.e_priv)}, ${v.art}, ${v.zeit}u, ${c(v.brief)}, ${c(v.umschlag)}, ${c(v.kennung)}},\n`;
h += '};\nstruct VSchlecht { const char *name, *priv_e, *umschlag; };\nstatic const VSchlecht kSchlecht[] = {\n';
for (const v of out.ungueltig) h += `  {${c(v.name)}, ${c(v.priv_e)}, ${c(v.umschlag)}},\n`;
h += '};\n';
writeFileSync('test/test_mail_blob/vektoren.h', h);
console.log(`${out.gueltig.length} gueltig, ${out.ungueltig.length} ungueltig geschrieben`);
