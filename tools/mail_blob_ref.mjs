// Referenz fuer test_mail_blob (SPEZ bcon-mail §4): rechnet mit Node/OpenSSL (secp256k1-ECDH, HKDF-SHA256,
// AES-256-CCM mit Tag 8) und gibt die Testvektoren als C-Felder aus. Unabhaengig von bcon-core.
// Aufruf: node tools/mail_blob_ref.mjs
import { createCipheriv, createECDH, createHash, hkdfSync } from 'node:crypto';

const hex = b => Buffer.from(b).toString('hex');
const c = (name, b) => {
  const h = hex(b).match(/../g) || [];
  const z = [];
  for (let i = 0; i < h.length; i += 16) z.push('    ' + h.slice(i, i + 16).map(x => '0x' + x).join(', ') + ',');
  console.log(`const uint8_t ${name}[${h.length}] = {\n${z.join('\n')}\n};`);
};
const sha = s => createHash('sha256').update(s).digest();
const ccm = (k, n, aad, pt) => {
  const ci = createCipheriv('aes-256-ccm', k, n, { authTagLength: 8 });
  if (aad.length) ci.setAAD(aad, { plaintextLength: pt.length });
  else ci.setAAD(Buffer.alloc(0), { plaintextLength: pt.length });
  return Buffer.concat([ci.update(pt), ci.final(), ci.getAuthTag()]);
};

// 1) AES-256-CCM: kurze AAD, lange AAD (mehrere Bloecke, wie der Aussenkopf), ohne AAD, laengerer Klartext
const key = Buffer.from([...Array(32).keys()]);
const nonce = Buffer.from([...Array(12).keys()].map(i => 0x10 + i));
const aad1 = Buffer.from('bcon');
const pt1 = Buffer.from('Hallo Welt');
const aad2 = Buffer.from([...Array(86).keys()].map(i => (i * 7) & 0xff));
const pt2 = Buffer.from([...Array(40).keys()].map(i => (i * 13 + 1) & 0xff));
const pt3 = Buffer.from('b:con-Mail ueber mehrere AES-Bloecke hinweg, damit der Zaehler weiterlaeuft.');
console.log('// AES-256-CCM (Node/OpenSSL)');
c('kKey', key); c('kNonce', nonce);
c('kAad1', aad1); c('kPt1', pt1); c('kCt1', ccm(key, nonce, aad1, pt1));
c('kAad2', aad2); c('kPt2', pt2); c('kCt2', ccm(key, nonce, aad2, pt2));
c('kPt3', pt3); c('kCt3', ccm(key, nonce, Buffer.alloc(0), pt3));

// 2) K aus beiden Richtungen
const privA = sha('bcon-mail-test-a'), privE = sha('bcon-mail-test-e');
const ea = createECDH('secp256k1'); ea.setPrivateKey(privA);
const ee = createECDH('secp256k1'); ee.setPrivateKey(privE);
const pubA = ea.getPublicKey(null, 'compressed').subarray(1), pubE = ee.getPublicKey(null, 'compressed').subarray(1);
const x = ea.computeSecret(Buffer.concat([Buffer.from([2]), pubE]));  // x-only: Paritaet egal fuer die x-Koordinate
const x2 = ee.computeSecret(Buffer.concat([Buffer.from([2]), pubA]));
if (!x.equals(x2)) throw new Error('ECDH ungleich');
const K = Buffer.from(hkdfSync('sha256', x, Buffer.from('bcon-mail-v1'), Buffer.concat([pubA, pubE]), 32));
console.log('// K = HKDF-SHA256(ECDH_x, "bcon-mail-v1", pubA||pubE)');
c('kPrivA', privA); c('kPrivE', privE); c('kPubA', pubA); c('kPubE', pubE); c('kK', K);

// 3) Kennung
const u = Buffer.concat([Buffer.from([1, 1]), Buffer.from([0x10, 0x20, 0x30, 0x40]), pubE.subarray(0, 8), pt2]);
c('kUmschlag', u); c('kKennung', sha(u).subarray(0, 8));
