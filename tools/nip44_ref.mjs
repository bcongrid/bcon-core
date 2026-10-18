// Unabhaengige NIP-44-v2-Gegenrechnung (Node + @noble/curves + @noble/hashes + Node-ChaCha20), um bcon/nip44 gegen
// einen anderen Software-Stapel zu pruefen. Aufruf (noble aus bcon-relay/tools/relay):
//   node tools/nip44_ref.mjs <sec1 hex> <pub2 xonly hex> <nonce hex> <klartext>
// Ausgabe: conversation_key und payload (je eine Zeile).
import { createCipheriv } from 'node:crypto';
import { createRequire } from 'node:module';
const require = createRequire(process.env.NOBLE_DIR + '/');
const { secp256k1 } = require('@noble/curves/secp256k1');
const { extract, expand } = require('@noble/hashes/hkdf');
const { hmac } = require('@noble/hashes/hmac');
const { sha256 } = require('@noble/hashes/sha256');

const [sec, pub, nonceHex, text] = process.argv.slice(2);
const h2b = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const shared = secp256k1.getSharedSecret(h2b(sec), h2b('02' + pub)).slice(1, 33);
const ck = extract(sha256, shared, new TextEncoder().encode('nip44-v2'));
const nonce = h2b(nonceHex);
const keys = expand(sha256, ck, nonce, 76);
const ckey = keys.slice(0, 32), cnonce = keys.slice(32, 44), hkey = keys.slice(44, 76);
const pt = new TextEncoder().encode(text);
const padLen = (n) => {
  if (n <= 32) return 32;
  const next = 1 << (Math.floor(Math.log2(n - 1)) + 1);
  const chunk = next <= 256 ? 32 : next / 8;
  return chunk * (Math.floor((n - 1) / chunk) + 1);
};
const padded = new Uint8Array(2 + padLen(pt.length));
padded[0] = pt.length >> 8;
padded[1] = pt.length & 255;
padded.set(pt, 2);
const iv = new Uint8Array(16);  // Node: 4 Byte Zaehler (LE, 0) + 12 Byte Nonce
iv.set(cnonce, 4);
const c = createCipheriv('chacha20', ckey, iv);
const ct = Buffer.concat([c.update(padded), c.final()]);
const mac = hmac(sha256, hkey, Buffer.concat([nonce, ct]));
const payload = Buffer.concat([Buffer.from([2]), nonce, ct, mac]).toString('base64');
console.log(Buffer.from(ck).toString('hex'));
console.log(payload);
