// Erzeugt C++-Testdaten fuer test_nip44 aus den offiziellen Eingaben (paulmillr/nip44, v2.valid.encrypt_decrypt 1-3)
// mit der unabhaengigen Referenz (nip44_ref.mjs-Logik). Ausgabe: C-Initialisierer.
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
const require = createRequire(process.env.NOBLE_DIR + '/');
const { secp256k1 } = require('@noble/curves/secp256k1');
const faelle = [
  ['0000000000000000000000000000000000000000000000000000000000000001',
   '0000000000000000000000000000000000000000000000000000000000000002',
   '0000000000000000000000000000000000000000000000000000000000000001', 'a'],
  ['0000000000000000000000000000000000000000000000000000000000000002',
   '0000000000000000000000000000000000000000000000000000000000000001',
   'f00000000000000000000000000000f00000000000000000000000000000000f', '\u{1F355}\u{1FAC3}'],
  ['5c0c523f52a5b6fad39ed2403092df8cebc36318b39383bca6c00808626fab3a',
   '4b22aa260e4acb7021e32f38a6cdf4b673c6a277755bfce287e370c924dc936d',
   'b635236c42db20f021bb8d1cdff5ca75dd1a0cc72ea742ad750f33010b24f73b',
   '表ポあA鷗ŒéＢ逍Üßªąñ丂㐀\u{20000}'],
];
for (const [s1, s2, nonce, text] of faelle) {
  const pub2 = Buffer.from(secp256k1.getPublicKey(s2, true)).toString('hex').slice(2);
  const [ck, payload] = execFileSync('node', ['tools/nip44_ref.mjs', s1, pub2, nonce, text]).toString().trim().split('\n');
  console.log(`  {"${s1}", "${pub2}", "${ck}", "${nonce}", "${Buffer.from(text, 'utf8').toString('hex')}",\n   "${payload}"},`);
}
