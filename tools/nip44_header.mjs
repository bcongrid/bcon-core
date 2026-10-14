// Erzeugt test/test_nip44/vektoren.h aus der offiziellen Vektordatei test/test_nip44/nip44.vectors.json
// (paulmillr/nip44). Klartexte als Hex (UTF-8), damit der C++-Compiler keine Kodierung raten muss.
// Aufruf: node tools/nip44_header.mjs
import { readFileSync, writeFileSync } from 'node:fs';
const v = JSON.parse(readFileSync('test/test_nip44/nip44.vectors.json', 'utf8')).v2;
const hx = (s) => Buffer.from(s, 'utf8').toString('hex');
const c = (s) => JSON.stringify(s);  // gueltiger C-String fuer Hex/Base64/ASCII
let o = '// Erzeugt von tools/nip44_header.mjs aus nip44.vectors.json (paulmillr/nip44). Nicht von Hand aendern.\n#pragma once\n';
o += 'struct VKonv { const char *sk, *pk, *ck; };\nstatic const VKonv kKonv[] = {\n';
for (const e of v.valid.get_conversation_key) o += `  {${c(e.sec1)}, ${c(e.pub2)}, ${c(e.conversation_key)}},\n`;
o += '};\nstruct VKonvUng { const char *sk, *pk; };\nstatic const VKonvUng kKonvUngueltig[] = {\n';
for (const e of v.invalid.get_conversation_key) o += `  {${c(e.sec1)}, ${c(e.pub2)}},\n`;
o += `};\nstatic const char* kMkCk = ${c(v.valid.get_message_keys.conversation_key)};\n`;
o += 'struct VMk { const char *nonce, *key, *cnonce, *hmac; };\nstatic const VMk kMk[] = {\n';
for (const e of v.valid.get_message_keys.keys) o += `  {${c(e.nonce)}, ${c(e.chacha_key)}, ${c(e.chacha_nonce)}, ${c(e.hmac_key)}},\n`;
o += '};\nstruct VEnc { const char *sk1, *sk2, *ck, *nonce, *pt_hex, *nutzlast; };\nstatic const VEnc kEnc[] = {\n';
for (const e of v.valid.encrypt_decrypt) o += `  {${c(e.sec1)}, ${c(e.sec2)}, ${c(e.conversation_key)}, ${c(e.nonce)},\n   ${c(hx(e.plaintext))},\n   ${c(e.payload)}},\n`;
o += '};\nstruct VLang { const char *ck, *nonce, *muster_hex; unsigned wdh; const char *pt_sha, *nutz_sha; };\nstatic const VLang kLang[] = {\n';
for (const e of v.valid.encrypt_decrypt_long_msg) o += `  {${c(e.conversation_key)}, ${c(e.nonce)}, ${c(hx(e.pattern))}, ${e.repeat}, ${c(e.plaintext_sha256)}, ${c(e.payload_sha256)}},\n`;
o += '};\nstruct VDec { const char *ck, *nutzlast_hex; const char* notiz; };\nstatic const VDec kDecUngueltig[] = {\n';
for (const e of v.invalid.decrypt) o += `  {${c(e.conversation_key)}, ${c(hx(e.payload))}, ${c(e.note)}},\n`;
o += '};\n';
writeFileSync('test/test_nip44/vektoren.h', o);
console.log('vektoren.h:', v.valid.get_conversation_key.length, 'Konv,', v.invalid.get_conversation_key.length, 'ungueltig,',
  v.valid.get_message_keys.keys.length, 'Mk,', v.valid.encrypt_decrypt.length, 'Enc,', v.valid.encrypt_decrypt_long_msg.length,
  'lang,', v.invalid.decrypt.length, 'Dec ungueltig');
