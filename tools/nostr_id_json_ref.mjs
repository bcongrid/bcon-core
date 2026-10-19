// Referenz fuer test_nostr_event (nostr_id_json): empfangene Events mit nicht-kanonischer Maskierung (\uXXXX,
// Surrogate, \/ , andere Feldreihenfolge, viele Tag-Werte) und die ID nach NIP-01, gerechnet mit Node
// (JSON.parse + JSON.stringify([0,pubkey,created_at,kind,tags,content]) + SHA-256). Unabhaengig von bcon-core.
// Aufruf: node tools/nostr_id_json_ref.mjs
import { createHash } from 'node:crypto';

const pk = '0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20';
const faelle = [
  // 1: Unicode als \u, Surrogatpaar, Steuerzeichen-Escapes, \/ im Tag, Felder in anderer Reihenfolge
  `{"content":"Gr\\u00fc\\u00dfe \\"Welt\\"\\n\\t\\ud83d\\ude00 \\\\ Ende","kind":4434,"tags":[["t","a\\/b"],["e","abc"],["x","1","2","3","4","5","6","7"]],"created_at":1792355025,"pubkey":"${pk}","id":"egal","sig":"egal"}`,
  // 2: leere Tags und leerer Inhalt
  `{"id":"x","pubkey":"${pk}","created_at":0,"kind":1,"tags":[],"content":"","sig":"y"}`,
  // 3: rohes UTF-8 und leerer Tag-Wert, Tag mit einem Wert
  `{"id":"x","pubkey":"${pk}","created_at":1700000000,"kind":30000,"tags":[["d",""],["n"]],"content":"äöü €","sig":"y"}`,
];
for (const f of faelle) {
  const e = JSON.parse(f);
  const id = createHash('sha256').update(JSON.stringify([0, e.pubkey, e.created_at, e.kind, e.tags, e.content])).digest('hex');
  console.log(JSON.stringify(f));
  console.log(`  -> ${id}`);
}
