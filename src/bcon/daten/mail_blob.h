// bcon_core/mail_blob: Bausteine des bcon-mail-Umschlags (SPEZ bcon-mail §4, Apache-2.0), 19.10.2026.
// Gebaut ist, was nicht vom offenen Punkt "versiegelter Absender" (§4a, wartet auf die Nutzerin) abhaengt:
//   - Schluessel K = HKDF-SHA256(ECDH_x(priv, pub_ander), salt = "bcon-mail-v1", info = pub_A ‖ pub_E), 32 Byte.
//     ECDH_x ist die rohe x-Koordinate des gemeinsamen Punkts; alle Schluessel x-only (32 B) wie bei Nostr. Der
//     Absender rechnet mit (priv_A, pub_E), der Empfaenger mit (priv_E, pub_A); K ist gleich.
//   - Verschluesselung AES-256-CCM, Nonce 12, Tag 8 (krypto/aes_ccm.h), AAD = Aussenkopf.
//   - Kennung fuer Doppelte: SHA-256(ganzer Umschlag)[0..8].
// Testvektoren: tools/mail_blob_ref.mjs (Node/OpenSSL) gegen test/test_mail_blob.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace bcon {
namespace mail {

constexpr char kSalz[] = "bcon-mail-v1";

bool schluessel(const uint8_t priv[32], const uint8_t pub_ander[32], const uint8_t pub_a[32], const uint8_t pub_e[32],
                uint8_t k[32]);
void kennung(const uint8_t* umschlag, size_t n, uint8_t out[8]);

}  // namespace mail
}  // namespace bcon
