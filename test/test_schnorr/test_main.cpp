// Kern-Test schnorr: BIP-340-Testvektoren 0 und 1 (bitcoin/bips bip-0340/test-vectors.csv), Pruefen und Signieren,
// Manipulation von Nachricht, Signatur und Schluessel muss scheitern.
#include <string.h>
#include <unity.h>

#include <bcon/krypto/schnorr.h>

void setUp() {}
void tearDown() {}

static void hex(const char* s, uint8_t* out, size_t n) {
  for (size_t i = 0; i < n; ++i) {
    auto v = [](char c) { return c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10; };
    out[i] = static_cast<uint8_t>(v(s[2 * i]) << 4 | v(s[2 * i + 1]));
  }
}

struct Vektor {
  const char *sk, *pk, *aux, *msg, *sig;
};
static const Vektor kV[] = {
    {"0000000000000000000000000000000000000000000000000000000000000003",
     "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
     "0000000000000000000000000000000000000000000000000000000000000000",
     "0000000000000000000000000000000000000000000000000000000000000000",
     "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA8215"
     "25F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0"},
    {"B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF",
     "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
     "0000000000000000000000000000000000000000000000000000000000000001",
     "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
     "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE3341"
     "8906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A"},
};

void test_pruefen() {
  for (const auto& v : kV) {
    uint8_t pk[32], msg[32], sig[64];
    hex(v.pk, pk, 32);
    hex(v.msg, msg, 32);
    hex(v.sig, sig, 64);
    TEST_ASSERT_TRUE(bcon::schnorr_pruefen(pk, msg, sig));
    msg[0] ^= 1;
    TEST_ASSERT_FALSE(bcon::schnorr_pruefen(pk, msg, sig));
    msg[0] ^= 1;
    sig[63] ^= 0x80;
    TEST_ASSERT_FALSE(bcon::schnorr_pruefen(pk, msg, sig));
    sig[63] ^= 0x80;
    pk[5] ^= 2;
    TEST_ASSERT_FALSE(bcon::schnorr_pruefen(pk, msg, sig));
  }
}

void test_signieren() {
  for (const auto& v : kV) {
    uint8_t sk[32], pk[32], aux[32], msg[32], sig[64], soll[64], pk_out[32];
    hex(v.sk, sk, 32);
    hex(v.pk, pk, 32);
    hex(v.aux, aux, 32);
    hex(v.msg, msg, 32);
    hex(v.sig, soll, 64);
    TEST_ASSERT_TRUE(bcon::schnorr_signieren(sk, msg, aux, sig, pk_out));
    TEST_ASSERT_EQUAL_MEMORY(soll, sig, 64);  // deterministisch bei gleichem aux
    TEST_ASSERT_EQUAL_MEMORY(pk, pk_out, 32);
  }
  uint8_t null[32] = {0}, msg[32] = {0}, sig[64];
  TEST_ASSERT_FALSE(bcon::schnorr_signieren(null, msg, nullptr, sig));  // sk = 0 ist ungueltig
}

int main() {
  UNITY_BEGIN();
  RUN_TEST(test_pruefen);
  RUN_TEST(test_signieren);
  return UNITY_END();
}
