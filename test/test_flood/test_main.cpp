// Kern-Test espnow/flood am PC: simuliertes Funknetz (Kette, Stern, Vollvermaschung) mit Zeitachse.
// Rahmen der Simulation: [origin u32][seq u32][hops u8]. Jeder Sendevorgang erreicht alle Nachbarn nach 1 ms.
#include <stdio.h>
#include <string.h>
#include <unity.h>

#include <algorithm>
#include <vector>

#include <bcon/funk/flood.h>

using namespace bcon;

namespace {

struct Net;
struct Node {
  Net* net;
  int id;
  Flood f;
  int delivered = 0;  // an die Anwendung gegebene (neue) Rahmen
};
struct Ev {
  uint32_t t;
  int to;
  std::vector<uint8_t> data;
};
struct Net {
  std::vector<Node*> nodes;
  std::vector<std::vector<int>> adj;
  std::vector<Ev> q;
  uint32_t now = 0;
  uint32_t tx = 0;  // Funksendungen gesamt
};

uint32_t g_rng = 12345;
uint32_t rnd() { return g_rng = g_rng * 1103515245u + 12345u; }

void radio_send(const uint8_t* d, size_t n, void* ctx) {
  Node* me = static_cast<Node*>(ctx);
  Net* net = me->net;
  ++net->tx;
  for (int nb : net->adj[me->id]) net->q.push_back({net->now + 1, nb, std::vector<uint8_t>(d, d + n)});
}

void receive(Node* n, const std::vector<uint8_t>& d) {
  FloodMsg m{};
  memcpy(&m.origin, d.data(), 4);
  memcpy(&m.seq, d.data() + 4, 4);
  m.hops = d[8];
  m.data = d.data();
  m.len = d.size();
  std::vector<uint8_t> rel = d;
  rel[8] = static_cast<uint8_t>(m.hops + 1);
  if (n->f.on_receive(m, rel.data(), rel.size(), n->net->now) == Flood::kFresh) ++n->delivered;
}

void originate(Net& net, int from, uint32_t origin, uint32_t seq) {
  uint8_t d[9];
  memcpy(d, &origin, 4);
  memcpy(d + 4, &seq, 4);
  d[8] = 0;
  net.nodes[from]->f.note_own(origin, seq);
  radio_send(d, sizeof d, net.nodes[from]);
}

void run(Net& net, uint32_t until) {
  while (net.now < until) {
    // faellige Empfaenge in Zeitreihenfolge
    std::stable_sort(net.q.begin(), net.q.end(), [](const Ev& a, const Ev& b) { return a.t < b.t; });
    while (!net.q.empty() && net.q.front().t <= net.now) {
      Ev e = net.q.front();
      net.q.erase(net.q.begin());
      receive(net.nodes[e.to], e.data);
    }
    for (Node* n : net.nodes) n->f.loop(net.now);
    ++net.now;
  }
}

Net* make(int n, FloodParams p) {
  Net* net = new Net();
  net->adj.resize(n);
  for (int i = 0; i < n; ++i) {
    Node* nd = new Node();
    nd->net = net;
    nd->id = i;
    TEST_ASSERT_TRUE(nd->f.begin(8, 250, 256, p, radio_send, nd, rnd));
    net->nodes.push_back(nd);
  }
  return net;
}
void link(Net* net, int a, int b) {
  net->adj[a].push_back(b);
  net->adj[b].push_back(a);
}
void drop(Net* net) {
  for (Node* n : net->nodes) delete n;
  delete net;
}

}  // namespace

void setUp() {}
void tearDown() {}

// Kette 0-1-...-9, TTL 7: Knoten 1..8 bekommen den Rahmen (Knoten k empfaengt mit hops = k-1).
void test_chain_ttl() {
  FloodParams p;
  Net* net = make(10, p);
  for (int i = 0; i < 9; ++i) link(net, i, i + 1);
  originate(*net, 0, 0xA0, 1);
  run(*net, 5000);
  for (int i = 1; i <= 8; ++i) TEST_ASSERT_EQUAL_INT_MESSAGE(1, net->nodes[i]->delivered, "Kette: Zustellung");
  TEST_ASSERT_EQUAL_INT(0, net->nodes[9]->delivered);
  TEST_ASSERT_EQUAL_UINT32(1, net->nodes[8]->f.stats().ttl_end);
  TEST_ASSERT_EQUAL_INT(0, net->nodes[0]->delivered);  // eigenes Echo nicht zustellen
  drop(net);
}

// Kette mit grosser TTL: alle erreicht, jeder Zwischenknoten leitet genau einmal weiter.
void test_chain_full() {
  FloodParams p;
  p.ttl = 20;
  Net* net = make(10, p);
  for (int i = 0; i < 9; ++i) link(net, i, i + 1);
  originate(*net, 0, 0xA0, 2);
  run(*net, 5000);
  for (int i = 1; i < 10; ++i) TEST_ASSERT_EQUAL_INT(1, net->nodes[i]->delivered);
  TEST_ASSERT_EQUAL_UINT32(1 + 9, net->tx);  // Ursprung + jeder der 9 einmal (auch das Ende, sein Relay hoert nur 8)
  drop(net);
}

// Stern: Mitte 0, Blaetter 1..9 hoeren sich nicht. Ein Blatt sendet: Mitte leitet einmal weiter, alle erreicht.
void test_star() {
  FloodParams p;
  Net* net = make(10, p);
  for (int i = 1; i < 10; ++i) link(net, 0, i);
  originate(*net, 3, 0xB3, 1);
  run(*net, 5000);
  for (int i = 0; i < 10; ++i)
    if (i != 3) TEST_ASSERT_EQUAL_INT(1, net->nodes[i]->delivered);
  TEST_ASSERT_EQUAL_UINT32(1, net->nodes[0]->f.stats().relayed);
  drop(net);
}

// Vollvermaschung (Stadt): alle hoeren alle. Mit K = 2 sparen die meisten ihr Relay; ohne K leiten alle weiter.
void test_clique_suppression() {
  FloodParams p;
  Net* net = make(10, p);
  for (int i = 0; i < 10; ++i)
    for (int j = i + 1; j < 10; ++j) link(net, i, j);
  originate(*net, 0, 0xC0, 1);
  run(*net, 5000);
  uint32_t relayed = 0, suppressed = 0;
  for (Node* n : net->nodes) relayed += n->f.stats().relayed, suppressed += n->f.stats().suppressed;
  for (int i = 1; i < 10; ++i) TEST_ASSERT_EQUAL_INT(1, net->nodes[i]->delivered);
  TEST_ASSERT_TRUE_MESSAGE(relayed <= 3, "K=2: hoechstens wenige Relays");
  TEST_ASSERT_EQUAL_UINT32(9, relayed + suppressed);
  drop(net);

  p.dup_k = 0;  // ohne Unterdrueckung
  net = make(10, p);
  for (int i = 0; i < 10; ++i)
    for (int j = i + 1; j < 10; ++j) link(net, i, j);
  originate(*net, 0, 0xC0, 1);
  run(*net, 5000);
  relayed = 0;
  for (Node* n : net->nodes) relayed += n->f.stats().relayed;
  TEST_ASSERT_EQUAL_UINT32(9, relayed);
  drop(net);
}

// Filter (Routing des Projekts): Knoten 2 leitet nie weiter -> Kette bricht dort ab.
bool no_relay(const FloodMsg&, void*) { return false; }
void test_filter() {
  FloodParams p;
  Net* net = make(5, p);
  for (int i = 0; i < 4; ++i) link(net, i, i + 1);
  net->nodes[2]->f.set_filter(no_relay, nullptr);
  originate(*net, 0, 0xD0, 1);
  run(*net, 5000);
  TEST_ASSERT_EQUAL_INT(1, net->nodes[2]->delivered);
  TEST_ASSERT_EQUAL_INT(0, net->nodes[3]->delivered);
  TEST_ASSERT_EQUAL_UINT32(1, net->nodes[2]->f.stats().filtered);
  drop(net);
}

// Puffer voll: mehr gleichzeitige neue Rahmen als Plaetze -> Ueberlauf wird gezaehlt, nichts haengt.
void test_buffer_full() {
  FloodParams p;
  Flood f;
  int sent = 0;
  TEST_ASSERT_TRUE(f.begin(2, 32, 64, p, [](const uint8_t*, size_t, void* c) { ++*static_cast<int*>(c); }, &sent, rnd));
  uint8_t d[9] = {};
  for (uint32_t s = 1; s <= 5; ++s) {
    FloodMsg m{0xE0, s, 0, d, sizeof d};
    TEST_ASSERT_EQUAL(Flood::kFresh, f.on_receive(m, d, sizeof d, 0));
  }
  TEST_ASSERT_EQUAL_UINT32(2, f.stats().scheduled);
  TEST_ASSERT_EQUAL_UINT32(3, f.stats().full);
  f.loop(1000);
  TEST_ASSERT_EQUAL_INT(2, sent);
  TEST_ASSERT_EQUAL_UINT32(0, f.pending());
  FloodMsg again{0xE0, 3, 1, d, sizeof d};
  TEST_ASSERT_EQUAL(Flood::kDuplicate, f.on_receive(again, d, sizeof d, 1000));
}

// Jitter: nichts vor jitter_min, alles bis jitter_max gesendet (auch ueber den millis-Ueberlauf).
void test_jitter_window() {
  FloodParams p;
  Flood f;
  int sent = 0;
  TEST_ASSERT_TRUE(f.begin(8, 32, 64, p, [](const uint8_t*, size_t, void* c) { ++*static_cast<int*>(c); }, &sent, rnd));
  uint8_t d[9] = {};
  uint32_t t0 = 0xFFFFFF00u;  // kurz vor dem Ueberlauf
  for (uint32_t s = 1; s <= 8; ++s) {
    FloodMsg m{0xF0, s, 0, d, sizeof d};
    f.on_receive(m, d, sizeof d, t0);
  }
  f.loop(t0 + p.jitter_min_ms - 1);
  TEST_ASSERT_EQUAL_INT(0, sent);
  f.loop(t0 + p.jitter_max_ms);
  TEST_ASSERT_EQUAL_INT(8, sent);
}


// Option rssi_staffel (Standard aus): schwacher Empfang leitet frueh weiter, starker spaet; Schwelle "nah".
static int g_sent_rssi = 0;
static uint32_t g_last_send = 0;
static uint32_t g_jetzt = 0;
void test_rssi_staffel() {
  FloodParams p;
  TEST_ASSERT_FALSE(p.rssi_staffel);  // Standard: aus (talk, Funknoten unveraendert)
  p.rssi_staffel = true;
  p.jitter_min_ms = 50;
  p.jitter_max_ms = 210;
  uint8_t d[9] = {};
  // je Fall eine frische Instanz: Zeitpunkt der Sendung messen
  auto sendzeit = [&](int8_t rssi) -> uint32_t {
    Flood f;
    g_sent_rssi = 0;
    TEST_ASSERT_TRUE(f.begin(4, 32, 64, p, [](const uint8_t*, size_t, void*) { ++g_sent_rssi; g_last_send = g_jetzt; },
                             nullptr, rnd));
    FloodMsg m{0xA0, 1, 0, d, sizeof d, rssi};
    f.on_receive(m, d, sizeof d, 0);
    for (g_jetzt = 0; g_jetzt <= 400 && !g_sent_rssi; ++g_jetzt) f.loop(g_jetzt);
    TEST_ASSERT_EQUAL_INT(1, g_sent_rssi);
    return g_last_send;
  };
  uint32_t weit = sendzeit(-95), mitte = sendzeit(-65), nah = sendzeit(-40);
  TEST_ASSERT_TRUE(weit >= 50 && weit <= 50 + 20);     // Spanne 160, Streuung bis 20
  TEST_ASSERT_TRUE(mitte >= 50 + 80 && mitte <= 50 + 100);
  TEST_ASSERT_TRUE(nah >= 50 + 160 && nah <= 210);
  TEST_ASSERT_TRUE(weit < mitte && mitte < nah);
  // ohne RSSI (0): wie ohne Option im Fenster
  uint32_t ohne = sendzeit(0);
  TEST_ASSERT_TRUE(ohne >= 50 && ohne <= 210);
  // Schwelle: sehr nah empfangen -> nicht weiterleiten
  p.rssi_schwelle = -35;
  Flood f;
  TEST_ASSERT_TRUE(f.begin(4, 32, 64, p, [](const uint8_t*, size_t, void*) {}, nullptr, rnd));
  FloodMsg m{0xA1, 1, 0, d, sizeof d, -30};
  TEST_ASSERT_EQUAL(Flood::kFresh, f.on_receive(m, d, sizeof d, 0));
  TEST_ASSERT_EQUAL_UINT32(1, f.stats().nah);
  TEST_ASSERT_EQUAL_UINT32(0, f.stats().scheduled);
}

int main(int, char**) {
  UNITY_BEGIN();
  RUN_TEST(test_chain_ttl);
  RUN_TEST(test_chain_full);
  RUN_TEST(test_star);
  RUN_TEST(test_clique_suppression);
  RUN_TEST(test_filter);
  RUN_TEST(test_buffer_full);
  RUN_TEST(test_jitter_window);
  RUN_TEST(test_rssi_staffel);
  return UNITY_END();
}
