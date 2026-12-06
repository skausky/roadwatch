// Host tests for the RoadWatch alert policy — no board needed.
//
//   g++ -std=c++17 -Wall -Isrc/raw test_host/test_replay.cpp -o /tmp/rw_test && /tmp/rw_test
//
// Replays survey lines (locations and names removed) from the 2026-10-01 drive through the same policy
// functions the firmware uses (rw_policy.h, rw_roadsig.h, surveil_ouis.h):
// sniffer admission -> category -> first-send decision. The BLE transport
// (outbox, mbuf check) is firmware-only and not covered here.

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include "rw_policy.h"
#include "rw_roadsig.h"

static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

// The two lines from scan_results.txt (survey records, as the phone logged them).
static const char* DG_RING =
  R"({"ts":"2026-10-01T19:44:13.955Z","lat":null,"lon":null,"d":{"sv":"new","b":"A","t":1270,"s":"w","a":"00-30-44-0d-e0-13","r":-94,"br":-94,"n":1,"t0":1270,"t1":1270,"v":"Cradlepoint","la":0,"ch":"6","k":"bcn","ss":"TWN Ring"}})";
static const char* TRANSIT_BUS =
  R"({"ts":"2026-10-01T19:28:20.507Z","lat":null,"lon":null,"d":{"sv":"new","b":"A","t":320,"s":"w","a":"00-30-44-0d-e0-12","r":-95,"br":-95,"n":1,"t0":320,"t1":320,"v":"Cradlepoint","la":0,"ch":"6","k":"bcn"}})";
static const char* TRANSIT_SIBLING =
  R"({"ts":"2026-10-01T19:28:20.863Z","lat":null,"lon":null,"d":{"sv":"new","b":"A","t":320,"s":"w","a":"06-30-44-0d-e0-12","r":-95,"br":-95,"n":1,"t0":320,"t1":320,"la":1,"ch":"6","k":"bcn","ss":"Free WIFI on Transit"}})";

struct Frame { uint8_t mac[6]; int rssi; char ssid[33]; bool probeReq; };

static bool jsonStr(const char* line, const char* key, char* out, size_t cap) {
  char pat[16]; std::snprintf(pat, sizeof(pat), "\"%s\":\"", key);
  const char* p = std::strstr(line, pat);
  if (!p) { out[0] = '\0'; return false; }
  p += std::strlen(pat);
  size_t o = 0;
  while (*p && *p != '"' && o + 1 < cap) out[o++] = *p++;
  out[o] = '\0';
  return true;
}

static Frame parse(const char* line) {
  Frame f{};
  char a[18], k[16];
  jsonStr(line, "a", a, sizeof(a));
  for (int i = 0; i < 6; i++) f.mac[i] = (uint8_t)std::strtol(a + 3 * i, nullptr, 16);
  const char* r = std::strstr(line, "\"r\":");
  f.rssi = r ? std::atoi(r + 4) : -100;
  jsonStr(line, "ss", f.ssid, sizeof(f.ssid));
  jsonStr(line, "k", k, sizeof(k));
  f.probeReq = std::strstr(k, "prq") != nullptr;
  return f;
}

struct Detection { bool emitted; int8_t cat; const char* label; };

// What the firmware does with one heard frame, first sighting, under a busy
// alert queue (200 of 256 slots used — streaming Ring cameras nearby).
static Detection process(const Frame& f, unsigned queueUsed = 200) {
  Detection d{false, -1, nullptr};
  const int si = rwOuiIndex(f.mac);
  const int sc = (si >= 0) ? surv_oui_meta[si].cat : -1;

  // The sniffer queues the frame's plain addr2 OUI hit FIRST, then its SSID
  // rule hit; the tracker sees them in that order, both at tier 2
  // (TIER_OUI). Its category is whatever rwTrackAdopt lets stand.
  const uint8_t TIER = 2;
  if (si >= 0 && rwQueueAdmit(true, sc, queueUsed, 256)) {
    const int8_t cat = rwPhoneCatFor(sc, false, false, false, false);
    if (cat >= 0) d = {true, cat, surv_oui_meta[si].vendor};
  }
  const int road = rwRoadSsidRule(f.ssid, f.probeReq, rwIsFleetish(f.mac));
  if (road >= 0 && rwQueueAdmit(false, sc, queueUsed, 256)) {
    const int8_t cat = road_ssid_rules[road].cat;
    if (!d.emitted || rwTrackAdopt(d.cat, TIER, cat, TIER, true))
      d = {true, cat, road_ssid_rules[road].label};
  }
  if (!d.emitted) return d;

  // Tracker: a fleet router is held RW_FLEET_HOLD_MS, then released as new.
  const bool held = (d.cat == RW_FLEET);
  const bool close = (d.cat == RW_POLICE || d.cat == RW_FLEET) && f.rssi >= RW_CLOSE_RSSI;
  const bool sendNow  = rwShouldSend(true, held, close, 0, 1000);
  const bool released = rwShouldSend(true, false, close, 0, 1000);   // hold expired
  d.emitted = sendNow || (held && released);
  return d;
}

static void testDgRing() {
  const Frame f = parse(DG_RING);
  CHECK(rwOuiIndex(f.mac) >= 0);
  CHECK(std::strcmp(surv_oui_meta[rwOuiIndex(f.mac)].vendor, "Cradlepoint") == 0);
  const Detection d = process(f);
  CHECK(d.emitted);
  CHECK(d.cat == RW_POLICE);                       // local agency token on a Cradlepoint
  CHECK(d.label && std::strcmp(d.label, "Agency router") == 0);

  // Even with no SSID at all it must alert as fleet, queue nearly full.
  Frame hidden = f; hidden.ssid[0] = '\0';
  const Detection h = process(hidden, 250);
  CHECK(h.emitted);
  CHECK(h.cat == RW_FLEET);
}

// Category changes on a device the tracker already has (rw_link.h rwTrackHit).
static void testTrackAdopt() {
  CHECK(rwTrackAdopt(RW_FLEET, 2, RW_POLICE, 2, true));    // agency SSID after the OUI hit
  CHECK(rwTrackAdopt(RW_FLEET, 2, RW_LOW, 2, true));       // Ford Pro / transit SSID
  CHECK(!rwTrackAdopt(RW_FLEET, 2, RW_POLICE, 2, false));  // not an SSID rule: tier decides
  CHECK(!rwTrackAdopt(RW_LOW, 2, RW_FLEET, 4, false));     // demotion sticks, any tier
  CHECK(!rwTrackAdopt(RW_LOW, 2, RW_FLEET, 2, true));
  CHECK(rwTrackAdopt(RW_LOW, 3, RW_FLOCK, 4, false));      // probe -> IE fingerprint
  CHECK(!rwTrackAdopt(RW_POLICE, 2, RW_FLEET, 2, true));   // police isn't downgraded
}

// "(Flock?)" chip prefixes: a wildcard probe alone is shown, silent; the IE
// fingerprint or Flock's own OUI beeps.
static void testFlockProbe() {
  const uint8_t liteon[3] = {0x14, 0x5a, 0xfc};
  const int si = rwOuiIndex(liteon);
  CHECK(si >= 0 && surv_oui_meta[si].cat == SC_FLOCK_PROBABLE);
  CHECK(rwPhoneCatFor(SC_FLOCK_PROBABLE, false, false, false, true) == RW_LOW);
  CHECK(rwPhoneCatFor(SC_FLOCK_PROBABLE, true, false, false, true) == RW_FLOCK);
  CHECK(rwPhoneCatFor(SC_FLOCK, false, false, false, true) == RW_FLOCK);
  CHECK(rwPhoneCatFor(SC_FLOCK_PROBABLE, false, false, false, false) == -1);
}

static void testTransitBus() {
  const Frame bus = parse(TRANSIT_BUS);
  const Detection d = process(bus);
  CHECK(d.emitted);
  CHECK(d.cat == RW_FLEET);                        // alone, it's a fleet router

  const Frame sib = parse(TRANSIT_SIBLING);
  CHECK(rwIsFleetish(sib.mac));                    // 06:30:44 = Cradlepoint extra BSSID
  const int road = rwRoadSsidRule(sib.ssid, false, rwIsFleetish(sib.mac));
  CHECK(road >= 0 && road_ssid_rules[road].demote);
  CHECK(std::memcmp(bus.mac + 3, sib.mac + 3, 3) == 0);   // same router -> demoted by rw_link
}

static void testQueuePolicy() {
  const uint8_t ring[3] = {0x18, 0x7f, 0x88};
  const int rs = surv_oui_meta[rwOuiIndex(ring)].cat;
  CHECK(rwQueueAdmit(true, rs, 100, 256));         // room: everything goes in
  CHECK(!rwQueueAdmit(true, rs, 200, 256));        // busy: Ring is shed...
  CHECK(rwQueueAdmit(true, SC_FLEET, 250, 256));   // ...police/fleet still get in
  CHECK(rwQueueAdmit(true, SC_POLICE, 250, 256));
  CHECK(rwQueueAdmit(false, -1, 250, 256));        // SSID / probe / BLE signature hits too
  CHECK(!rwQueueAdmit(true, SC_POLICE, 255, 256)); // only a truly full queue refuses
}

static void testSendPolicy() {
  CHECK(rwShouldSend(true,  false, false, 0,    1000));   // first sighting: always
  CHECK(!rwShouldSend(false, false, false, 200, 1000));   // repeat inside the limit: no
  CHECK(rwShouldSend(false, false, false, 1000, 1000));   // repeat after it: yes
  CHECK(rwShouldSend(false, true,  true,  0,    1000));   // strong signal beats hold + limit
}

// A and C hear the same Cradlepoint: one alert, the stronger board's RSSI.
static void testMerge() {
  RwMergeState s{};
  // C hears it first, weak: goes through as new.
  RwMergeOut o = rwMerge(s, true, {'C', RW_FLEET, -88, 0, true, false}, 1000);
  CHECK(o.forward && o.isNew);
  // A's own first sighting 200 ms later, weaker: held back, and not "new".
  o = rwMerge(s, false, {'A', RW_FLEET, -92, 0, true, false}, 1200);
  CHECK(!o.forward && !o.isNew);
  // A stronger: goes through, still not "new", trend against what the phone had.
  o = rwMerge(s, false, {'A', RW_FLEET, -80, 0, true, false}, 1400);
  CHECK(o.forward && !o.isNew && o.t == 8);
  // C (now weaker than A) is held back while A keeps reporting...
  o = rwMerge(s, false, {'C', RW_FLEET, -85, 3, false, false}, 2000);
  CHECK(!o.forward);
  // ...and gets through once A has been quiet RW_MERGE_HOLD_MS.
  o = rwMerge(s, false, {'C', RW_FLEET, -86, 0, false, false}, 1400 + RW_MERGE_HOLD_MS);
  CHECK(o.forward && !o.isNew);
  // Strong-signal alarm: once across both boards per RW_CLOSE_GAP_MS.
  o = rwMerge(s, false, {'C', RW_FLEET, -65, 4, false, true}, 6000);
  CHECK(o.forward && o.close);
  o = rwMerge(s, false, {'A', RW_FLEET, -60, 4, false, true}, 6500);
  CHECK(o.forward && !o.close);
  // A sees the agency SSID (police), C only the OUI (fleet): police sticks.
  o = rwMerge(s, false, {'A', RW_POLICE, -60, 0, false, false}, 7000);
  CHECK(o.forward && o.c == RW_POLICE);
  o = rwMerge(s, false, {'C', RW_FLEET, -55, 0, false, false}, 7500);
  CHECK(o.forward && o.c == RW_POLICE);
  // Transit demotion from either board sticks.
  CHECK(rwMergeCat(RW_FLEET, RW_LOW) == RW_LOW);
  CHECK(rwMergeCat(RW_LOW, RW_FLEET) == RW_LOW);
  CHECK(rwMergeCat(RW_FLOCK, RW_LOW) == RW_FLOCK);
  // Unheard by either board for RW_MERGE_FORGET_MS: the caller passes fresh.
  RwMergeState s2{};
  o = rwMerge(s2, true, {'A', RW_FLOCK, -90, 0, true, false}, 100000);
  CHECK(o.forward && o.isNew);
}

static void testNames() {
  CHECK(rwRoadSsidRule("Axon Body 4 X60A1234", true, false) >= 0);
  CHECK(rwRoadSsidRule("TASER 10", true, false) >= 0);
  CHECK(rwRoadSsidRule("XYPD_Family", false, false) >= 0);
  CHECK(rwRoadSsidRule("XYPD 100 Station", true, false) >= 0);  // probing laptop
  CHECK(rwRoadSsidRule("IBR900-3fa", false, false) >= 0);
  // Not police: a local token only counts on a fleet-vendor router.
  CHECK(rwRoadSsidRule("TWN Ring", false, false) < 0);
  CHECK(rwRoadSsidRule("XYBS - Guest", false, true) < 0);
  CHECK(rwRoadSsidRule("Ibrahim's wifi", false, false) < 0);
  CHECK(rwRoadSsidRule("UPDATE", false, false) < 0);        // not a 3-5 letter *PD token...
  CHECK(rwRoadSsidRule("Doctavia", false, false) < 0);
  // Joke home networks aren't police...
  CHECK(rwRoadSsidRule("Police Surveillance Van", false, false) < 0);
  CHECK(rwRoadSsidRule("Not The Police", false, false) < 0);
  CHECK(rwRoadSsidRule("FBI Van 3 NYPD", false, false) < 0);
  CHECK(rwRoadSsidRule("Vancouver Police", false, false) >= 0);   // "van" is a whole word only
  // ...and a bus's "City Transit" on a Cradlepoint is a bus, not the city.
  const int ct = rwRoadSsidRule("City Transit WiFi", false, true);
  CHECK(ct >= 0 && road_ssid_rules[ct].cat == RW_LOW && road_ssid_rules[ct].demote);
  const int cy = rwRoadSsidRule("City Fleet 12", false, true);
  CHECK(cy >= 0 && road_ssid_rules[cy].cat == RW_POLICE);
  // Consumer Inseego gear on the drive: demoted, not amber.
  const int v = rwRoadSsidRule("Verizon-M3100-0000", false, true);
  CHECK(v >= 0 && road_ssid_rules[v].demote && road_ssid_rules[v].cat == RW_LOW);
  CHECK(rwRoadSsidRule("Verizon_ABC123", false, false) < 0);   // home router: no rule
}

// B's buzzer: a relayed device whose "new":1 line was lost still beeps once.
static void testRemoteNew() {
  CHECK(rwRemoteIsNew(true, true, 100, 60000));       // A says new
  CHECK(rwRemoteIsNew(false, false, 0, 60000));       // first line B gets is an update
  CHECK(!rwRemoteIsNew(false, true, 1000, 60000));    // ordinary update
  CHECK(rwRemoteIsNew(false, true, 61000, 60000));    // back after a minute away
}

// Buzzer arbitration: nothing more urgent than a tick is ever just dropped.
static void testBuzzArb() {
  int a, b, c;   // stand-in pattern identities
  RwBzSlot pend = {nullptr, 0};
  CHECK(rwBzArbitrate(false, 0, pend, {&a, 1}) == RW_BZ_START);   // idle
  CHECK(rwBzArbitrate(true, 1, pend, {&a, 3}) == RW_BZ_START);    // police cuts Flock
  CHECK(rwBzArbitrate(true, 3, pend, {&a, 3}) == RW_BZ_START);    // same prio restarts
  CHECK(rwBzArbitrate(true, 3, pend, {&b, 0}) == RW_BZ_DROP);     // tick never waits
  CHECK(!pend.p);
  // Fleet then Flock arrive while police plays: fleet waits, Flock doesn't displace it.
  CHECK(rwBzArbitrate(true, 3, pend, {&b, 2}) == RW_BZ_PEND);
  CHECK(rwBzArbitrate(true, 3, pend, {&c, 1}) == RW_BZ_DROP);
  CHECK(pend.p == &b && pend.prio == 2);
  // ...but a strong-signal alarm (4) arriving behind the 12-beep alarm (5, test) does.
  CHECK(rwBzArbitrate(true, 5, pend, {&c, 4}) == RW_BZ_PEND);
  CHECK(pend.p == &c && pend.prio == 4);
}

// Buzzer policy over whole scenarios (one line per second unless noted).
static void testAlertScenarios() {
  uint32_t drone = 0;
  // Driving past a police car: burst, Geiger while arriving, one close alarm
  // on the way through, none repeated while it stays strong.
  {
    RwAlertState s{};
    RwAlertOut o = rwAlertDecide(s, {RW_POLICE, false, true, -88, 0}, 1000, drone);
    CHECK(o.isNew && o.snd == RW_SND_POLICE && o.geiger);
    o = rwAlertDecide(s, {RW_POLICE, false, false, -78, 10}, 2000, drone);
    CHECK(o.snd == RW_SND_NONE && o.geiger);
    o = rwAlertDecide(s, {RW_POLICE, false, false, -66, 12}, 3000, drone);
    CHECK(o.snd == RW_SND_CLOSE);
    o = rwAlertDecide(s, {RW_POLICE, false, false, -64, 2}, 4000, drone);
    CHECK(o.snd == RW_SND_NONE);                       // no repeat while close
    o = rwAlertDecide(s, {RW_POLICE, false, false, -72, -8}, 5000, drone);
    CHECK(o.snd == RW_SND_NONE);                       // inside the hysteresis
    o = rwAlertDecide(s, {RW_POLICE, false, false, -80, -8}, 6000, drone);
    o = rwAlertDecide(s, {RW_POLICE, false, false, -68, 12}, 7000, drone);
    CHECK(o.snd == RW_SND_CLOSE);                      // dropped away, came back
  }
  // Parked near a police car (house / long light): settles after 2 min,
  // Geiger stops, faint reminder every 5 min, alarm only when it approaches.
  {
    RwAlertState s{};
    uint32_t t = 0;
    rwAlertDecide(s, {RW_POLICE, false, true, -85, 0}, t, drone);
    RwAlertOut o{};
    for (t = 1000; t < RW_SETTLED_MS + 1000; t += 1000)
      o = rwAlertDecide(s, {RW_POLICE, false, false, -86, 0}, t, drone);
    CHECK(o.settled && !o.geiger && o.snd == RW_SND_NONE);
    int reminders = 0;
    for (; t < RW_REMIND_MS * 2 + 1000; t += 1000) {
      o = rwAlertDecide(s, {RW_POLICE, false, false, -85, 0}, t, drone);
      reminders += o.snd == RW_SND_REMIND;
      CHECK(o.snd == RW_SND_NONE || o.snd == RW_SND_REMIND);
    }
    CHECK(reminders == 2);
    o = rwAlertDecide(s, {RW_POLICE, false, false, -80, 5}, t, drone);
    CHECK(o.snd == RW_SND_NONE);                       // +5 dB: still just there
    o = rwAlertDecide(s, {RW_POLICE, false, false, -76, 4}, t + 1000, drone);
    CHECK(o.snd == RW_SND_CLOSE);                      // +9 dB over baseline: coming to you
    o = rwAlertDecide(s, {RW_POLICE, false, false, -75, 1}, t + 2000, drone);
    CHECK(o.snd == RW_SND_NONE);                       // new baseline, no chatter
    // Leaves for over a minute and comes back: a new arrival.
    o = rwAlertDecide(s, {RW_POLICE, false, false, -88, 0}, t + 2000 + RW_ALERT_FORGET_MS + 1, drone);
    CHECK(o.isNew && o.snd == RW_SND_POLICE);
  }
  // Fleet router: two beeps, ping when strong and closing, quiet once settled.
  {
    RwAlertState s{};
    CHECK(rwAlertDecide(s, {RW_FLEET, false, true, -90, 0}, 0, drone).snd == RW_SND_FLEET);
    CHECK(rwAlertDecide(s, {RW_FLEET, false, false, -75, 6}, 1000, drone).snd == RW_SND_NONE);
    CHECK(rwAlertDecide(s, {RW_FLEET, false, false, -71, 5}, 2000, drone).snd == RW_SND_NONE);
  }
  {
    RwAlertState s{};
    CHECK(rwAlertDecide(s, {RW_FLOCK, false, true, -90, 0}, 0, drone).snd == RW_SND_FLOCK);
    CHECK(rwAlertDecide(s, {RW_FLOCK, false, false, -66, 6}, 1000, drone).snd == RW_SND_PING);
    CHECK(!rwAlertDecide(s, {RW_FLOCK, false, false, -60, 6}, 1000, drone).geiger);
  }
  // Drones: faint, once per drone, at most one per minute across all drones.
  {
    RwAlertState a{}, b{}, c{};
    CHECK(rwAlertDecide(a, {RW_LOW, true, true, -80, 0}, 10000, drone).snd == RW_SND_DRONE);
    CHECK(rwAlertDecide(a, {RW_LOW, true, false, -60, 10}, 20000, drone).snd == RW_SND_NONE);
    CHECK(rwAlertDecide(b, {RW_LOW, true, true, -80, 0}, 30000, drone).snd == RW_SND_NONE);
    CHECK(rwAlertDecide(c, {RW_LOW, true, true, -80, 0}, 71000, drone).snd == RW_SND_DRONE);
  }
  // A fleet router whose agency SSID turns up after its first beep: B
  // announces it again as police (burst + Geiger), once.
  {
    RwAlertState s{};
    CHECK(rwAlertDecide(s, {RW_FLEET, false, true, -85, 0}, 0, drone).snd == RW_SND_FLEET);
    RwAlertOut o = rwAlertDecide(s, {RW_POLICE, false, false, -84, 1}, 1000, drone);
    CHECK(o.isNew && o.snd == RW_SND_POLICE && o.geiger);
    o = rwAlertDecide(s, {RW_POLICE, false, false, -83, 1}, 2000, drone);
    CHECK(!o.isNew && o.snd == RW_SND_NONE);
  }
  // Ring / CCTV: never.
  {
    RwAlertState s{};
    CHECK(rwAlertDecide(s, {RW_LOW, false, true, -50, 0}, 0, drone).snd == RW_SND_NONE);
  }
}

int main() {
  testAlertScenarios();
  testRemoteNew();
  testBuzzArb();
  testDgRing();
  testTrackAdopt();
  testFlockProbe();
  testTransitBus();
  testQueuePolicy();
  testSendPolicy();
  testMerge();
  testNames();
  if (failures) { std::printf("%d check(s) failed\n", failures); return 1; }
  std::printf("all tests passed\n");
  return 0;
}
