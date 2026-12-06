// ============================================================
// ROADWATCH POLICY  — which hits alert, which may be shed under load
// ============================================================
//
// Pure C++ (needs only surveil_ouis.h), shared by the firmware and the host
// tests in test_host/. Keep every "does this reach the phone / buzzer"
// decision here so a test can pin it down.

#pragma once
#include <stdint.h>
#include "surveil_ouis.h"

#ifndef RW_IRAM
#define RW_IRAM   // IRAM_ATTR on the device (set before including)
#endif

// Phone protocol categories.
#define RW_POLICE 0
#define RW_FLEET  1
#define RW_FLOCK  2
// Low priority: Ring, CCTV, drones and your own target_macs. Shown on the
// phone and screen, never beeps, never takes the screen's hero panel.
#define RW_LOW    3

// Strong-signal alarm: a police or fleet device this loud is close (tens of
// metres). Alarms even inside the rate limit / fleet hold / tier mute.
#define RW_CLOSE_RSSI    -70
#define RW_CLOSE_GAP_MS  30000   // per device

// Index into surv_oui_keys for this MAC's 24-bit prefix, or -1.
static inline int RW_IRAM rwOuiIndex(const uint8_t* mac) {
  const uint32_t key = ((uint32_t)mac[0] << 16) | ((uint32_t)mac[1] << 8) | mac[2];
  int lo = 0, hi = SURV_OUI_COUNT - 1;
  while (lo <= hi) {
    const int mid = (lo + hi) >> 1;
    const uint32_t k = surv_oui_keys[mid];
    if (k == key) return mid;
    if (k < key) lo = mid + 1; else hi = mid - 1;
  }
  return -1;
}

static inline bool RW_IRAM rwCatIsPoliceOrFleet(int sc) {
  return sc == SC_POLICE || sc == SC_FLEET;
}

// Police / fleet vendor prefix, also on a router's extra BSSIDs: Cradlepoint
// and friends derive them by setting the locally-administered bit in byte 0
// and counting up in bits 2-3 (00:30:44:.. -> 02/06/0a/0e:30:44:..), which
// the plain lookup misses.
static inline bool RW_IRAM rwIsFleetish(const uint8_t* mac) {
  int i = rwOuiIndex(mac);
  if (i < 0 && (mac[0] & 0x02)) {
    uint8_t base[3] = {(uint8_t)(mac[0] & ~0x02), mac[1], mac[2]};
    i = rwOuiIndex(base);
    if (i < 0) { base[0] = mac[0] & ~0x0E; i = rwOuiIndex(base); }
  }
  return i >= 0 && rwCatIsPoliceOrFleet(surv_oui_meta[i].cat);
}

// Surveillance category -> phone category, or -1 for "serial only".
//   sc:       SC_* of the prefix (from rwOuiIndex), or -1 when unlisted
//   flockSig: Flock-specific evidence (BLE name/mfg/GATT, SSID keyword, IE fingerprint)
//   axon:     Axon BLE company ID / service UUID
//   target:   the user's target_macs watchlist
//   probe:    wildcard-probe behaviour (tier >= TIER_PROBE)
static inline int8_t rwPhoneCatFor(int sc, bool flockSig, bool axon, bool target, bool probe) {
  if (axon)                           return RW_POLICE;
  if (flockSig)                       return RW_FLOCK;
  if (target)                         return RW_LOW;
  if (sc == SC_POLICE)                return RW_POLICE;
  if (sc == SC_FLEET)                 return RW_FLEET;
  if (sc == SC_FLOCK || sc == SC_ALPR) return RW_FLOCK;
  if (sc == SC_RING || sc == SC_CCTV || sc == SC_DRONE) return RW_LOW;
  // "(Flock?)" prefixes (Liteon, Espressif, Atheros, ...) are shared with
  // laptops, phones and IoT gear, and those send wildcard probes too: the
  // probe alone is shown ("Flock camera?") but stays silent. The IE
  // fingerprint (tier 4) arrives as flockSig and beeps as Flock.
  if (probe)                          return RW_LOW;
  return -1;
}

// A later hit on a device the tracker already knows: should its category
// (and label) change to this hit's?
//   road: the hit came from an SSID / BLE-name rule (rw_roadsig.h)
// A higher tier always wins, except that a transit / consumer demotion
// (fleet -> low) sticks. An SSID rule also beats the bare vendor OUI of a
// fleet router at the same tier: a Cradlepoint's beacon queues its OUI hit
// first and its "TWN Ring" SSID hit second, and the SSID is what says
// whose router it is (agency -> police, Ford Pro -> low).
static inline bool rwTrackAdopt(int8_t haveCat, uint8_t haveTier, int8_t cat, uint8_t tier,
                                bool road) {
  if (haveCat == RW_LOW && cat == RW_FLEET) return false;
  if (tier > haveTier) return true;
  return road && haveCat == RW_FLEET && cat != RW_FLEET;
}

// Alert-queue admission. The sniffer queues a hit for every matching frame,
// and streaming Ring cameras or "(Flock?)" chip-vendor gear can put hundreds
// a second through it. Once the queue is 3/4 full those plain-OUI hits are
// shed so the last quarter always has room for police, fleet, Flock and SSID
// hits. (2026-10-01: a single Cradlepoint beacon was heard and never alerted.)
//   plainOui: the hit is an OUI-only match (no probe / SSID / BLE signature)
//   sc:       SC_* of the prefix, or -1 when unlisted
static inline bool RW_IRAM rwQueueAdmit(bool plainOui, int sc, unsigned used, unsigned cap) {
  if (used + 1 >= cap) return false;                    // full
  if (!plainOui) return true;
  const bool important = sc == SC_POLICE || sc == SC_FLEET || sc == SC_FLOCK || sc == SC_ALPR;
  return important || used < (cap * 3) / 4;
}

// Should the tracker send a line for this device now?
//   isNew:      first sighting (or back after RW_REDISCOVER_MS)
//   held:       a fleet router waiting out RW_FLEET_HOLD_MS for a transit sibling
//   close:      the strong-signal alarm fired on this hit
//   sinceSent:  ms since this device's last line
//   minGap:     the per-device rate limit for its category
// A first sighting is never rate-limited; only repeats are.
static inline bool rwShouldSend(bool isNew, bool held, bool close,
                                uint32_t sinceSent, uint32_t minGap) {
  if (close) return true;
  if (held)  return false;
  return isNew || sinceSent >= minGap;
}

// A hit relayed to B for its buzzer: is it a first sighting there?
//   lineNew:    the line says "new":1
//   known:      B has had a line for this MAC before
//   sinceHeard: ms since that line
// A drops lines while its link to B is down or rebuilding, so a device's
// "new":1 line can be lost and only its updates get through; without this,
// that device never beeps at all. B therefore also treats a device it hasn't
// heard about in `window` ms as new.
static inline bool rwRemoteIsNew(bool lineNew, bool known, uint32_t sinceHeard, uint32_t window) {
  return lineNew || !known || sinceHeard > window;
}

// ------------------------------------------------------------
// What the buzzer says about one device (RoadWatch-B)
// ------------------------------------------------------------
//
// Alert on change, not on presence. In a car almost everything passes by in
// seconds; parked (at home, at a light, or followed) things stay. So:
//   police   abrupt burst on first sighting; Geiger ticks while it's still
//            arriving; hard alarm when it comes close
//   fleet    two beeps; pings when strong and closing; same close alarm
//   Flock    one long beep; pings when strong and closing
//   drone    two faint blips, at most one drone per RW_DRONE_GAP_MS; nothing else
//   low      silent (Ring, CCTV)
// A device heard without a break for RW_SETTLED_MS is "settled": no Geiger,
// no pings; police get a faint reminder every RW_REMIND_MS. A settled
// police / fleet device alarms again only if it gets RW_ESCALATE_DB stronger
// than its usual level (it's coming toward you). The close alarm fires on
// crossing RW_CLOSE_RSSI and re-arms only after dropping RW_CLOSE_HYST_DB
// below it, rather than repeating on a timer while it sits there.
#define RW_ALERT_FORGET_MS  60000    // unheard this long = new again
#define RW_SETTLED_MS       120000
#define RW_REMIND_MS        300000
#define RW_ESCALATE_DB      8
#define RW_CLOSE_HYST_DB    6
#define RW_DRONE_GAP_MS     60000

enum RwSound : uint8_t {
  RW_SND_NONE, RW_SND_POLICE, RW_SND_FLEET, RW_SND_FLOCK, RW_SND_DRONE,
  RW_SND_CLOSE, RW_SND_PING, RW_SND_REMIND,
};

struct RwAlertState {
  bool     known;
  int8_t   c;           // category of the last line
  bool     closeOn;     // above the close threshold (alarm already given)
  int16_t  base;        // strongest level while arriving; the settled baseline
  uint32_t firstAt, lastAt, remindAt;
};
struct RwAlertIn  { int8_t c; bool drone; bool lineNew; int16_t r; int16_t t; };
struct RwAlertOut { RwSound snd; bool isNew; bool settled; bool geiger; };

// lastDroneAt: shared by all drones (0 = never). Ping spacing and the tier
// mute are left to the caller.
static inline RwAlertOut rwAlertDecide(RwAlertState& s, const RwAlertIn& in, uint32_t now,
                                       uint32_t& lastDroneAt) {
  RwAlertOut o = {RW_SND_NONE, false, false, false};
  // A device that turns more urgent (a fleet router whose agency SSID shows
  // up after its first beep) is announced again as what it now is.
  const bool promoted = s.known && in.c < s.c && in.c != RW_LOW;
  o.isNew = rwRemoteIsNew(in.lineNew, s.known, now - s.lastAt, RW_ALERT_FORGET_MS) || promoted;
  if (o.isNew) {
    s = RwAlertState{};
    s.known = true; s.firstAt = now; s.remindAt = now; s.base = in.r;
  }
  s.c       = in.c;
  s.lastAt  = now;
  o.settled = now - s.firstAt >= RW_SETTLED_MS;

  if (in.drone) {
    if (o.isNew && (!lastDroneAt || now - lastDroneAt >= RW_DRONE_GAP_MS)) {
      lastDroneAt = now ? now : 1;
      o.snd = RW_SND_DRONE;
    }
    return o;
  }
  if (in.c == RW_LOW) return o;

  const bool threat = in.c == RW_POLICE || in.c == RW_FLEET;
  if (threat) {
    if (!o.settled) {
      if (in.r > s.base) s.base = in.r;
      if (s.closeOn) { if (in.r < RW_CLOSE_RSSI - RW_CLOSE_HYST_DB) s.closeOn = false; }
      else if (in.r >= RW_CLOSE_RSSI) { s.closeOn = true; o.snd = RW_SND_CLOSE; }
    } else if (in.r >= s.base + RW_ESCALATE_DB) {
      s.base = in.r;                  // it moved closer: say so, then expect this level
      s.closeOn = in.r >= RW_CLOSE_RSSI;
      o.snd = RW_SND_CLOSE;
    }
  }
  o.geiger = in.c == RW_POLICE && !o.settled;
  if (o.snd != RW_SND_NONE) return o;

  if (o.isNew) {
    o.snd = in.c == RW_POLICE ? RW_SND_POLICE : in.c == RW_FLEET ? RW_SND_FLEET : RW_SND_FLOCK;
  } else if (o.settled) {
    if (in.c == RW_POLICE && now - s.remindAt >= RW_REMIND_MS) {
      s.remindAt = now;
      o.snd = RW_SND_REMIND;
    }
  } else if (in.c != RW_POLICE && in.r > RW_CLOSE_RSSI && in.t >= 4) {
    o.snd = RW_SND_PING;              // fleet / Flock strong and closing
  }
  return o;
}

// ------------------------------------------------------------
// Buzzer arbitration (RoadWatch-B)
// ------------------------------------------------------------
//
// One pattern plays at a time. A request at the same or higher priority
// starts at once (cutting the current one off). A lower one is not lost: the
// most urgent such request (sightings only, prio >= 1; ticks and pings are
// just dropped) waits and plays after a short gap.
struct RwBzSlot { const void* p; uint8_t prio; };
enum RwBzAct { RW_BZ_START, RW_BZ_PEND, RW_BZ_DROP };

static inline RwBzAct rwBzArbitrate(bool playing, uint8_t curPrio, RwBzSlot& pend,
                                    const RwBzSlot& req) {
  if (!playing || req.prio >= curPrio) return RW_BZ_START;
  if (req.prio == 0) return RW_BZ_DROP;
  if (!pend.p || req.prio >= pend.prio) { pend = req; return RW_BZ_PEND; }
  return RW_BZ_DROP;
}

// ------------------------------------------------------------
// Cross-board merge (RoadWatch-A)
// ------------------------------------------------------------
//
// A and C both sniff Wi-Fi, so one router can arrive from both boards. A
// keeps one merge state per MAC and lets a line through only when it adds
// something, so the phone, screen and buzzer see one device:
//   - the first line in RW_MERGE_FORGET_MS keeps its "new"; later "new"s
//     from the other board are cleared (no second alert)
//   - the board that sent the last line (the owner) keeps sending; the other
//     board's line goes through only if it's stronger, or the owner has been
//     quiet RW_MERGE_HOLD_MS — so the RSSI shown is the stronger board's
//   - one strong-signal alarm per device per RW_CLOSE_GAP_MS across boards
//   - category: police beats fleet, a transit demotion (fleet -> low) sticks
// Lines that don't go through are still logged.
#define RW_MERGE_HOLD_MS    3000
#define RW_MERGE_FORGET_MS  55000   // under the boards' 60 s "new" window, so
                                    // a board's own first sighting is never eaten

struct RwMergeState {
  char     owner;     // board whose line went out last
  int8_t   c;         // category the phone has
  int16_t  r;         // RSSI the phone has
  uint32_t at;        // last line let through
  uint32_t closeAt;   // last strong-signal alarm let through, 0 = never
};
struct RwMergeIn  { char board; int8_t c; int16_t r; int16_t t; bool isNew; bool close; };
struct RwMergeOut { bool forward; bool isNew; bool close; int8_t c; int16_t t; };

static inline int8_t rwMergeCat(int8_t have, int8_t in) {
  if (have == in) return have;
  if ((have == RW_FLEET && in == RW_LOW) || (have == RW_LOW && in == RW_FLEET))
    return RW_LOW;                    // transit / consumer router, seen by either board
  if (in == RW_LOW)   return have;    // a low hit never hides an alert
  if (have == RW_LOW) return in;
  return in < have ? in : have;       // police > fleet > Flock
}

// fresh: no state for this MAC, or none let through for RW_MERGE_FORGET_MS
// (the caller resets s). Updates s when the line goes through.
static inline RwMergeOut rwMerge(RwMergeState& s, bool fresh, const RwMergeIn& in, uint32_t now) {
  RwMergeOut o = {true, in.isNew, in.close, in.c, in.t};
  if (fresh) {
    s.owner = in.board; s.c = in.c; s.r = in.r; s.at = now;
    s.closeAt = in.close ? (now ? now : 1) : 0;
    return o;
  }
  o.isNew = false;
  o.c     = rwMergeCat(s.c, in.c);
  o.close = in.close && (!s.closeAt || now - s.closeAt >= RW_CLOSE_GAP_MS);
  const bool owner = in.board == s.owner;
  o.forward = owner || in.r > s.r || now - s.at >= RW_MERGE_HOLD_MS || o.close || o.c != s.c;
  if (!o.forward) return o;
  if (!owner) o.t = (int16_t)(in.r - s.r);   // trend against what the phone last got
  s.owner = in.board; s.c = o.c; s.r = in.r; s.at = now;
  if (o.close) s.closeAt = now ? now : 1;
  return o;
}
