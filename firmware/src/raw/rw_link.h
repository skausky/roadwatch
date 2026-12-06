// ============================================================
// ROADWATCH  — phone JSON protocol, per-device tracker, category
// alerts, SD log and the board links (A<->B, A<->C)
// ============================================================
//
// Included by flockyou_promiscious.cpp inside its anonymous namespace, after
// the NUS and alert-type definitions, so it uses that file's helpers directly.
// Library headers (FreeRTOS stream buffer, SD_MMC) are included by the
// wrapper outside the namespace.
//
// Wire protocol (docs/PROTOCOL.md): one JSON object per line on NUS TX.
//   detection  {"m":..,"l":..,"c":0,"s":"b","r":-62,"t":4,"n":3,"nm":"","new":1,
//               "cf":2,"md":"axon_uuid","b":"B"}      Wi-Fi hits add "ch":6
//   heartbeat  {"hb":1,"ch":6,"up":123,"tr":2,"b":"A","bl":1,"lc":1}
// c: 0 police, 1 fleet/emergency router, 2 Flock/ALPR, 3 low priority (Ring,
// CCTV, drones, target_macs — no beep). "(Flock?)" prefixes without probe
// behaviour stay on USB serial only.
//
// Board links: RoadWatch-A (RW_LINK_CENTRAL) connects out to RoadWatch-B's
// and RoadWatch-C's NUS as a BLE central, from a task of its own so a slow or
// dropped link never stalls the loop or the phone connection. B and C notify
// their detection, survey and heartbeat lines to A. A merges its own Wi-Fi
// hits with C's by MAC (rw_policy.h: rwMerge), relays the result to the
// phone, and writes A's and C's detections to B's RX so B's buzzer covers
// all three boards.

#ifndef FY_BOARD_ID
#define FY_BOARD_ID "A"
#endif
#ifndef RW_LINK_CENTRAL
#define RW_LINK_CENTRAL 0
#endif
#ifndef RW_LINK_PEER
#define RW_LINK_PEER "RoadWatch-B"
#endif
#ifndef RW_SDLOG
#define RW_SDLOG 0
#endif
#ifndef RW_DISPLAY
#define RW_DISPLAY 0
#endif

#if RW_LINK_CENTRAL && FY_ENABLE_BLE_SCAN
#error "RW_LINK_CENTRAL uses the BLE scanner to find its peer; build it with FY_ENABLE_BLE_SCAN=0"
#endif

#define RW_TRACK_SLOTS      48
#define RW_REDISCOVER_MS    60000   // unseen this long = "new" again
#define RW_SEND_MIN_MS      1000    // per-device rate limit after the first send
#define RW_HB_MS            2000
#define RW_RECENT_MS        30000   // heartbeat "tr" window
#define RW_EMA_ALPHA        0.4f
#define RW_LINE_MAX         288     // survey lines can run long; phone lines stay < 180
#define RW_PING_RSSI        -70     // closing ping: strong enough...
#define RW_PING_TREND       4       // ...and rising this fast
#define RW_PING_GAP_MS      3000

// RW_POLICE / RW_FLEET / RW_FLOCK / RW_LOW and RW_CLOSE_*: rw_policy.h.
static_assert(RS_POLICE == RW_POLICE && RS_FLEET == RW_FLEET && RS_LOW == RW_LOW,
              "rw_roadsig.h categories must match the phone protocol");

// Send c:3 to the phone. Set to 0 if the dashboard can't handle a fourth
// category yet; the WaveShare screen shows them either way.
#ifndef RW_PHONE_LOW
#define RW_PHONE_LOW 1
#endif
#define RW_LOW_SEND_MIN_MS 10000   // low-priority devices update every 10 s, not 1 s

// A new fleet router waits this long before its first alert, so a transit
// SSID from a sibling BSSID (same router, a beacon or two later) can demote
// it to low priority first. Buses run Cradlepoints too.
#define RW_FLEET_HOLD_MS   1500
#define RW_TRANSIT_SLOTS   8
#define RW_TRANSIT_TTL_MS  600000   // remember a transit router for 10 min

// One detection as it travels between tracker, link, alerts and screen.
struct RwHit {
  char    m[18];
  char    l[21];
  int8_t  c;
  char    s;        // 'w' / 'b'
  int16_t r;
  int16_t t;
  bool    isNew;
  uint8_t cf;
  char    b;        // 'A' / 'B' / 'C'
  bool    close;    // strong-signal alarm ("cl":1)
  bool    drone;    // drone vendor ("dr":1; sent as c:3)
  uint8_t ch;       // Wi-Fi channel ("ch"), 0 = none
};

// ------------------------------------------------------------
// Classification
// ------------------------------------------------------------

static int8_t rwPhoneCat(const char* method, const uint8_t* mac, uint8_t tier) {
  const int c = fyCategory(method, mac);   // folds in the method-level evidence
  const int si = survOuiIndex(mac);
  return rwPhoneCatFor(si >= 0 ? surv_oui_meta[si].cat : -1,
                       c == SC_FLOCK && (si < 0 || surv_oui_meta[si].cat != SC_FLOCK),
                       strncmp(method, "axon", 4) == 0,
                       c == FY_CAT_CUSTOM,
                       tier >= TIER_PROBE);
}

static const char* rwMethodCode(AlertType t) {
  switch (t) {
    case ALERT_OUI_ADDR2:
    case ALERT_BLE_OUI:               return "oui";
    case ALERT_OUI_ADDR1:
    case ALERT_OUI_ADDR3:             return "addr1";
    case ALERT_WILDCARD_PROBE:        return "probe";
    case ALERT_WILDCARD_PROBE_IE_SIG: return "probe_sig";
    case ALERT_SSID:
    case ALERT_SSID_ROAD:             return "ssid";
    case ALERT_BLE_NAME:
    case ALERT_BLE_ROADNAME:          return "name";
    case ALERT_BLE_MFG:               return "mfg";
    case ALERT_BLE_GATT:              return "gatt";
    case ALERT_BLE_MAC:               return "mac";
    case ALERT_BLE_AXON_CID:          return "axon_cid";
    case ALERT_BLE_AXON_UUID:         return "axon_uuid";
    default:                          return "oui";
  }
}

static void rwLabel(char* out, size_t cap, AlertType t, int8_t cat, const uint8_t* mac) {
  switch (t) {
    case ALERT_BLE_AXON_CID:
    case ALERT_BLE_AXON_UUID:         strlcpy(out, "Axon device", cap);      return;
    case ALERT_BLE_NAME:
    case ALERT_BLE_MFG:               strlcpy(out, "Flock battery", cap);    return;
    case ALERT_BLE_GATT:              strlcpy(out, "Flock/Raven BLE", cap);  return;
    case ALERT_WILDCARD_PROBE_IE_SIG: strlcpy(out, "Flock camera", cap);     return;
    case ALERT_WILDCARD_PROBE:        strlcpy(out, "Flock camera?", cap);    return;
    case ALERT_SSID:                  strlcpy(out, "Flock SSID", cap);       return;
    default: break;
  }
  if (matchTargetMac(mac)) { strlcpy(out, "Watchlist device", cap); return; }

  const int si = survOuiIndex(mac);
  if (si >= 0 && surv_oui_meta[si].cat == SC_FLOCK) { strlcpy(out, "Flock camera", cap); return; }

  // Vendor name without any " (Flock?)" note, plus a kind suffix if it fits.
  char v[21];
  strlcpy(v, (si >= 0) ? surv_oui_meta[si].vendor : "Unknown", sizeof(v));
  char* paren = strchr(v, '(');
  if (paren) {
    *paren = '\0';
    for (int i = (int)strlen(v) - 1; i >= 0 && v[i] == ' '; i--) v[i] = '\0';
  }
  const uint8_t sc = (si >= 0) ? surv_oui_meta[si].cat : 0xFF;
  const char* suffix = (cat == RW_POLICE) ? " device"
                     : (cat == RW_FLEET)  ? " router"
                     : (sc == SC_ALPR)    ? " ALPR"
                     : (sc == SC_DRONE)   ? " drone" : " camera";
  if (strlen(v) + strlen(suffix) < cap && strlen(v) + strlen(suffix) <= 20)
    snprintf(out, cap, "%s%s", v, suffix);
  else
    strlcpy(out, v, cap);
}

// Printable ASCII only, no quote or backslash, at most 20 chars — so the
// value never needs escaping and the line stays under the MTU.
static void rwSanitize(char* out, size_t cap, const char* in) {
  size_t o = 0;
  for (; in && *in && o + 1 < cap && o < 20; in++) {
    const unsigned char ch = (unsigned char)*in;
    out[o++] = (ch < 0x20 || ch > 0x7e || ch == '"' || ch == '\\') ? '_' : (char)ch;
  }
  out[o] = '\0';
}

// ------------------------------------------------------------
// Category alerts: non-blocking buzzer sequencer
// ------------------------------------------------------------
//
// Patterns alternate on/off durations in ms, zero-terminated. Arbitration
// (who plays, who waits): rwBzArbitrate in rw_policy.h.
//
// The sequencer runs in a task of its own above loop()'s priority, so a beep
// starts the moment rwPlay() is called and its timing no longer depends on
// loop(): a SPIFFS autosave, a burst of serial output or a slow SD write used
// to stall loop() for hundreds of ms, which held the piezo on mid-pattern or
// delayed a beep. loop() only queues requests.
// Police: abrupt — a fast stutter straight into a hard tone, nothing like
// the others.
static const uint16_t RW_PAT_POLICE[] = {45, 30, 45, 30, 45, 30, 45, 30, 300, 0};
static const uint16_t RW_PAT_FLEET[]  = {120, 120, 120, 0};        // 2
static const uint16_t RW_PAT_FLOCK[]  = {600, 0};                  // 1 long
static const uint16_t RW_PAT_PING[]   = {40, 0};                   // closing tick
static const uint16_t RW_PAT_DRONE[]  = {15, 140, 15, 0};          // two faint blips
static const uint16_t RW_PAT_REMIND[] = {15, 0};                   // settled police: still here
// Strong signal from police / fleet gear: 6 fast + 6 fast, can't be missed.
static const uint16_t RW_PAT_CLOSE[]  = {60, 40, 60, 40, 60, 40, 60, 40, 60, 40, 60, 250,
                                         60, 40, 60, 40, 60, 40, 60, 40, 60, 40, 60, 0};
#define RW_TONE_HZ   2700
#define RW_PAT_GAP_MS 180   // silence before a waiting pattern, so the two read as two

static uint32_t rwLastPing = 0;

#if USE_BUZZER
static QueueHandle_t rwBzQ = nullptr;
#endif

static void rwPlay(const uint16_t* p, uint8_t prio) {
#if USE_BUZZER
  const RwBzSlot r = {p, prio};
  if (rwBzQ) xQueueSend(rwBzQ, &r, 0);
#else
  (void)p; (void)prio;
#endif
}

// Police Geiger: while police gear is in range the buzzer keeps ticking,
// faster the stronger the signal — RW_GEIGER_SLOW_MS apart at -95 dBm down to
// RW_GEIGER_FAST_MS at -50. Ticks fill the gaps between patterns, never
// interrupt one. Strongest police hit held RW_GEIGER_PEAK_MS so a farther
// police device can't slow it down; stops RW_GEIGER_HOLD_MS after the last.
static const uint16_t RW_PAT_TICK[]   = {40, 0};
#define RW_GEIGER_FAR      -95
#define RW_GEIGER_NEAR     -50
#define RW_GEIGER_SLOW_MS  1500
#define RW_GEIGER_FAST_MS  120
#define RW_GEIGER_PEAK_MS  1500
#define RW_GEIGER_HOLD_MS  6000
#define RW_DEMO_MS         8000     // buzzer test: police driving up, -95 -> -45 dBm

// Written by loop() (rwAlert, rwBuzzTest), read by the buzzer task. Aligned
// 32-bit accesses are atomic on the ESP32; a tick that reads a just-stale
// RSSI is harmless.
static volatile uint32_t rwPoliceAt     = 0;   // last police hit (0 = none)
static volatile uint32_t rwPolicePeakAt = 0;
static volatile int32_t  rwPoliceRssi   = -127;
static volatile uint32_t rwDemoAt       = 0;   // buzzer test running since (0 = no)

static uint32_t rwGeigerPeriod(int r) {
  r = constrain(r, RW_GEIGER_FAR, RW_GEIGER_NEAR);
  return RW_GEIGER_SLOW_MS - (uint32_t)(r - RW_GEIGER_FAR) * (RW_GEIGER_SLOW_MS - RW_GEIGER_FAST_MS) /
                             (RW_GEIGER_NEAR - RW_GEIGER_FAR);
}

// Buzzer task only. Is a Geiger tick due now?
static bool rwGeigerDue(uint32_t now) {
  static uint32_t lastTick = 0;
  int r;
  const uint32_t demo = rwDemoAt;
  if (demo && now - demo < RW_DEMO_MS) {
    r = RW_GEIGER_FAR + (int)((now - demo) * 50 / RW_DEMO_MS);
  } else {
    const uint32_t at = rwPoliceAt;
    if (!at || now - at > RW_GEIGER_HOLD_MS) return false;
    r = rwPoliceRssi;
  }
  if (now - lastTick < rwGeigerPeriod(r)) return false;
  lastTick = now;
  return true;
}

#if USE_BUZZER
static void rwBuzzTask(void*) {
  const uint16_t* pat  = nullptr;   // playing pattern, nullptr = quiet
  uint8_t         idx  = 0, prio = 0;
  uint32_t        stepAt = 0, quietAt = 0;
  RwBzSlot        pend = {nullptr, 0};

  auto start = [&](const RwBzSlot& s) {
    pat = (const uint16_t*)s.p; idx = 0; prio = s.prio; stepAt = millis();
    buzzOn(RW_TONE_HZ);
  };

  for (;;) {
    // Sleep until the current step ends (or 10 ms when quiet, for the Geiger
    // and a waiting pattern) — any rwPlay() wakes the task at once.
    TickType_t wait = pdMS_TO_TICKS(10);
    if (pat) {
      const uint32_t el = millis() - stepAt;
      wait = (el >= pat[idx]) ? 0 : pdMS_TO_TICKS(pat[idx] - el);
    }
    RwBzSlot req;
    if (xQueueReceive(rwBzQ, &req, wait) == pdTRUE) {
      do {
        if (rwBzArbitrate(pat != nullptr, prio, pend, req) == RW_BZ_START) start(req);
      } while (xQueueReceive(rwBzQ, &req, 0) == pdTRUE);
      continue;
    }
    const uint32_t now = millis();
    if (pat) {
      if (now - stepAt < pat[idx]) continue;
      stepAt = now;
      idx++;
      if (pat[idx] == 0) { buzzOff(); pat = nullptr; quietAt = now; }
      else if (idx & 1)  buzzOff();
      else               buzzOn(RW_TONE_HZ);
      continue;
    }
    if (pend.p) {
      if (now - quietAt >= RW_PAT_GAP_MS) { start(pend); pend.p = nullptr; }
      continue;
    }
    if (rwGeigerDue(now)) start({RW_PAT_TICK, 0});
  }
}
#endif

static void rwBuzzBegin() {
#if USE_BUZZER
  rwBzQ = xQueueCreate(16, sizeof(RwBzSlot));
  // Core 1 with loop(), above its priority (1): the radio stacks live on core 0.
  if (rwBzQ) xTaskCreatePinnedToCore(rwBuzzTask, "rwbuzz", 2048, nullptr, 5, nullptr, 1);
  if (!rwBzQ) dualPrintln("[roadwatch] buzzer queue alloc failed — no beeps");
#endif
}

// Buzzer test from the dashboard ({"cmd":"bz","p":N}, passed on by A):
// 0 police, 1 fleet, 2 Flock, 3 strong-signal alarm, 4 police approaching, 5 drone.
static void rwBuzzTest(int p) {
  switch (p) {
    case 0: rwPlay(RW_PAT_POLICE, 5); break;
    case 1: rwPlay(RW_PAT_FLEET,  5); break;
    case 2: rwPlay(RW_PAT_FLOCK,  5); break;
    case 3: rwPlay(RW_PAT_CLOSE,  5); break;
    case 4: { const uint32_t m = millis(); rwDemoAt = m ? m : 1; }  break;
    case 5: rwPlay(RW_PAT_DRONE,  5); break;
    default: break;
  }
}

// Per-device alert state for every hit this board beeps for (its own and
// relayed ones), keyed by MAC; the decision is rwAlertDecide (rw_policy.h).
// Also decides "first sighting" itself, so a "new":1 line A lost on the
// link can't silence a device. Oldest slot is reused when full.
#define RW_ALERT_SLOTS 48
struct RwAlertSlot { char m[18]; RwAlertState st; };
static RwAlertSlot rwAlertTab[RW_ALERT_SLOTS];
static uint32_t    rwLastDrone = 0;

static RwAlertState& rwAlertStateFor(const char* m) {
  int oldest = 0;
  for (int i = 0; i < RW_ALERT_SLOTS; i++) {
    RwAlertSlot& e = rwAlertTab[i];
    if (!e.st.known) { strlcpy(e.m, m, sizeof(e.m)); return e.st; }   // slots fill in order
    if (strcmp(e.m, m) == 0) return e.st;
    if (millis() - e.st.lastAt > millis() - rwAlertTab[oldest].st.lastAt) oldest = i;
  }
  RwAlertSlot& e = rwAlertTab[oldest];
  strlcpy(e.m, m, sizeof(e.m));
  e.st = RwAlertState{};
  return e.st;
}

static void rwAlert(const RwHit& h) {
  if (h.c == RW_LOW && !h.drone) return;    // Ring / CCTV: silent, and no state needed
  const uint32_t now = millis();
  const RwAlertIn in = {h.c, h.drone, h.isNew, h.r, h.t};
  const RwAlertOut o = rwAlertDecide(rwAlertStateFor(h.m), in, now, rwLastDrone);

  if (o.geiger) {                   // police still arriving: feeds the Geiger ticks
    if (!rwPoliceAt || h.r >= rwPoliceRssi || now - rwPolicePeakAt > RW_GEIGER_PEAK_MS) {
      rwPoliceRssi   = h.r;
      rwPolicePeakAt = now;
    }
    rwPoliceAt = now ? now : 1;
  }
  if (o.snd == RW_SND_CLOSE) { rwPlay(RW_PAT_CLOSE, 4); return; }   // ignores the tier mute
  if (!tierAudible(h.cf)) return;   // the Flask dashboard's per-tier mute still applies
  switch (o.snd) {
    case RW_SND_POLICE: rwPlay(RW_PAT_POLICE, 3); break;
    case RW_SND_FLEET:  rwPlay(RW_PAT_FLEET,  2); break;
    case RW_SND_FLOCK:  rwPlay(RW_PAT_FLOCK,  1); break;
    case RW_SND_DRONE:  rwPlay(RW_PAT_DRONE,  1); break;
    case RW_SND_REMIND: rwPlay(RW_PAT_REMIND, 0); break;
    case RW_SND_PING:
      if (now - rwLastPing >= RW_PING_GAP_MS) { rwLastPing = now; rwPlay(RW_PAT_PING, 0); }
      break;
    default: break;
  }
}

static LedCat rwLedCat(int8_t c) {
  return (c == RW_POLICE) ? LC_POLICE : (c == RW_FLEET) ? LC_FLEET
       : (c == RW_FLOCK)  ? LC_FLOCK  : LC_CCTV;   // low priority: dim orange
}

// ------------------------------------------------------------
// SD log (WaveShare TF slot, SDMMC 4-bit)
// ------------------------------------------------------------
#if RW_SDLOG
#define RW_SD_CLK  14
#define RW_SD_CMD  15
#define RW_SD_D0   16
#define RW_SD_D1   18
#define RW_SD_D2   17
#define RW_SD_D3   21
#define RW_SD_FLUSH_MS 5000

static File     rwLog;
static uint32_t rwLogFlushAt = 0;

// One file per boot (there's no clock): /roadwatch_00042.jsonl, each line
// {"up":<uptime s>,"d":<the detection line>} for both boards' hits.
static void rwLogBegin() {
  SD_MMC.setPins(RW_SD_CLK, RW_SD_CMD, RW_SD_D0, RW_SD_D1, RW_SD_D2, RW_SD_D3);
  if (!SD_MMC.begin("/sdcard", false)) {
    dualPrintln("[roadwatch] no SD card — logging off");
    return;
  }
  Preferences p;
  uint32_t boot = 1;
  if (p.begin("roadwatch", false)) {
    boot = p.getUInt("boot", 0) + 1;
    p.putUInt("boot", boot);
    p.end();
  }
  char path[32];
  snprintf(path, sizeof(path), "/roadwatch_%05lu.jsonl", (unsigned long)boot);
  rwLog = SD_MMC.open(path, FILE_WRITE);
  dualPrintf("[roadwatch] SD log %s: %s\n", path, rwLog ? "open" : "FAILED");
}

static void rwLogLine(const char* line) {
  if (!rwLog) return;
  rwLog.printf("{\"up\":%lu,\"d\":%s}\n", millis() / 1000UL, line);
}

static void rwLogTick() {
  if (!rwLog || millis() - rwLogFlushAt < RW_SD_FLUSH_MS) return;
  rwLogFlushAt = millis();
  rwLog.flush();
}

static inline bool rwLogOpen() { return (bool)rwLog; }
#else
static inline void rwLogBegin() {}
static inline void rwLogLine(const char*) {}
static inline void rwLogTick() {}
static inline bool rwLogOpen() { return false; }
#endif

// ------------------------------------------------------------
// Screen hook (rw_display.h defines the real one on the WaveShare)
// ------------------------------------------------------------
#if RW_DISPLAY
static void rwDisplayNote(const RwHit& h);
#else
static inline void rwDisplayNote(const RwHit&) {}
#endif

// NUS out for a detection line. On A that's the phone, which may be told to
// skip low-priority hits (RW_PHONE_LOW=0); B always sends, because A's
// screen still wants them.
//
// Detection lines must not be lost to a full BLE buffer pool (see
// fyNusSend), so they go through an outbox: sent at once when the pool has
// room, else kept and retried every loop, oldest first. Survey and other
// bulk lines skip the outbox and are only sent when it's empty and the pool
// has plenty spare.
#define RW_OUTBOX       24
#define RW_OUTBOX_LINE  200          // detection lines are < 180
#define RW_BULK_RESERVE 8            // mbufs left free after a bulk line
static uint32_t rwOutDrops = 0;      // heartbeat "od": should stay 0

struct RwOutbox {
  char    line[RW_OUTBOX][RW_OUTBOX_LINE];
  uint8_t head, tail;
  bool    empty() const { return head == tail; }
};

// Retry queued lines oldest first; stop at the first one that won't go.
template <typename Send>
static void rwOutboxFlush(RwOutbox& o, Send send) {
  while (!o.empty()) {
    if (!send(o.line[o.tail])) return;
    o.tail = (o.tail + 1) % RW_OUTBOX;
  }
}

template <typename Send>
static void rwOutboxSend(RwOutbox& o, const char* line, Send send) {
  rwOutboxFlush(o, send);
  if (o.empty() && send(line)) return;
  const uint8_t next = (o.head + 1) % RW_OUTBOX;
  if (next == o.tail) {               // full: lose the oldest, keep the newest
    o.tail = (o.tail + 1) % RW_OUTBOX;
    rwOutDrops++;
  }
  strlcpy(o.line[o.head], line, RW_OUTBOX_LINE);
  o.head = next;
}

static RwOutbox rwNusBox;
static bool rwNusTry(const char* l) { return fyNusSend(l); }

static void rwOutboxTick();          // also flushes the board-link outbox (below)

static void rwSendImportant(const char* line) { rwOutboxSend(rwNusBox, line, rwNusTry); }

// Best effort: survey lines, heartbeats. Never delays a detection.
static void rwSendBulk(const char* line) {
  if (rwNusBox.empty()) fyNusSend(line, RW_BULK_RESERVE);
}

static void rwNusOut(const char* line, int8_t cat) {
#if RW_LINK_CENTRAL
  if (cat == RW_LOW && !RW_PHONE_LOW) return;
#else
  (void)cat;
#endif
  rwSendImportant(line);
}

// What a detection does on this board once it exists as a line: alert, LED,
// screen. `remote` = it came from another board. (The SD log is written by
// the callers, so A can log lines the merge holds back.)
static void rwNote(const RwHit& h, bool remote) {
  rwAlert(h);
  if (remote) {
    // Local hits already fed the LED from the raw alert in drainAlertQueue.
    const LedCat lc = rwLedCat(h.c);
    ledNoteCategory(lc, (int8_t)h.r);
    if (h.isNew && h.c != RW_LOW) ledFlash(LED_FLASH_MS);
  }
  rwDisplayNote(h);
}

// ------------------------------------------------------------
// JSON line parsing (fixed, flat schema — no library needed)
// ------------------------------------------------------------

static const char* rwJsonFind(const char* line, const char* key) {
  char pat[12];
  snprintf(pat, sizeof(pat), "\"%s\":", key);
  const char* p = strstr(line, pat);
  return p ? p + strlen(pat) : nullptr;
}

static bool rwJsonInt(const char* line, const char* key, int* out) {
  const char* p = rwJsonFind(line, key);
  if (!p || !(*p == '-' || isdigit((unsigned char)*p))) return false;
  *out = atoi(p);
  return true;
}

static bool rwJsonStr(const char* line, const char* key, char* out, size_t cap) {
  const char* p = rwJsonFind(line, key);
  if (!p || *p != '"') return false;
  p++;
  size_t o = 0;
  while (*p && *p != '"' && o + 1 < cap) out[o++] = *p++;
  out[o] = '\0';
  return true;
}

static bool rwParse(const char* line, RwHit& h) {
  int c, v;
  if (!rwJsonStr(line, "m", h.m, sizeof(h.m)) || !rwJsonInt(line, "c", &c)) return false;
  if (c < RW_POLICE || c > RW_LOW) return false;
  h.c = (int8_t)c;
  if (!rwJsonStr(line, "l", h.l, sizeof(h.l))) h.l[0] = '\0';
  char s[4];
  h.s     = (rwJsonStr(line, "s", s, sizeof(s)) && s[0]) ? s[0] : 'b';
  h.r     = rwJsonInt(line, "r", &v)   ? (int16_t)v : -100;
  h.t     = rwJsonInt(line, "t", &v)   ? (int16_t)v : 0;
  h.isNew = rwJsonInt(line, "new", &v) && v;
  h.cf    = rwJsonInt(line, "cf", &v)  ? (uint8_t)constrain(v, 0, TIER_COUNT - 1) : TIER_OUI;
  h.b     = (rwJsonStr(line, "b", s, sizeof(s)) && s[0]) ? s[0] : '?';
  h.close = rwJsonInt(line, "cl", &v) && v;
  h.drone = rwJsonInt(line, "dr", &v) && v;
  h.ch    = (rwJsonInt(line, "ch", &v) && v >= 1 && v <= 14) ? (uint8_t)v : 0;
  return true;
}

// Set key's value in a flat JSON line to `val` (raw JSON text: 1, "x"),
// appending the pair if the key is missing. False if it won't fit in cap.
static bool rwLineSet(char* line, size_t cap, const char* key, const char* val) {
  char pat[12];
  snprintf(pat, sizeof(pat), "\"%s\":", key);
  const size_t len = strlen(line), vlen = strlen(val);
  char* p = strstr(line, pat);
  if (!p) {
    if (len < 2 || line[len - 1] != '}' || len + strlen(pat) + vlen + 1 >= cap) return false;
    snprintf(line + len - 1, cap - len + 1, ",%s%s}", pat, val);
    return true;
  }
  char* v = p + strlen(pat);
  char* e = v;
  if (*e == '"') { e++; while (*e && *e != '"') e++; if (*e) e++; }
  else           { while (*e && *e != ',' && *e != '}') e++; }
  if (len - (size_t)(e - v) + vlen >= cap) return false;
  memmove(v + vlen, e, strlen(e) + 1);
  memcpy(v, val, vlen);
  return true;
}

// esp_reset_reason() codes, for the serial log.
static const char* rwResetName(int r) {
  switch (r) {
    case ESP_RST_POWERON:   return "power on";
    case ESP_RST_SW:        return "software restart";
    case ESP_RST_PANIC:     return "CRASH";
    case ESP_RST_INT_WDT:   return "interrupt watchdog";
    case ESP_RST_TASK_WDT:  return "loop watchdog (hung)";
    case ESP_RST_WDT:       return "watchdog";
    case ESP_RST_BROWNOUT:  return "brownout (power dip)";
    case ESP_RST_EXT:       return "reset pin";
    default:                return "other";
  }
}

// ------------------------------------------------------------
// Line input: one byte stream -> lines
// ------------------------------------------------------------
//
// Bytes arrive on the NimBLE host task (RX writes, peer notifications); a
// stream buffer hands them to loop(), which reassembles lines. Each source
// has its own, so a line split over two notifications from B can't be
// spliced with bytes from C.
struct RwLineIn {
  StreamBufferHandle_t buf;
  char                 line[RW_LINE_MAX];
  size_t               len;
};

static void rwLineInBegin(RwLineIn& in) {
  in.buf = xStreamBufferCreate(1024, 1);
  in.len = 0;
}

static void rwLineInFeed(RwLineIn& in, const uint8_t* data, size_t len) {
  if (in.buf && data && len) xStreamBufferSend(in.buf, data, len, 0);
}

template <typename Handle>
static void rwLineInPoll(RwLineIn& in, Handle handle) {
  if (!in.buf) return;
  uint8_t chunk[64];
  size_t n;
  while ((n = xStreamBufferReceive(in.buf, chunk, sizeof(chunk), 0)) > 0) {
    for (size_t i = 0; i < n; i++) {
      const char ch = (char)chunk[i];
      if (ch == '\n' || ch == '\r') {
        if (in.len > 0) {
          in.line[in.len] = '\0';
          handle(in.line);
          in.len = 0;
        }
      } else if (in.len < sizeof(in.line) - 1) {
        in.line[in.len++] = ch;
      } else {
        in.len = 0;   // over-long line: drop it rather than parse half
      }
    }
  }
}

// ------------------------------------------------------------
// Board links — central side (RoadWatch-A)
// ------------------------------------------------------------
//
// A connects out to every peer board (B: BLE + buzzer, C: main Wi-Fi
// sniffer) as a BLE central. One task looks after all of them; each peer is
// found, connected, checked and rebuilt on its own, and none of it touches
// A's own server, so losing B or C never drops the phone.
#if RW_LINK_CENTRAL
#ifndef RW_LINK_PEER2
#define RW_LINK_PEER2 ""           // second peer board, e.g. "RoadWatch-C"; "" = none
#endif
#define RW_BUZZER_PEER      'B'    // gets A's and C's hits for its buzzer
#define RW_LINK_SCAN_S      2      // seconds per search burst
#define RW_LINK_RETRY_MS    3000
#define RW_LINK_IDLE_MS     10000  // retry gap once a peer has been missing a while
#define RW_PEER_TIMEOUT_MS  6000   // no line this long = peer lost
#define RW_PEERS            2

struct RwPeer {
  const char*                 name;
  char                        id;       // 'B' / 'C': last letter of the name
  NimBLEClient*               client;
  NimBLERemoteCharacteristic* rx;
  volatile bool               ready;
  volatile uint32_t           lastHb;   // last line of any kind from it
  volatile int                tr;       // its devices seen in the last 30 s
  volatile int                rate;     // per heartbeat: BLE adverts (B) / Wi-Fi frames (C); -1 = none yet
  uint32_t                    up;       // its uptime (s) in its last heartbeat: a drop = it rebooted
  int                         rr;       // its reset reason (esp_reset_reason), -1 = not heard
  int                         hf;       // its lowest free heap since boot, KB
  bool                        found;    // seen in the last search
  NimBLEAddress               addr;
  RwLineIn                    in;
  RwOutbox                    box;      // lines waiting to be written to it
};
static RwPeer rwPeers[RW_PEERS] = {{RW_LINK_PEER}, {RW_LINK_PEER2}};
static SemaphoreHandle_t rwLinkMux = nullptr;   // guards each peer's client / rx

static inline bool rwPeerUsed(const RwPeer& p) { return p.name && p.name[0]; }
static inline bool rwPeerConnected(const RwPeer& p) { return p.client && p.client->isConnected(); }

static RwPeer* rwPeerFor(char id) {
  for (auto& p : rwPeers)
    if (rwPeerUsed(p) && p.id == id) return &p;
  return nullptr;
}
static bool rwPeerAlive(char id) {
  const RwPeer* p = rwPeerFor(id);
  return p && p->ready && millis() - p->lastHb < RW_PEER_TIMEOUT_MS;
}
static bool rwHasPeer(char id) { return rwPeerFor(id) != nullptr; }
static int rwPeerRate(char id) {
  const RwPeer* p = rwPeerFor(id);
  return (p && rwPeerAlive(id)) ? p->rate : -1;
}

class RwClientCallbacks : public NimBLEClientCallbacks {
  void onDisconnect(NimBLEClient* c) override {
    for (auto& p : rwPeers)
      if (p.client == c) p.ready = false;
  }
};
static RwClientCallbacks rwClientCb;

// One notify callback per peer slot, so bytes land in that peer's buffer.
template <int I>
static void rwOnPeerNotify(NimBLERemoteCharacteristic*, uint8_t* data, size_t len, bool) {
  rwLineInFeed(rwPeers[I].in, data, len);
}
static_assert(RW_PEERS == 2, "add an rwOnPeerNotify<> entry per peer");
static void (*const rwPeerNotify[RW_PEERS])(NimBLERemoteCharacteristic*, uint8_t*, size_t, bool) = {
  rwOnPeerNotify<0>, rwOnPeerNotify<1>,
};

// One search burst for every peer not connected. Active scan: NimBLE puts
// the device name in the scan response. Returns how many were found.
static int rwFindPeers() {
  NimBLEScan* s = NimBLEDevice::getScan();
  s->setActiveScan(true);
  s->setInterval(100);
  s->setWindow(30);          // ~30% for 2 s — Wi-Fi keeps most of the radio
  s->setDuplicateFilter(true);
  for (auto& p : rwPeers) p.found = false;
  NimBLEScanResults res = s->start(RW_LINK_SCAN_S, false);
  int n = 0;
  for (int i = 0; i < res.getCount(); i++) {
    NimBLEAdvertisedDevice d = res.getDevice(i);
    for (auto& p : rwPeers) {
      if (!rwPeerUsed(p) || p.found || rwPeerConnected(p) || d.getName() != p.name) continue;
      p.addr  = d.getAddress();
      p.found = true;
      n++;
    }
  }
  s->clearResults();
  return n;
}

// Serial.printf rather than dualPrintf: this runs on the link task and
// dualPrintf formats into a shared static buffer owned by loop().
static void rwConnectPeer(int i) {
  RwPeer& p = rwPeers[i];
  if (!p.client) {
    p.client = NimBLEDevice::createClient();
    if (!p.client) { Serial.printf("[roadwatch] link: no client slot for %s\n", p.name); return; }
    p.client->setClientCallbacks(&rwClientCb, false);
    p.client->setConnectTimeout(5);
    p.client->setConnectionParams(40, 80, 0, 400);   // 50-100 ms, 4 s timeout
  }
  // Drop the old attribute tree under the mutex so loop() can't be halfway
  // through a write to a characteristic that's being freed.
  xSemaphoreTake(rwLinkMux, portMAX_DELAY);
  p.ready = false;
  p.rx    = nullptr;
  p.client->deleteServices();
  xSemaphoreGive(rwLinkMux);

  if (!p.client->connect(p.addr, false)) {
    Serial.printf("[roadwatch] link connect to %s failed\n", p.name);
    return;
  }
  NimBLERemoteService*        svc = p.client->getService(FY_NUS_SVC_UUID);
  NimBLERemoteCharacteristic* tx  = svc ? svc->getCharacteristic(FY_NUS_TX_UUID) : nullptr;
  NimBLERemoteCharacteristic* rx  = svc ? svc->getCharacteristic(FY_NUS_RX_UUID) : nullptr;
  if (!tx || !rx || !tx->subscribe(true, rwPeerNotify[i])) {
    Serial.printf("[roadwatch] link: %s has no usable NUS — dropping\n", p.name);
    p.client->disconnect();
    return;
  }
  xSemaphoreTake(rwLinkMux, portMAX_DELAY);
  p.rx     = rx;
  p.lastHb = millis();
  p.ready  = true;
  xSemaphoreGive(rwLinkMux);
  Serial.printf("[roadwatch] linked to %s (mtu %u)\n", p.name, (unsigned)p.client->getMTU());
}

static void rwLinkTask(void*) {
  uint32_t misses = 0;
  for (;;) {
    bool missing = false, dropped = false;
    for (auto& p : rwPeers) {
      if (!rwPeerUsed(p)) continue;
      if (rwPeerConnected(p)) {
        if (p.ready && millis() - p.lastHb < 2 * RW_PEER_TIMEOUT_MS) continue;
        // Connected but never finished setup, or it went silent: rebuild
        // this one link only.
        Serial.printf("[roadwatch] link to %s stale — reconnecting\n", p.name);
        p.client->disconnect();
        dropped = true;
        continue;
      }
      p.ready = false;
      missing = true;
    }
    if (dropped || !missing) {
      vTaskDelay(pdMS_TO_TICKS(500));
      continue;
    }
    if (!rwFindPeers()) {
      // A board that isn't fitted (or is off) shouldn't keep A scanning
      // every few seconds for the whole drive.
      misses++;
      vTaskDelay(pdMS_TO_TICKS(misses < 10 ? RW_LINK_RETRY_MS : RW_LINK_IDLE_MS));
      continue;
    }
    misses = 0;
    for (int i = 0; i < RW_PEERS; i++)
      if (rwPeers[i].found) rwConnectPeer(i);
  }
}

// One line to a peer. Never waits on the mutex. Returns false when the line
// should be retried: link busy, or the BLE stack had no buffer for it. A
// line already half-written is not retried (the peer would see it twice);
// the half line is discarded by the peer's parser.
static bool rwPeerWrite(RwPeer& p, const char* line) {
  if (!p.ready || !rwLinkMux) return true;   // link down: nobody is listening
  if (xSemaphoreTake(rwLinkMux, 0) != pdTRUE) return false;
  bool ok = true;
  if (p.ready && p.rx && p.client) {
    char buf[RW_LINE_MAX + 2];
    int n = snprintf(buf, sizeof(buf), "%s\n", line);
    if (n >= (int)sizeof(buf)) n = sizeof(buf) - 1;
    const uint16_t mtu   = p.client->getMTU();
    const int      chunk = (mtu > 3) ? mtu - 3 : 20;
    if (os_msys_num_free() < (n + chunk - 1) / chunk + 1) {
      ok = false;
    } else {
      for (int off = 0; off < n; off += chunk) {
        const int len = (n - off < chunk) ? n - off : chunk;
        if (!p.rx->writeValue((uint8_t*)buf + off, len, false)) { ok = (off != 0); break; }
      }
    }
  }
  xSemaphoreGive(rwLinkMux);
  return ok;
}

static void rwPeerSend(RwPeer& p, const char* line) {
  rwOutboxSend(p.box, line, [&p](const char* l) { return rwPeerWrite(p, l); });
}

static void rwLinkBegin() {
  rwLinkMux = xSemaphoreCreateMutex();
  for (auto& p : rwPeers) {
    p.rate = -1;
    p.rr   = -1;
    if (!rwPeerUsed(p)) continue;
    p.id = p.name[strlen(p.name) - 1];
    rwLineInBegin(p.in);
    dualPrintf("[roadwatch] board link: central, looking for %s\n", p.name);
  }
  xTaskCreatePinnedToCore(rwLinkTask, "rwlink", 4096, nullptr, 1, nullptr, 0);
}

static void rwOutboxTick() {
  rwOutboxFlush(rwNusBox, rwNusTry);
  for (auto& p : rwPeers)
    if (rwPeerUsed(p)) rwOutboxFlush(p.box, [&p](const char* l) { return rwPeerWrite(p, l); });
}

// ------------------------------------------------------------
// Cross-board merge (decision in rw_policy.h)
// ------------------------------------------------------------
#define RW_MERGE_SLOTS 48

struct RwMergeSlot {
  bool         used;
  char         m[18];
  char         l[21];   // label the phone has
  RwMergeState st;
};
static RwMergeSlot rwMergeTab[RW_MERGE_SLOTS];

// Folds a Wi-Fi hit into the merge table and rewrites the line to what the
// phone should see ("new", "t", "cl", and "c"/"l" when the other board's
// category wins). Returns false for a duplicate to hold back.
static bool rwMergeApply(RwHit& h, char* line, size_t cap) {
  const uint32_t now = millis();
  int slot = -1, freeSlot = -1, oldest = -1;
  for (int i = 0; i < RW_MERGE_SLOTS; i++) {
    const RwMergeSlot& e = rwMergeTab[i];
    if (!e.used) { if (freeSlot < 0) freeSlot = i; continue; }
    if (strcmp(e.m, h.m) == 0) { slot = i; break; }
    if (oldest < 0 || now - e.st.at > now - rwMergeTab[oldest].st.at) oldest = i;
  }
  const bool fresh = slot < 0 || now - rwMergeTab[slot].st.at >= RW_MERGE_FORGET_MS;
  if (slot < 0) slot = (freeSlot >= 0) ? freeSlot : oldest;
  RwMergeSlot& s = rwMergeTab[slot];
  if (fresh) {
    memset(&s, 0, sizeof(s));
    s.used = true;
    strlcpy(s.m, h.m, sizeof(s.m));
  }
  const RwMergeIn  in = {h.b, h.c, h.r, h.t, h.isNew, h.close};
  const RwMergeOut o  = rwMerge(s.st, fresh, in, now);
  if (!o.forward) return false;

  char v[28];
  if (o.c != h.c) {          // keep the category (and its label) the phone already has
    h.c = o.c;
    strlcpy(h.l, s.l, sizeof(h.l));
    snprintf(v, sizeof(v), "%d", h.c);
    rwLineSet(line, cap, "c", v);
    snprintf(v, sizeof(v), "\"%s\"", h.l);
    rwLineSet(line, cap, "l", v);
  } else {
    strlcpy(s.l, h.l, sizeof(s.l));
  }
  if (o.isNew != h.isNew) { h.isNew = o.isNew; rwLineSet(line, cap, "new", o.isNew ? "1" : "0"); }
  if (o.close != h.close) { h.close = o.close; rwLineSet(line, cap, "cl", o.close ? "1" : "0"); }
  if (o.t != h.t) {
    h.t = o.t;
    snprintf(v, sizeof(v), "%d", h.t);
    rwLineSet(line, cap, "t", v);
  }
  return true;
}

// Every detection on A — its own and its peers' — ends here: SD log (all
// of them, duplicates included, for survey comparisons), then the merge,
// then phone, B's buzzer, LED and screen.
static void rwDeliver(RwHit& h, char* line, size_t cap, bool remote) {
  rwLogLine(line);
  if (h.s == 'w' && !rwMergeApply(h, line, cap)) return;   // weaker duplicate of A/C
  rwNusOut(line, h.c);
  if (h.b != RW_BUZZER_PEER && (h.c != RW_LOW || h.drone))  // B beeps for its own hits itself
    if (RwPeer* b = rwPeerFor(RW_BUZZER_PEER)) rwPeerSend(*b, line);
  rwNote(h, remote);
}
#else
static inline bool rwPeerAlive(char) { return false; }
static inline bool rwHasPeer(char) { return false; }
static inline int  rwPeerRate(char) { return -1; }
static inline void rwLinkBegin() {}
static void rwOutboxTick() { rwOutboxFlush(rwNusBox, rwNusTry); }
#endif

// ------------------------------------------------------------
// Incoming lines (peer notifications on A, RX writes everywhere)
// ------------------------------------------------------------
//
// RX writes: phone commands on any board; A's lines on B and C.
static RwLineIn rwLocalIn;

class RwRxCallbacks : public NimBLECharacteristicCallbacks {
  void onWrite(NimBLECharacteristic* c) override {
    NimBLEAttValue v = c->getValue();
    rwLineInFeed(rwLocalIn, v.data(), v.length());
  }
};
static RwRxCallbacks rwRxCb;

static bool rwSurveyRemote(const char* line);   // rw_survey.h
static void rwSurveyMark();                     // rw_survey.h

// Phone -> board commands on NUS RX, kept short (they must fit a 20-byte
// write before MTU exchange):
//   {"cmd":"sv","on":1}   stream survey lines to the phone (dashboard Devices view)
//   {"cmd":"mark"}        same as pressing BOOT; A passes it on to B and C,
//                         so every board snapshots what it heard
//   {"cmd":"bz","p":0}    buzzer test (rwBuzzTest); A passes it on to B
// The survey stream is off until the dashboard asks, so a normal drive
// doesn't spend link airtime on it.
static volatile bool rwPhoneSurvey = false;

static void rwHandleCommand(const char* line) {
  char cmd[8];
  if (!rwJsonStr(line, "cmd", cmd, sizeof(cmd))) return;
  int on;
  if (strcmp(cmd, "sv") == 0 && rwJsonInt(line, "on", &on)) {
    rwPhoneSurvey = on != 0;
    char ack[48];
    snprintf(ack, sizeof(ack), "{\"ack\":\"sv\",\"on\":%d,\"b\":\"%s\"}", rwPhoneSurvey ? 1 : 0,
             FY_BOARD_ID);
    rwSendImportant(ack);
  } else if (strcmp(cmd, "mark") == 0) {
    rwSurveyMark();
#if RW_LINK_CENTRAL
    for (auto& p : rwPeers)
      if (rwPeerUsed(p)) rwPeerSend(p, "{\"cmd\":\"mark\"}");
#endif
  } else if (strcmp(cmd, "bz") == 0 && rwJsonInt(line, "p", &on)) {
    rwBuzzTest(on);
#if RW_LINK_CENTRAL
    // The buzzer is on B. Acked so the dashboard can say whether B got it.
    RwPeer* b = rwPeerFor(RW_BUZZER_PEER);
    char fwd[24], ack[48];
    snprintf(fwd, sizeof(fwd), "{\"cmd\":\"bz\",\"p\":%d}", on);
    if (b) rwPeerSend(*b, fwd);
    snprintf(ack, sizeof(ack), "{\"ack\":\"bz\",\"p\":%d,\"bl\":%d}", on,
             rwPeerAlive(RW_BUZZER_PEER) ? 1 : 0);
    rwSendImportant(ack);
#endif
  }
}

// Survey line to the phone. With the stream on (dashboard debug toggle):
// everything except "gone" — the dashboard ages devices out itself, and it
// halves the traffic. With it off: only marks and their "at" snapshots, so
// pressing Mark after a miss always shows what was (or wasn't) around.
static void rwPhoneSurveyOut(const char* line) {
#if RW_LINK_CENTRAL
  const bool snapshot = strstr(line, "\"sv\":\"at\"") || strstr(line, "\"sv\":\"mark\"");
  if (snapshot || (rwPhoneSurvey && !strstr(line, "\"sv\":\"gone\""))) rwSendBulk(line);
#else
  (void)line;
#endif
}


// from: the peer board the line came from ('B' / 'C', on A), 0 for RX writes.
static void rwHandleRemoteLine(const char* line, char from) {
  if (line[0] != '{') return;
  if (rwJsonFind(line, "cmd")) { rwHandleCommand(line); return; }
#if RW_LINK_CENTRAL
  RwPeer* peer = from ? rwPeerFor(from) : nullptr;
  if (peer) peer->lastHb = millis();   // any line proves the link is alive
#else
  (void)from;
#endif
  if (rwSurveyRemote(line)) return;   // survey: SD + serial (+ phone on request)
  int v;
  if (rwJsonInt(line, "hb", &v)) {
#if RW_LINK_CENTRAL
    if (peer) {
      if (rwJsonInt(line, "tr", &v)) peer->tr = v;
      if (rwJsonInt(line, "rr", &v)) peer->rr = v;
      if (rwJsonInt(line, "hf", &v)) peer->hf = v;
      if (rwJsonInt(line, "up", &v)) {
        // A peer that restarted (crash, watchdog, brownout) shows up as its
        // uptime going backwards. Logged to serial and SD so it isn't missed.
        if (peer->up && (uint32_t)v < peer->up) {
          char ev[96];
          snprintf(ev, sizeof(ev), "{\"ev\":\"reboot\",\"b\":\"%c\",\"rr\":%d,\"was_up\":%lu}",
                   peer->id, peer->rr, (unsigned long)peer->up);
          dualPrintf("[roadwatch] %c REBOOTED (reset reason %d — %s) after %lus\n", peer->id,
                     peer->rr, rwResetName(peer->rr), (unsigned long)peer->up);
          rwLogLine(ev);
        }
        peer->up = (uint32_t)v;
      }
      // Radio activity: B's BLE adverts ("ad") or C's Wi-Fi frames ("fr"),
      // shown on the screen and phone so a dead radio is obvious.
      if (rwJsonInt(line, "ad", &v) || rwJsonInt(line, "fr", &v)) peer->rate = v;
    }
#endif
    return;
  }
  RwHit h;
  if (!rwParse(line, h)) return;
#if RW_LINK_CENTRAL
  char buf[RW_LINE_MAX];
  strlcpy(buf, line, sizeof(buf));
  dualPrintf("[roadwatch] %c: %s\n", h.b, buf);
  rwDeliver(h, buf, sizeof(buf), /*remote=*/true);
#else
  rwLogLine(line);
  rwNote(h, /*remote=*/true);   // B: A's and C's hits, for the buzzer
#endif
}

static void rwPollInput() {
  rwLineInPoll(rwLocalIn, [](const char* l) { rwHandleRemoteLine(l, 0); });
#if RW_LINK_CENTRAL
  for (auto& p : rwPeers)
    if (rwPeerUsed(p)) rwLineInPoll(p.in, [&p](const char* l) { rwHandleRemoteLine(l, p.id); });
#endif
}

// ------------------------------------------------------------
// Per-device tracker (this board's own hits)
// ------------------------------------------------------------

struct RwDev {
  bool      used;
  uint8_t   mac[6];
  char      src;          // 'w' / 'b'
  int8_t    cat;
  uint8_t   cf;           // best tier seen since (re)discovery
  AlertType type;         // alert type behind cf
  float     ema;
  float     lastSentEma;
  uint32_t  firstSeen;    // (re)discovery time: channel focus only for fresh devices
  uint32_t  lastSeen;
  uint32_t  lastSent;
  uint16_t  count;
  char      name[21];
  char      label[21];    // overrides rwLabel() (SSID rules, transit demotion)
  uint32_t  holdUntil;    // nonzero: first send deferred until then (fleet)
  uint32_t  closeAt;      // last strong-signal alarm (0 = never)
  bool      close;        // the line being sent is a strong-signal alarm
  uint8_t   ch;           // Wi-Fi channel of the latest hit (0 = BLE / unknown)
};
static RwDev rwDev[RW_TRACK_SLOTS];

// Civilian routers (transit, consumer hotspots): the NIC-specific half of a
// BSSID that beaconed a demoting SSID. Multi-SSID routers (Cradlepoint) give
// each SSID its own BSSID by changing the first byte, so the last three
// bytes identify the router.
struct RwTransit { uint8_t tail[3]; uint32_t at; int8_t rule; };
static RwTransit rwTransit[RW_TRANSIT_SLOTS];

// Fixed installations you pass every day that would otherwise alert each
// time (a business's Peplink, a known home Cradlepoint). Still logged to
// serial / SD, never sent to the phone or buzzer.
//
// Your own list goes in src/raw/rw_local.h (gitignored, so the locations of
// the sites you drive past never get published); see rw_local.example.h:
//   #define RW_LOCAL_IGNORE_MACS  {0xd4, 0x13, 0xf8, 0x00, 0x00, 0x01},
#if __has_include("rw_local.h")
#include "rw_local.h"
#endif
#ifndef RW_LOCAL_IGNORE_MACS
#define RW_LOCAL_IGNORE_MACS
#endif
static const uint8_t rw_ignore_macs[][6] = {
  RW_LOCAL_IGNORE_MACS
  {0, 0, 0, 0, 0, 0},   // terminator: never a real transmitter
};

static bool rwIgnored(const uint8_t* mac) {
  for (const auto& m : rw_ignore_macs)
    if (memcmp(m, mac, 6) == 0) return true;
  return false;
}
static uint8_t   rwTransitNext = 0;

// Rule index of the civilian network seen on this router, or -1.
static int rwTransitRule(const uint8_t* mac) {
  const uint32_t now = millis();
  for (int i = 0; i < RW_TRANSIT_SLOTS; i++)
    if (rwTransit[i].at && now - rwTransit[i].at < RW_TRANSIT_TTL_MS &&
        memcmp(rwTransit[i].tail, mac + 3, 3) == 0) return rwTransit[i].rule;
  return -1;
}

static void rwSendDev(RwDev& d, bool isNew);

static void rwNoteTransit(const uint8_t* mac, int rule) {
  int slot = -1;
  for (int i = 0; i < RW_TRANSIT_SLOTS; i++)
    if (memcmp(rwTransit[i].tail, mac + 3, 3) == 0) { slot = i; break; }
  if (slot < 0) { slot = rwTransitNext; rwTransitNext = (rwTransitNext + 1) % RW_TRANSIT_SLOTS; }
  memcpy(rwTransit[slot].tail, mac + 3, 3);
  { const uint32_t m = millis(); rwTransit[slot].at = m ? m : 1; }
  rwTransit[slot].rule = (int8_t)rule;

  // Demote a fleet router already being tracked: before its first alert if
  // it's still on hold, otherwise with a relabelled update to the phone.
  for (int i = 0; i < RW_TRACK_SLOTS; i++) {
    RwDev& d = rwDev[i];
    if (!d.used || d.cat != RW_FLEET || memcmp(d.mac + 3, mac + 3, 3) != 0) continue;
    d.cat = RW_LOW;
    strlcpy(d.label, road_ssid_rules[rule].label, sizeof(d.label));
    if (!d.holdUntil) rwSendDev(d, false);
  }
}

static void rwSendDev(RwDev& d, bool isNew) {
  RwHit h;
  macToStr(d.mac, h.m, sizeof(h.m));
  if (d.label[0]) strlcpy(h.l, d.label, sizeof(h.l));
  else            rwLabel(h.l, sizeof(h.l), d.type, d.cat, d.mac);
  h.c     = d.cat;
  h.s     = d.src;
  h.r     = (int16_t)lroundf(d.ema);
  h.t     = isNew ? 0 : (int16_t)lroundf(d.ema - d.lastSentEma);
  h.isNew = isNew;
  h.cf    = d.cf;
  h.b     = FY_BOARD_ID[0];
  h.close = d.close;
  h.ch    = d.ch;
  {
    const int si = survOuiIndex(d.mac);
    h.drone = si >= 0 && surv_oui_meta[si].cat == SC_DRONE;
  }
  d.close = false;

  // "ch": the Wi-Fi channel the hit was heard on, so drive data shows where
  // targets actually live (BLE hits have none).
  char chs[10] = "";
  if (h.ch) snprintf(chs, sizeof(chs), ",\"ch\":%u", (unsigned)h.ch);
  char line[RW_LINE_MAX];
  snprintf(line, sizeof(line),
           "{\"m\":\"%s\",\"l\":\"%s\",\"c\":%d,\"s\":\"%c\",\"r\":%d,\"t\":%d,"
           "\"n\":%u,\"nm\":\"%s\",\"new\":%d,\"cf\":%u,\"md\":\"%s\",\"b\":\"%s\"%s%s%s}",
           h.m, h.l, h.c, h.s, h.r, h.t, (unsigned)d.count, d.name, isNew ? 1 : 0,
           (unsigned)h.cf, rwMethodCode(d.type), FY_BOARD_ID, chs, h.close ? ",\"cl\":1" : "",
           h.drone ? ",\"dr\":1" : "");

  d.lastSent    = millis();
  d.lastSentEma = d.ema;

#if RW_LINK_CENTRAL
  rwDeliver(h, line, sizeof(line), /*remote=*/false);   // merge with C, then phone / B / screen / SD
#else
  rwNusOut(line, h.c);                     // B / C: to A (or a phone directly)
  rwLogLine(line);
  rwNote(h, /*remote=*/false);
#endif
}

// Every raw hit lands here (before the serial dedupe), so RSSI smoothing sees
// all of them; the per-device rate limit decides what goes out.
// road: index into road_ssid_rules[] for ALERT_SSID_ROAD hits, else -1.
static void rwTrackHit(AlertType type, const uint8_t* mac, int8_t rssi, const char* name,
                       int road = -1, uint8_t ch = 0) {
  const uint8_t tier = alertTypeToTier(type);
  int8_t cat = (road >= 0) ? road_ssid_rules[road].cat
                           : rwPhoneCat(alertTypeToMethod(type), mac, tier);
  if (cat < 0) return;
  const char* label = (road >= 0) ? road_ssid_rules[road].label : nullptr;

  if (rwIgnored(mac)) return;
  if (road >= 0 && road_ssid_rules[road].demote) rwNoteTransit(mac, road);
  if (cat == RW_FLEET) {
    const int tr = rwTransitRule(mac);
    if (tr >= 0) { cat = RW_LOW; label = road_ssid_rules[tr].label; }
  }

  const uint32_t now = millis();
  int slot = -1, freeSlot = -1, oldest = -1;
  for (int i = 0; i < RW_TRACK_SLOTS; i++) {
    if (!rwDev[i].used) { if (freeSlot < 0) freeSlot = i; continue; }
    if (memcmp(rwDev[i].mac, mac, 6) == 0) { slot = i; break; }
    if (oldest < 0 || now - rwDev[i].lastSeen > now - rwDev[oldest].lastSeen) oldest = i;
  }

  const bool isNew = (slot < 0) || (now - rwDev[slot].lastSeen > RW_REDISCOVER_MS);
  if (slot < 0) slot = (freeSlot >= 0) ? freeSlot : oldest;   // else evict the longest-silent
  RwDev& d = rwDev[slot];

  // addr1 / addr3 "echo" hits: the frame came from some other station
  // talking to this device, so its RSSI is that station's, not the device's.
  const bool echo = type == ALERT_OUI_ADDR1 || type == ALERT_OUI_ADDR3;
  bool promoted = false;   // turned more urgent (fleet -> police): say so now

  if (isNew) {
    memset(&d, 0, sizeof(d));
    d.used = true;
    memcpy(d.mac, mac, 6);
    d.src  = alertTypeIsBle(type) ? 'b' : 'w';
    d.cat  = cat;
    d.cf   = tier;
    d.type = type;
    d.ema  = d.lastSentEma = rssi;
    d.firstSeen = now;
    if (label) strlcpy(d.label, label, sizeof(d.label));
  } else {
    // Echo RSSI only while echoes are all we have for this device.
    if (!echo || d.cf <= TIER_ECHO)
      d.ema = RW_EMA_ALPHA * rssi + (1.0f - RW_EMA_ALPHA) * d.ema;
    // Category: rwTrackAdopt (rw_policy.h). A transit demotion sticks, and
    // an SSID rule beats the router's bare vendor OUI.
    if (rwTrackAdopt(d.cat, d.cf, cat, tier, road >= 0)) {
      promoted = cat < d.cat && cat != RW_LOW;
      if (tier > d.cf) d.cf = tier;
      d.type = type; d.cat = cat;
      d.label[0] = '\0';
      if (label) strlcpy(d.label, label, sizeof(d.label));
    }
  }
  if (name && name[0] && !d.name[0]) rwSanitize(d.name, sizeof(d.name), name);
  if (ch >= 1 && ch <= 14) d.ch = ch;
  if (d.count < 0xFFFF) d.count++;
  d.lastSeen = now;

  if (isNew && d.cat == RW_FLEET) d.holdUntil = (now + RW_FLEET_HOLD_MS) | 1;

  // Strong-signal alarm: police / fleet this loud is right here. Never on an
  // echo: a phone next to you talking to a distant router isn't the router.
  const bool close = !echo && (d.cat == RW_POLICE || d.cat == RW_FLEET) &&
                     rssi >= RW_CLOSE_RSSI &&
                     (!d.closeAt || now - d.closeAt >= RW_CLOSE_GAP_MS);
  if (close) { d.closeAt = now; d.close = true; }

  // The fleet hold only waits for a transit sibling; a router that has just
  // shown itself to be police goes out at once.
  const bool wasHeld = d.holdUntil != 0;
  const bool held    = wasHeld && !(promoted && d.cat == RW_POLICE);
  const uint32_t minGap = (d.cat == RW_LOW) ? RW_LOW_SEND_MIN_MS : RW_SEND_MIN_MS;
  if (!rwShouldSend(isNew, held, close || promoted, now - d.lastSent, minGap)) return;
  const bool sendAsNew = isNew || wasHeld;   // a released hold is still the first sighting
  d.holdUntil = 0;
  rwSendDev(d, sendAsNew);
}

// Channel focus (flockyou_promiscious.cpp) only for police / fleet devices
// this board started tracking recently. Not for ignored sites, transit-
// demoted buses (low) or a router you've been parked next to: those would
// pin the hopper on one channel for 1.2 s in every 4 s.
#define RW_FOCUS_FRESH_MS 30000
static bool rwWantsFocus(const uint8_t* mac) {
  const uint32_t now = millis();
  for (int i = 0; i < RW_TRACK_SLOTS; i++) {
    const RwDev& d = rwDev[i];
    if (!d.used || memcmp(d.mac, mac, 6) != 0) continue;
    return (d.cat == RW_POLICE || d.cat == RW_FLEET) && now - d.firstSeen < RW_FOCUS_FRESH_MS;
  }
  return false;
}

// Release fleet routers whose hold ran out (as low if a transit sibling showed up).
static void rwHoldTick() {
  const uint32_t now = millis();
  for (int i = 0; i < RW_TRACK_SLOTS; i++) {
    RwDev& d = rwDev[i];
    if (!d.used || !d.holdUntil || (int32_t)(now - d.holdUntil) < 0) continue;
    d.holdUntil = 0;
    rwSendDev(d, true);
  }
}

static int rwRecentCount() {
  const uint32_t now = millis();
  int n = 0;
  for (int i = 0; i < RW_TRACK_SLOTS; i++)
    if (rwDev[i].used && now - rwDev[i].lastSeen < RW_RECENT_MS) n++;
  return n;
}

// ------------------------------------------------------------
// Heartbeat + setup/tick
// ------------------------------------------------------------

static uint32_t rwLastHb = 0;
// Traffic heard in the last heartbeat window: Wi-Fi frames / BLE adverts.
static uint32_t rwFrRate = 0, rwAdRate = 0;
static uint32_t rwFrPrev = 0, rwAdPrev = 0;

static void rwHeartbeatTick() {
  const uint32_t now = millis();
  if (now - rwLastHb < RW_HB_MS) return;
  rwLastHb = now;
  rwFrRate = fyWifiFrameTotal - rwFrPrev;  rwFrPrev = fyWifiFrameTotal;
  rwAdRate = fyBleAdvTotal - rwAdPrev;     rwAdPrev = fyBleAdvTotal;
  int tr = rwRecentCount();
#if RW_LINK_CENTRAL
  for (auto& p : rwPeers)
    if (rwPeerUsed(p) && rwPeerAlive(p.id)) tr += p.tr;   // A/C overlap counts twice here
#endif
  char line[192];
  int n = snprintf(line, sizeof(line), "{\"hb\":1,\"ch\":%u,\"up\":%lu,\"tr\":%d,\"b\":\"%s\"",
                   FY_ENABLE_WIFI ? (unsigned)currentChannel : 0u, now / 1000UL, tr, FY_BOARD_ID);
#if FY_ENABLE_WIFI
  n += snprintf(line + n, sizeof(line) - n, ",\"fr\":%lu", (unsigned long)rwFrRate);
#endif
#if FY_ENABLE_BLE_SCAN
  n += snprintf(line + n, sizeof(line) - n, ",\"ad\":%lu", (unsigned long)rwAdRate);
#endif
#if RW_LINK_CENTRAL
  // bl/ba: board B linked / its BLE adverts. lc/cw: board C linked / its
  // Wi-Fi frames. Each pair only when that board is configured.
  if (rwHasPeer('B')) {
    n += snprintf(line + n, sizeof(line) - n, ",\"bl\":%d", rwPeerAlive('B') ? 1 : 0);
    if (rwPeerRate('B') >= 0) n += snprintf(line + n, sizeof(line) - n, ",\"ba\":%d", rwPeerRate('B'));
  }
  if (rwHasPeer('C')) {
    n += snprintf(line + n, sizeof(line) - n, ",\"lc\":%d", rwPeerAlive('C') ? 1 : 0);
    if (rwPeerRate('C') >= 0) n += snprintf(line + n, sizeof(line) - n, ",\"cw\":%d", rwPeerRate('C'));
  }
#endif
  // Delivery health: alert-queue drops (important / shed plain-OUI) and
  // outbox overflows. qd and od should stay 0.
  n += snprintf(line + n, sizeof(line) - n, ",\"qd\":%lu,\"ql\":%lu,\"od\":%lu",
                (unsigned long)fyQueueDropImportant, (unsigned long)fyQueueDropLow,
                (unsigned long)rwOutDrops);
  // Board health: why it last restarted, and the lowest free heap since boot.
  n += snprintf(line + n, sizeof(line) - n, ",\"rr\":%d,\"hf\":%u", (int)esp_reset_reason(),
                (unsigned)(ESP.getMinFreeHeap() / 1024));
  snprintf(line + n, sizeof(line) - n, "}");
  rwSendBulk(line);

  // Serial link health every 10 s: phone connections, free BLE buffers,
  // queued detection lines. A stuck outbox or free=0 means the phone gets nothing.
  static uint8_t rwDiagN = 0;
  if (++rwDiagN >= 5) {
    rwDiagN = 0;
    dualPrintf("[roadwatch] nus=%d mtu=%u ble_free=%d outbox=%u od=%lu qd=%lu ql=%lu"
               " heap=%uk min=%uk B=%s C=%s\n",
               (int)fyNusConnected, (unsigned)fyNusMtu, os_msys_num_free(),
               (unsigned)((rwNusBox.head + RW_OUTBOX - rwNusBox.tail) % RW_OUTBOX),
               (unsigned long)rwOutDrops, (unsigned long)fyQueueDropImportant,
               (unsigned long)fyQueueDropLow,
               (unsigned)(ESP.getFreeHeap() / 1024), (unsigned)(ESP.getMinFreeHeap() / 1024),
               !rwHasPeer('B') ? "-" : rwPeerAlive('B') ? "linked" : "down",
               !rwHasPeer('C') ? "-" : rwPeerAlive('C') ? "linked" : "down");
  }
}

// ------------------------------------------------------------
// B: warn on the buzzer when A isn't connected
// ------------------------------------------------------------
//
// B beeps for every board's hits only while A is linked to it; without A it
// hears just its own BLE, and A's screen is the only other sign. So B says
// so itself: 3 slow long tones after RW_LINKLOST_MS without A (a longer
// grace right after boot, while A is still starting), repeated every
// RW_LINKLOST_REPEAT_MS until A is back.
#define RW_LINKLOST_MS         20000
#define RW_LINKLOST_BOOT_MS    60000
#define RW_LINKLOST_REPEAT_MS  300000
static const uint16_t RW_PAT_LINKLOST[] = {350, 250, 350, 250, 350, 0};

static void rwLinkWatchTick() {
#if !RW_LINK_CENTRAL && USE_BUZZER
  // Explicit flags, not "0 = unset" timestamps: `now | 1` is 1 ms in the
  // future when millis() is even, `now - downAt` then wraps to ~4e9, and
  // the warning fired on the very first tick (seen at boot, 2026-12-05).
  static bool     everUp = false, down = false, warned = false;
  static uint32_t downAt = 0, warnedAt = 0;
  const uint32_t now = millis();
  if (fyNusConnected > 0) { everUp = true; down = false; warned = false; return; }
  if (!down) { down = true; downAt = now; }
  const uint32_t grace = everUp ? RW_LINKLOST_MS : RW_LINKLOST_BOOT_MS;
  if (now - downAt < grace) return;
  if (warned && now - warnedAt < RW_LINKLOST_REPEAT_MS) return;
  warned = true; warnedAt = now;
  dualPrintln("[roadwatch] no link to RoadWatch-A — only B's own hits will beep");
  rwPlay(RW_PAT_LINKLOST, 2);
#endif
}

static void rwBegin() {
  rwBuzzBegin();
  rwLineInBegin(rwLocalIn);
  rwLogBegin();
  rwLinkBegin();
}

static void rwTick() {
  rwPollInput();
  rwOutboxTick();
  rwHoldTick();
  rwLinkWatchTick();
  rwHeartbeatTick();
  rwLogTick();
}
