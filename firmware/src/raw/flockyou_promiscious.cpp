#include <Arduino.h>
#include <Adafruit_NeoPixel.h>
#include <WiFi.h>
#include "esp_wifi.h"
#include <ctype.h>
#include <string.h>
#include <SPIFFS.h>
#include <Preferences.h>
#include "display_dongle.h"
#include "surveil_ouis.h"
#define RW_IRAM IRAM_ATTR
#include "rw_policy.h"     // alert / queue / category policy (host-tested)
#include "rw_roadsig.h"    // police / fleet / transit SSID and BLE-name rules

// ============================================================
// CONFIG  (board defaults; override via platformio build_flags)
// ============================================================

#ifdef BOARD_LILYGO_T_DONGLE_S3
// LilyGO T-Dongle S3: ST7735 display + APA102 RGB (no buzzer).
#define USE_BUZZER         0
#define USE_LED            1
#define USE_APA102_LED     1
#define APA102_DATA_PIN    40
#define APA102_CLK_PIN     39
#define APA102_FLASH_R     255
#define APA102_FLASH_G     0
#define APA102_FLASH_B     0
#define MIRROR_SERIAL      0   // GPIO43 is UART TX on this board
#elif defined(BOARD_WAVESHARE_S3_LCD147)
// WaveShare ESP32-S3-LCD-1.47: onboard WS2812 on GPIO38, no buzzer (the edge
// holes need soldering). GPIO48 is the LCD backlight here, not an LED.
#define USE_BUZZER         0
#define LED_PIN            38
#define USE_LED            1
#define LED_ACTIVE_HIGH    0
#define MIRROR_SERIAL      0
#elif defined(BOARD_INLAND_ESP32)
// Inland ESP32 DevKit (classic ESP32-WROOM-32E): OSEPP active piezo on GPIO25,
// plain blue LED on GPIO2. There is no GPIO43 on the classic ESP32.
#define BUZZER_PIN         25
#define USE_BUZZER         1
#define BUZZER_ACTIVE      1   // self-oscillating piezo: drive DC, don't tone()
#define LED_PIN            2
#define USE_LED            1
#define USE_GPIO_LED       1   // single-colour LED: lit for the bright patterns only
#define MIRROR_SERIAL      0
#elif defined(BOARD_S3_N8R2)
// ESP32-S3-WROOM-1 N8R2 dev board ("RoadWatch-C"): onboard WS2812, no buzzer.
// Serial goes out the UART/COM port's bridge (GPIO43/44), so no mirror.
#define USE_BUZZER         0
#ifndef LED_PIN
#define LED_PIN            48  // DevKitC-1 v1.0 layout; v1.1 boards: -DLED_PIN=38
#endif
#define USE_LED            1
#define LED_ACTIVE_HIGH    0
#define MIRROR_SERIAL      0
#else
// Seeed XIAO ESP32-S3
#define BUZZER_PIN         3
#define USE_BUZZER         1
#define LED_PIN            48  // ESP32-S3-DevKitC-1 onboard WS2812 RGB (this board: GPIO48)
#define USE_LED            1
#define LED_ACTIVE_HIGH    0
#define MIRROR_SERIAL      1
#define MIRROR_TX_PIN      43
#endif

#define LED_FLASH_MS       120
#define MIRROR_BAUD        115200

// Radio roles (override via build_flags). A two-board setup splits them so
// each radio does one job full time; a single board runs both.
#ifndef FY_ENABLE_WIFI
#define FY_ENABLE_WIFI     1
#endif
#ifndef FY_ENABLE_BLE_SCAN
#define FY_ENABLE_BLE_SCAN 1
#endif
// BLE name the phone sees (NUS link). Give each board its own.
#ifndef FY_NUS_NAME
#define FY_NUS_NAME        "FlockFinder-S3"
#endif
// Active BLE scan: sends SCAN_REQ so devices return their scan response,
// which is where many put their name (e.g. Penguin battery packs).
#ifndef FY_BLE_ACTIVE
#define FY_BLE_ACTIVE      0
#endif
// Survey: log everything heard, not just matches (rw_survey.h).
#ifndef RW_SURVEY
#define RW_SURVEY          0
#endif

#define CHANNEL_MODE_FULL_HOP   0
#define CHANNEL_MODE_CUSTOM     1
#define CHANNEL_MODE_SINGLE     2

// Wi-Fi channel plan — build flags, so each board gets its own and it can be
// tuned from drive data without touching code (see platformio.ini):
//   FY_HOP_CHANNELS        visited in this order every pass. One entry = parked.
//   FY_HOP_INTERLEAVE      1: after each pass, one channel from
//                          FY_HOP_EXTRA_CHANNELS, rotating (11,6,1,2,11,6,1,3,...)
//   FY_HOP_EXTRA_CHANNELS
//   FY_DWELL_MS            time per channel
// Default order is reversed to aid faster detection. Credit to nsm_barri for
// the observation on the ascending hop order of the cameras.
#ifndef FY_HOP_CHANNELS
#define FY_HOP_CHANNELS 11, 6, 1
#endif
#ifndef FY_HOP_INTERLEAVE
#define FY_HOP_INTERLEAVE 1
#endif
#ifndef FY_HOP_EXTRA_CHANNELS
#define FY_HOP_EXTRA_CHANNELS 2, 3, 4, 5, 7, 8, 9, 10
#endif
// 150 ms: fast enough for highway (< 10 m at 70 mph per channel), still longer
// than Flock's ~125 ms hop so we catch two probe bursts per dwell.
#ifndef FY_DWELL_MS
#define FY_DWELL_MS 150
#endif

#define CHANNEL_MODE CHANNEL_MODE_CUSTOM
#define CHANNEL_DWELL_MS FY_DWELL_MS
#define SINGLE_CHANNEL 1
static const uint8_t customChannels[]  = {FY_HOP_CHANNELS};
static const size_t  customChannelCount = sizeof(customChannels) / sizeof(customChannels[0]);
static const uint8_t extraChannels[]   = {FY_HOP_EXTRA_CHANNELS};
static const size_t  extraChannelCount = sizeof(extraChannels) / sizeof(extraChannels[0]);

static const uint8_t fullHopChannels[] = {11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1};
static const size_t  fullHopChannelCount = sizeof(fullHopChannels) / sizeof(fullHopChannels[0]);

#define HEARTBEAT_MS    30000
#define RSSI_MIN        -100
#define ALERT_COOLDOWN_MS 5000

// A MAC we haven't heard from in REDISCOVER_MS counts as a fresh discovery in
// the detection table (LED pop, serial). Phone/buzzer "new" uses its own 60 s
// window — RW_REDISCOVER_MS in rw_link.h.
#define REDISCOVER_MS          30000

#define ENABLE_SSID_MATCH 0
#define CHECK_ADDR1 1   // re-enabled as a tiered path — see wifiSniffer()
#define CHECK_ADDR3 1   // re-enabled as a tiered path — see wifiSniffer()

// ============================================================
// CONFIDENCE TIERS
// ============================================================
//
// Every detection path stays live, but they are not equally trustworthy. Each
// carries a tier; the tier drives which sound plays, which method string wins
// when several paths hit the same MAC, and whether a broad hit is allowed to
// squat on the dedupe cooldown ahead of a better one.
//
//   4  wildcard_probe_ie_sig  OUI + wildcard SSID + IE fingerprint. The
//                              fingerprint is the community/LiteON drive-test
//                              signature (@NitekryDPaul/DeFlockJoplin), kept as
//                              half of the signature union with the
//                              firmware-derived set.
//   3  wildcard_probe         OUI + wildcard SSID, no IE verification
//   2  oui_addr2 / BLE        @NitekryDPaul: transmitter-side OUI, any frame.
//                             BLE hits (firmware-derived Penguin/FS-battery
//                             name, 0x09C8 mfg data, Flock/Raven GATT UUIDs)
//                             also land here — a battery pack or Flock GATT
//                             service on the air is high-confidence camera
//                             presence.
//   1  oui_addr1 / oui_addr3  @NitekryDPaul: receiver / BSSID OUI — AP echoes
//   0  ssid                   SSID keyword match (off by default)
//
// Tier 1 paths are second-hand: a nearby AP answering a camera's probe puts
// the camera MAC in addr1. Noisier, but they catch stations that are asleep
// during our dwell window and never transmit — the reason addr1 exists.
#define TIER_SSID    0
#define TIER_ECHO    1
#define TIER_OUI     2
#define TIER_PROBE   3
#define TIER_IE_SIG  4
#define TIER_COUNT   5

// Which tiers are allowed to make noise. Bit N = tier N. Default: everything
// audible. Runtime-settable over serial by the Flask dashboard, persisted to
// NVS so it survives a power cycle.
#define BEEP_MASK_DEFAULT 0x1F   // 0b11111 — all five tiers on
// Firmware-derived names (Flock camera firmware dump, 2026-09-16). Matching
// is case-insensitive — strcasestr_local() lowercases both sides — so these
// lowercase keywords still catch the mixed-case "Penguin-NNNNNNNNNN" /
// "FS Ext Battery" Penguin battery-pack advertisements. "flock" also covers
// the "Flock-XXXXXX" SoftAP SSID, built in WifiApService.java as "Flock-" +
// the last 6 hex chars of the WiFi MAC.
static const char* target_ssid_keywords[] = { "flock", "penguin", "fs ext battery" };
static const size_t SSID_KEYWORD_COUNT = sizeof(target_ssid_keywords) / sizeof(target_ssid_keywords[0]);

#define STOP_ON_SSID_HIT 0
#define STOP_ON_OUI_HIT  0
#define PROCESS_MGMT_FRAMES 1
#define PROCESS_DATA_FRAMES 1

// Persistence
#define MAX_DETECTIONS       200
#define FY_SESSION_FILE      "/session.json"
#define FY_SESSION_TMP       "/session.tmp"
#define FY_PREV_FILE         "/prev_session.json"
#define AUTOSAVE_INTERVAL_MS 60000
// Flock-You's Flask-era session file. RoadWatch never reads it, and each
// save rewrites ~30 KB of flash every minute: flash writes pause both cores
// (sniffer task, NimBLE host, the buzzer task) for tens of ms at a time.
// The RoadWatch envs build with 0; A's SD card is the drive log.
#ifndef FY_SESSION_PERSIST
#define FY_SESSION_PERSIST 1
#endif

// ============================================================
// TARGET OUI LIST  (all lowercase, colons only)
// ============================================================

// UNION of two provenance sets — 34 prefixes total:
//
// COMMUNITY FIELD-RESEARCH (@NitekryDPaul / DeFlockJoplin), 32 prefixes:
// synced with @NitekryDPaul's nite-oui-collection my_tested_flock.md,
// 2026-07-16 revision: 31 active prefixes, plus 82:6b:f2 from DeFlockJoplin.
// 82:6b:f2 has the locally-administered bit set, which is why matchOuiRaw()
// must NOT filter locally-administered MACs (see there).
static const char* target_ouis[] = {
  "70:c9:4e", "3c:91:80", "d8:f3:bc", "80:30:49", "b8:35:32",
  "14:5a:fc", "74:4c:a1", "08:3a:88", "9c:2f:9d", "c0:35:32",
  "94:08:53", "e4:aa:ea", "f4:6a:dd", "e0:0a:f6", "24:b2:b9",
  "00:f4:8d", "d0:39:57", "e8:d0:fc", "e0:4f:43", "b8:1e:a4",
  "70:08:94", "58:8e:81", "ec:1b:bd", "3c:71:bf", "58:00:e3",
  "90:35:ea", "5c:93:a2", "64:6e:69", "48:27:ea", "a4:cf:12",
  "14:b5:cd",
  "82:6b:f2",  // contributed by DeFlockJoplin (locally-administered bit set)

  // FIRMWARE-EXTRACTED (Flock Safety camera firmware dump, 2026-09-16;
  // Qualcomm MSM8953 + QCA9377 radio):
  //
  //   b4:1e:52  Flock Safety's own IEEE-registered OUI (MA-L, Atlanta HQ)
  //   00:03:7f  Qualcomm Atheros. The camera radio is a Qualcomm QCA9377 and
  //             the dump's default MACs use this prefix: 00-03-7f-50-00-01
  //             (bdwlan30.bin / fakeboar.bin) and 00-03-7f-4f-00-16 (otp30.bin).
  //
  // Cameras emit broadcast probe requests (~125 ms interval, channel-hopping)
  // from the QCA9377's LOWI geolocation scanning, so these prefixes appear in
  // addr2 on the air even with no AP association.
  "b4:1e:52",  // Flock Safety (IEEE MA-L)
  "00:03:7f"   // Qualcomm Atheros QCA9377 — firmware default MACs
};
static const size_t OUI_COUNT = sizeof(target_ouis) / sizeof(target_ouis[0]);

// Pre-compiled byte table — populated once in setup(), never touched again.
// Keeps matchOuiRaw entirely in IRAM with no flash-resident function calls.
static uint8_t oui_bytes[OUI_COUNT][3];

// Exact-MAC targets (WiFi addr1/2/3 and BLE address). Non-const so it lives
// in DRAM alongside oui_bytes for the IRAM sniffer callback.
// Your own devices (watchlist, reported as low priority "Watchlist device")
// go in the gitignored src/raw/rw_local.h as RW_LOCAL_TARGET_MACS, so they
// never get published; see rw_local.example.h.
#if __has_include("rw_local.h")
#include "rw_local.h"
#endif
#ifndef RW_LOCAL_TARGET_MACS
#define RW_LOCAL_TARGET_MACS
#endif
static uint8_t target_macs[][6] = {
  RW_LOCAL_TARGET_MACS
  {0, 0, 0, 0, 0, 0},   // terminator (keeps the array non-empty); not matched
};
static const size_t TARGET_MAC_COUNT = sizeof(target_macs) / sizeof(target_macs[0]) - 1;

// ============================================================
// ALERT QUEUE  (callback → loop, avoids Serial in WiFi task)
// ============================================================

// Sized for the 239-prefix surveillance list: streaming cameras/doorbells put
// hundreds of data frames a second through the sniffer, and a full ring drops
// new hits — including a passing car that's only in range for a few seconds.
// 256 slots gives ~2 s of headroom before loop() must drain.
#define ALERT_QUEUE_SIZE 256

typedef enum : uint8_t {
  ALERT_OUI_ADDR2       = 0,
  ALERT_OUI_ADDR1       = 1,
  ALERT_OUI_ADDR3       = 2,
  ALERT_SSID            = 3,
  // Wildcard probe + OUI + primary IE signature (wifi_wildcard_probe_ie_sig).
  ALERT_WILDCARD_PROBE_IE_SIG = 4,
  // Wildcard probe + OUI, IE fingerprint did NOT match. Kept as its own tier
  // rather than folded into addr2: the wildcard behaviour is still meaningful
  // on its own, and separating it shows which cameras the IE signature misses.
  ALERT_WILDCARD_PROBE  = 5,
  // BLE hits (firmware-derived Flock BLE signatures, 2026-09-16 dump). All
  // three map to tier 2 — a Penguin battery pack or a Flock/Raven GATT
  // service on the air is high-confidence camera presence. Appended after
  // the WiFi types so existing enum values / serial protocol are unchanged.
  ALERT_BLE_NAME = 6,   // "Penguin-NNNNNNNNNN", bare 10-digit serial, "FS Ext Battery"
  ALERT_BLE_MFG  = 7,   // manufacturer data with company ID 0x09C8 (XUNTONG)
  ALERT_BLE_GATT = 8,   // Flock accessory GATT UUID or Raven 0x3100-0x3500 svc
  ALERT_BLE_MAC  = 9,   // BLE address in target_macs[]
  ALERT_BLE_OUI  = 10,  // public BLE address with a surveillance-vendor OUI
  ALERT_BLE_AXON_CID  = 11,  // Axon: manufacturer company ID 0x034D (TASER Intl)
  ALERT_BLE_AXON_UUID = 12,  // Axon: 16-bit service UUID 0xFC81
  ALERT_SSID_ROAD     = 13,  // police / fleet / transit SSID rule (rw_roadsig.h)
  ALERT_BLE_ROADNAME  = 14,  // BLE name matching a police rule ("Axon ...", "TASER ...")
} AlertType;

static inline uint8_t alertTypeToTier(AlertType t) {
  switch (t) {
    case ALERT_WILDCARD_PROBE_IE_SIG: return TIER_IE_SIG;
    case ALERT_WILDCARD_PROBE:        return TIER_PROBE;
    case ALERT_OUI_ADDR2:             return TIER_OUI;
    case ALERT_BLE_NAME:              return TIER_OUI;
    case ALERT_BLE_MFG:               return TIER_OUI;
    case ALERT_BLE_GATT:              return TIER_OUI;
    case ALERT_BLE_MAC:               return TIER_OUI;
    case ALERT_BLE_OUI:               return TIER_OUI;
    case ALERT_BLE_AXON_CID:          return TIER_OUI;
    case ALERT_BLE_AXON_UUID:         return TIER_OUI;
    case ALERT_OUI_ADDR1:            return TIER_ECHO;
    case ALERT_OUI_ADDR3:             return TIER_ECHO;
    case ALERT_SSID:                  return TIER_SSID;
    case ALERT_SSID_ROAD:             return TIER_OUI;
    case ALERT_BLE_ROADNAME:          return TIER_OUI;
    default:                          return TIER_SSID;
  }
}

static inline bool alertTypeIsBle(AlertType t) {
  return t == ALERT_BLE_NAME || t == ALERT_BLE_MFG || t == ALERT_BLE_GATT ||
         t == ALERT_BLE_MAC || t == ALERT_BLE_OUI ||
         t == ALERT_BLE_AXON_CID || t == ALERT_BLE_AXON_UUID || t == ALERT_BLE_ROADNAME;
}

// Plain OUI matches: the bulk of the queue traffic, and the only kind shed
// under load (rwQueueAdmit).
static inline bool IRAM_ATTR alertTypeIsPlainOui(AlertType t) {
  return t == ALERT_OUI_ADDR2 || t == ALERT_OUI_ADDR1 || t == ALERT_OUI_ADDR3 ||
         t == ALERT_BLE_OUI;
}

typedef struct {
  AlertType type;
  uint8_t   mac[6];
  int8_t    rssi;
  uint8_t   channel;
  char      ssid[33];     // populated for SSID hits
  char      frameKind[12];
} AlertEntry;

static volatile AlertEntry alertQueue[ALERT_QUEUE_SIZE];
static volatile size_t alertHead = 0;  // written by callback
static volatile size_t alertTail = 0;  // read by loop()
static portMUX_TYPE    queueMux  = portMUX_INITIALIZER_UNLOCKED;

// Hits the queue had to refuse, reported in the heartbeat ("qd" important,
// "ql" plain-OUI shed under load). qd should stay 0.
static volatile uint32_t fyQueueDropImportant = 0;
static volatile uint32_t fyQueueDropLow       = 0;

static void IRAM_ATTR enqueueAlert(AlertType type, const uint8_t* mac, int8_t rssi,
                                    uint8_t ch, const char* ssid, const char* kind) {
  const bool plain = alertTypeIsPlainOui(type);
  const int  si    = rwOuiIndex(mac);
  const int  sc    = (si >= 0) ? surv_oui_meta[si].cat : -1;
  portENTER_CRITICAL_ISR(&queueMux);
  size_t next = (alertHead + 1) % ALERT_QUEUE_SIZE;
  const unsigned used = (alertHead + ALERT_QUEUE_SIZE - alertTail) % ALERT_QUEUE_SIZE;
  if (!rwQueueAdmit(plain, sc, used, ALERT_QUEUE_SIZE)) {   // loop() is behind
    if (plain && sc != SC_POLICE && sc != SC_FLEET && sc != SC_FLOCK && sc != SC_ALPR)
      fyQueueDropLow++;
    else
      fyQueueDropImportant++;
    portEXIT_CRITICAL_ISR(&queueMux);
    return;
  }

  AlertEntry* e = (AlertEntry*)&alertQueue[alertHead];
  e->type    = type;
  e->rssi    = rssi;
  e->channel = ch;
  memcpy((void*)e->mac, mac, 6);

  if (ssid)  { strncpy((char*)e->ssid,      ssid, 32); ((char*)e->ssid)[32] = '\0'; }
  else        { ((char*)e->ssid)[0] = '\0'; }

  if (kind)  { strncpy((char*)e->frameKind, kind, 11); ((char*)e->frameKind)[11] = '\0'; }
  else        { ((char*)e->frameKind)[0] = '\0'; }

  alertHead = next;
  portEXIT_CRITICAL_ISR(&queueMux);
}

// ============================================================
// DETECTION TABLE  (on-device storage, persisted to SPIFFS)
// ============================================================
//
// Single-threaded: only touched from loop() — drainAlertQueue() adds, and
// fySaveSession() reads. No mutex needed. The WiFi-task callback never
// touches this table; it only writes to the lock-free alert ring buffer.

typedef struct {
  char     mac[18];
  char     method[24];     // alertTypeToMethod strings (incl. wildcard_probe_ie_sig)
  uint8_t  tier;           // best tier seen for this MAC; method[] tracks it
  int8_t   rssi;
  uint8_t  channel;
  uint32_t firstSeen;      // millis() at first hit
  uint32_t lastSeen;       // millis() at latest hit
  uint16_t count;
  char     ssid[33];       // "" unless an SSID hit populated it
} FYDetection;

static FYDetection fyDet[MAX_DETECTIONS];
static int           fyDetCount       = 0;
static bool          fySpiffsReady    = false;
static bool          fyDirty          = false;
static unsigned long fyLastSaveAt     = 0;
static int           fyLastSaveCount  = 0;

// ============================================================
// STATE
// ============================================================

static uint8_t  currentChannel = 1;
static size_t   customChannelIndex = 0;
static size_t   extraChannelIndex = 0;
static size_t   fullHopIndex = 0;
static unsigned long lastHop = 0;
static unsigned long lastHeartbeat = 0;
static volatile bool sniffingStopped = false;
// BLE adverts heard / matched since the last serial heartbeat — shows the
// scanner is alive even when nothing matches.
static volatile uint32_t fyBleAdvCount = 0;
static volatile uint32_t fyBleHitCount = 0;
// Running totals for the 2 s JSON heartbeat ("fr" / "ad"): proof each
// radio is actually hearing traffic.
static volatile uint32_t fyWifiFrameTotal = 0;
static volatile uint32_t fyBleAdvTotal    = 0;

// Dedupe table (small circular, avoids single-slot eviction bug).
// This is the *serial-rate-limit* dedup — it suppresses beep + emit within
// ALERT_COOLDOWN_MS of a prior hit on the same MAC. The detection table
// (above) still counts every hit regardless of this suppression.
//
// `tier` records the best tier already reported for that MAC inside the
// current cooldown. A hit at a HIGHER tier is let through even mid-cooldown
// and raises the bar — without that, a broad addr1/addr2 hit would win the
// race (it fires on any frame, the IE path needs a specific probe request)
// and silently mask the high-confidence confirmation for the same camera.
// More slots than devices typically in range: once they wrap, every hit from a
// chatty camera is emitted (blocking Serial1 writes), the loop falls behind,
// and the alert ring overflows.
#define DEDUPE_SLOTS 64
static struct {
  char mac[18];
  unsigned long ts;
  uint8_t tier;
} dedupeTable[DEDUPE_SLOTS];
static size_t dedupeIdx = 0;

// LED one-shot pulse timer
static volatile unsigned long ledOffAt = 0;
static Adafruit_NeoPixel fyPixel(1, LED_PIN, NEO_GRB + NEO_KHZ800);

#if USE_LED && defined(USE_APA102_LED)
static void apa102WriteByte(uint8_t b) {
  for (int bit = 7; bit >= 0; bit--) {
    digitalWrite(APA102_DATA_PIN, (b >> bit) & 1);
    digitalWrite(APA102_CLK_PIN, HIGH);
    digitalWrite(APA102_CLK_PIN, LOW);
  }
}

static void apa102SetColor(uint8_t r, uint8_t g, uint8_t b) {
  for (int i = 0; i < 4; i++) apa102WriteByte(0x00);
  apa102WriteByte(0xFF);  // global brightness
  apa102WriteByte(b);
  apa102WriteByte(g);
  apa102WriteByte(r);
  for (int i = 0; i < 4; i++) apa102WriteByte(0xFF);
}

static void apa102Init() {
  pinMode(APA102_DATA_PIN, OUTPUT);
  pinMode(APA102_CLK_PIN, OUTPUT);
  digitalWrite(APA102_CLK_PIN, LOW);
  digitalWrite(APA102_DATA_PIN, LOW);
  apa102SetColor(0, 0, 0);
}
#endif

// ============================================================
// 802.11 HEADER
// ============================================================

typedef struct __attribute__((packed)) {
  uint16_t frame_ctrl;
  uint16_t duration;
  uint8_t  addr1[6];
  uint8_t  addr2[6];
  uint8_t  addr3[6];
  uint16_t seq_ctrl;
} wifi_ieee80211_mac_hdr_t;

// ============================================================
// HELPERS
// ============================================================

// Dual-output: prints to both Serial (USB) and Serial1 (GPIO43)
static char _dualBuf[640];

static void dualPrintf(const char* fmt, ...) __attribute__((format(printf, 1, 2)));
static void dualPrintf(const char* fmt, ...) {
  va_list args;
  va_start(args, fmt);
  int n = vsnprintf(_dualBuf, sizeof(_dualBuf), fmt, args);
  va_end(args);
  if (n > 0) {
    Serial.write(_dualBuf, n);
#if MIRROR_SERIAL
    Serial1.write(_dualBuf, n);
#endif
  }
}

static void dualPrintln(const char* str) {
  Serial.println(str);
#if MIRROR_SERIAL
  Serial1.println(str);
#endif
}

// LED presence patterns, highest priority first. The top category seen within
// LED_PRESENT_MS owns the LED:
//   POLICE    blue flash               FLOCK/ALPR  magenta flash
//   CUSTOM    white flash              DRONE       cyan flash
//   FLEET     amber flash (vehicle routers — police cars, but also EMS/utility)
// (blue / amber / magenta match the phone dashboard and the WaveShare screen)
//   CCTV/RING dim steady orange        PROBABLE    dim purple slow blip
//   idle      faint green blip every 5 s (alive indicator)
// Police/Flock/Custom/Drone/Fleet flash faster the closer the nearest device
// of that kind is. Unheard for LED_STALE_MS drops to the slowest rate (likely passed).
// If a second important category is also present, its color blips once every
// LED_SECOND_CYCLE_MS between dark gaps. A brand-new device adds a white pop.
enum LedCat : uint8_t {
  LC_POLICE, LC_FLOCK, LC_CUSTOM, LC_DRONE, LC_FLEET, LC_CCTV, LC_PROBABLE, LC_COUNT
};
#define LED_PRESENT_MS       10000
#define LED_STALE_MS         3000
#define LED_PEAK_HOLD_MS     1500
#define LED_RSSI_FAR         -90
#define LED_RSSI_NEAR        -50
#define LED_PERIOD_FAR       1000
#define LED_PERIOD_NEAR      90
#define LED_SECOND_CYCLE_MS  2500
#define LED_SECOND_GAP_MS    120
#define LED_SECOND_ON_MS     220
static unsigned long ledLastSeen[LC_COUNT] = {0};
static unsigned long ledPeakAt[LC_COUNT]   = {0};
static int8_t        ledPeakRssi[LC_COUNT] = {0};
static uint32_t      ledShown = 0xFFFFFFFF;

// Hold the strongest hit per category for LED_PEAK_HOLD_MS, so the speed
// follows the closest device and a farther one of the same kind can't drag it down.
static void ledNoteCategory(LedCat c, int8_t rssi) {
  const unsigned long now = millis();
  if (!ledPeakAt[c] || rssi >= ledPeakRssi[c] || now - ledPeakAt[c] > LED_PEAK_HOLD_MS) {
    ledPeakRssi[c] = rssi;
    ledPeakAt[c]   = now;
  }
  ledLastSeen[c] = now;
}

static unsigned ledPeriodFor(int c, unsigned long now) {
  if (now - ledLastSeen[c] > LED_STALE_MS) return LED_PERIOD_FAR;
  int r = constrain((int)ledPeakRssi[c], LED_RSSI_FAR, LED_RSSI_NEAR);
  return LED_PERIOD_FAR -
         (unsigned)((long)(r - LED_RSSI_FAR) * (LED_PERIOD_FAR - LED_PERIOD_NEAR) /
                    (LED_RSSI_NEAR - LED_RSSI_FAR));
}

static inline bool ledIsImportant(int c) { return c >= 0 && c < LC_CCTV; }

static inline void ledColor(uint8_t r, uint8_t g, uint8_t b) {
#if USE_LED
  uint32_t c = fyPixel.Color(r, g, b);
  if (c == ledShown) return;  // show() only on change
  ledShown = c;
#if defined(USE_GPIO_LED)
  // One colour only: light for the bright (important) patterns, stay dark for
  // the dim idle / CCTV / probable ones so the LED isn't lit all the time.
  digitalWrite(LED_PIN, (r >= 128 || g >= 128 || b >= 128) ? HIGH : LOW);
#else
  fyPixel.setPixelColor(0, c);
  fyPixel.show();
#endif
#endif
}

static inline void ledSet(bool on) { on ? ledColor(255, 255, 255) : ledColor(0, 0, 0); }

static void ledCatColor(int c) {
  switch (c) {
    case LC_POLICE: ledColor(0, 40, 255); break;
    case LC_FLOCK:  ledColor(255, 0, 200); break;
    case LC_CUSTOM: ledColor(255, 255, 255); break;
    case LC_DRONE:  ledColor(0, 255, 255); break;
    case LC_FLEET:  ledColor(255, 140, 0); break;
    default:       ledColor(0, 0, 0); break;
  }
}

static void ledFlash(unsigned ms) {
#if USE_LED
  ledOffAt = millis() + ms;
  if (ledOffAt == 0) ledOffAt = 1;  // avoid the "off" sentinel
#endif
}

static void ledTick() {
#if USE_LED
  const unsigned long now = millis();
  if (ledOffAt) {
    if ((long)(now - ledOffAt) < 0) { ledColor(255, 255, 255); return; }
    ledOffAt = 0;
  }

  int active = -1, second = -1;
  for (int c = 0; c < LC_COUNT; c++) {
    if (!ledLastSeen[c] || now - ledLastSeen[c] >= LED_PRESENT_MS) continue;
    if (active < 0) active = c;
    else if (ledIsImportant(c)) { second = c; break; }
  }

  if (ledIsImportant(active)) {
    if (second >= 0) {
      const unsigned long t = now % LED_SECOND_CYCLE_MS;
      if (t < LED_SECOND_GAP_MS) { ledColor(0, 0, 0); return; }
      if (t < LED_SECOND_GAP_MS + LED_SECOND_ON_MS) { ledCatColor(second); return; }
      if (t < 2 * LED_SECOND_GAP_MS + LED_SECOND_ON_MS) { ledColor(0, 0, 0); return; }
    }
    const unsigned period = ledPeriodFor(active, now);
    const bool firstHalf = (now % period) < period / 2;
    if (firstHalf) ledCatColor(active);
    else           ledColor(0, 0, 0);
    return;
  }

  switch (active) {
    case LC_CCTV:     ledColor(60, 18, 0); break;
    case LC_PROBABLE:
      if (now % 1000 < 200) ledColor(50, 0, 80); else ledColor(0, 0, 0);
      break;
    default:
      if (now % 5000 < 40) ledColor(0, 25, 0); else ledColor(0, 0, 0);
      break;
  }
#endif
}

// An active piezo has its own oscillator and fixed pitch: tone() into it just
// buzzes, so drive it DC. Tiers then differ by rhythm (two beeps vs one).
static inline void buzzOn(uint16_t hz) {
#if USE_BUZZER
#if BUZZER_ACTIVE
  (void)hz;
  digitalWrite(BUZZER_PIN, HIGH);
#else
  tone(BUZZER_PIN, hz);
#endif
#endif
}
static inline void buzzOff() {
#if USE_BUZZER
#if BUZZER_ACTIVE
  digitalWrite(BUZZER_PIN, LOW);
#else
  noTone(BUZZER_PIN);
#endif
#endif
}

static void buzzerBeep(unsigned int ms) {
#if USE_BUZZER
  digitalWrite(BUZZER_PIN, HIGH); delay(ms); digitalWrite(BUZZER_PIN, LOW);
#endif
}

// Bit N set = tier N is allowed to beep. Runtime-settable from the dashboard,
// mirrored to NVS. Volatile: read by loop(), written by the serial command
// handler in the same task, but keep it honest for future ISR-side reads.
static volatile uint8_t fyBeepMask = BEEP_MASK_DEFAULT;

static inline bool tierAudible(uint8_t tier) {
  return (tier < TIER_COUNT) && ((fyBeepMask >> tier) & 0x01);
}

// Detection sounds are by category (police / fleet / Flock), for both boards'
// hits — see the buzzer sequencer in rw_link.h.
static void startupBeep() {
#if USE_BUZZER
  // First 6 notes of SMB World 1-2 (underground). Koji Kondo's descending
  // pattern: C4, C5, A3, A4, B♭3, B♭4). (alternating-octave pairs).
  static const uint16_t notes[6] = { 262, 523, 220, 440, 233, 466 };

  for (int i = 0; i < 6; i++) {
    buzzOn(notes[i]);
    delay((i == 5) ? 160 : 95);
    buzzOff();
    if (i < 5) delay(22);
  }
#endif
}

static void macToStr(const uint8_t* mac, char* buf, size_t len) {
  snprintf(buf, len, "%02x:%02x:%02x:%02x:%02x:%02x",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}
static void ouiFromMac(const uint8_t* mac, char* buf, size_t len) {
  snprintf(buf, len, "%02x:%02x:%02x", mac[0], mac[1], mac[2]);
}

static void precompileOuis() {
  for (size_t i = 0; i < OUI_COUNT; i++) {
    const char* o  = target_ouis[i];
    oui_bytes[i][0] = (uint8_t)strtol(o,     nullptr, 16);
    oui_bytes[i][1] = (uint8_t)strtol(o + 3, nullptr, 16);
    oui_bytes[i][2] = (uint8_t)strtol(o + 6, nullptr, 16);
  }
}

// Bit 0 of byte 0 set = multicast/broadcast — never a real device transmitter or receiver
// we care about. Guards addr1 checks against 01:xx, 33:33:xx, the all-ff broadcast etc.
static inline bool IRAM_ATTR isMulticast(const uint8_t* mac) {
  return mac[0] & 0x01;
}

static bool IRAM_ATTR matchTargetMac(const uint8_t* mac) {
  for (size_t i = 0; i < TARGET_MAC_COUNT; i++) {
    const uint8_t* t = target_macs[i];
    if (mac[0] == t[0] && mac[1] == t[1] && mac[2] == t[2] &&
        mac[3] == t[3] && mac[4] == t[4] && mac[5] == t[5]) return true;
  }
  return false;
}

static int IRAM_ATTR survOuiIndex(const uint8_t* mac) { return rwOuiIndex(mac); }

static bool IRAM_ATTR matchOuiRaw(const uint8_t* mac) {
  // No locally-administered (bit 1 of byte 0) pre-filter here: 82:6b:f2 in
  // the community list has that bit set, so skipping LA MACs would silently
  // drop DeFlockJoplin's camera. Randomised phone MACs simply fail the OUI
  // byte comparison instead.
  for (size_t i = 0; i < OUI_COUNT; i++) {
    if (mac[0] == oui_bytes[i][0] &&
        mac[1] == oui_bytes[i][1] &&
        mac[2] == oui_bytes[i][2]) return true;
  }
  return survOuiIndex(mac) >= 0 || matchTargetMac(mac);
}

// Category ids: SC_* from surveil_ouis.h, then two firmware-only extras.
static constexpr int FY_CAT_CUSTOM  = sizeof(SURV_CAT_NAMES) / sizeof(SURV_CAT_NAMES[0]);
static constexpr int FY_CAT_UNKNOWN = FY_CAT_CUSTOM + 1;

static const char* fyCategoryName(int c) {
  if (c == FY_CAT_CUSTOM)  return "custom";
  if (c == FY_CAT_UNKNOWN) return "unknown";
  return SURV_CAT_NAMES[c];
}

// Flock-specific evidence (BLE Flock signatures, SSID keywords, the probe IE
// fingerprint) is "flock" regardless of prefix, so a Liteon-prefixed camera
// that matches the fingerprint isn't downgraded to "flock_probable".
static int fyCategory(const char* method, const uint8_t* mac) {
  if (strncmp(method, "axon", 4) == 0) return SC_POLICE;
  if (strcmp(method, "name") == 0 || strcmp(method, "mfg") == 0 ||
      strcmp(method, "gatt_svc") == 0 || strcmp(method, "gatt") == 0 ||
      strcmp(method, "ssid") == 0 ||
      strcmp(method, "wildcard_probe_ie_sig") == 0) return SC_FLOCK;
  if (matchTargetMac(mac)) return FY_CAT_CUSTOM;
  int i = survOuiIndex(mac);
  return (i >= 0) ? surv_oui_meta[i].cat : FY_CAT_UNKNOWN;
}

static LedCat fyLedCat(int c) {
  switch (c) {
    case SC_POLICE:      return LC_POLICE;
    case SC_FLOCK:
    case SC_ALPR:        return LC_FLOCK;
    case FY_CAT_CUSTOM:  return LC_CCTV;   // your watchlist: low priority, dim
    case SC_DRONE:       return LC_DRONE;
    case SC_FLEET:       return LC_FLEET;
    case SC_RING:
    case SC_CCTV:        return LC_CCTV;
    default:             return LC_PROBABLE;
  }
}

static char* strcasestr_local(const char* haystack, const char* needle) {
  if (!*needle) return (char*)haystack;
  for (; *haystack; ++haystack) {
    const char* h = haystack; const char* n = needle;
    while (*h && *n && tolower((unsigned char)*h) == tolower((unsigned char)*n)) { ++h; ++n; }
    if (!*n) return (char*)haystack;
  }
  return nullptr;
}
static bool matchSsidKeyword(const char* ssid) {
  for (size_t i = 0; i < SSID_KEYWORD_COUNT; i++)
    if (strcasestr_local(ssid, target_ssid_keywords[i])) return true;
  return false;
}

static const char* channelModeName() {
  switch (CHANNEL_MODE) {
    case CHANNEL_MODE_FULL_HOP: return "FULL_HOP";
    case CHANNEL_MODE_CUSTOM:   return "CUSTOM";
    case CHANNEL_MODE_SINGLE:   return "SINGLE";
    default:                    return "UNKNOWN";
  }
}

static inline uint16_t channelFreqMhz(uint8_t ch) {
  return (ch >= 1 && ch <= 14) ? (uint16_t)(2407 + 5 * ch) : 0;
}

// Returns true when this hit should be swallowed (no emit, no beep, no flash).
// A hit at a strictly higher tier than what we've already reported for this
// MAC always gets through, even inside the cooldown — an upgrade from
// "OUI echo" to "confirmed IE fingerprint" is new information, not a repeat.
static bool shouldSuppressDuplicate(const char* macStr, uint8_t tier) {
  unsigned long now = millis();
  for (size_t i = 0; i < DEDUPE_SLOTS; i++) {
    if (strcmp(dedupeTable[i].mac, macStr) == 0) {
      bool cooling  = (now - dedupeTable[i].ts) < ALERT_COOLDOWN_MS;
      bool upgrade  = tier > dedupeTable[i].tier;
      if (cooling && !upgrade) return true;
      dedupeTable[i].ts = now;
      // Raise the bar on upgrade; on a normal cooldown expiry reset to this
      // hit's tier so the MAC can climb again next window.
      dedupeTable[i].tier = upgrade ? tier
                                    : (cooling ? dedupeTable[i].tier : tier);
      return false;
    }
  }
  // Not found — insert into next slot
  strlcpy(dedupeTable[dedupeIdx].mac, macStr, 18);
  dedupeTable[dedupeIdx].ts   = now;
  dedupeTable[dedupeIdx].tier = tier;
  dedupeIdx = (dedupeIdx + 1) % DEDUPE_SLOTS;
  return false;
}

static void stopSniffing(const char* reason) {
  if (sniffingStopped) return;
  sniffingStopped = true;
  esp_wifi_set_promiscuous(false);
  dualPrintf("[flockyou] sniffing stopped: %s\n", reason);
}

static void applyInitialChannel() {
#if CHANNEL_MODE == CHANNEL_MODE_SINGLE
  currentChannel = SINGLE_CHANNEL;
#elif CHANNEL_MODE == CHANNEL_MODE_CUSTOM
  currentChannel = customChannels[0];
#else
  currentChannel = fullHopChannels[0];
#endif
  esp_wifi_set_channel(currentChannel, WIFI_SECOND_CHAN_NONE);
  lastHop = millis();  // start dwell timer precisely when channel is first set
}

// Channel focus: hold the hopper on one channel for a moment after a police
// or fleet hit there, so a router first heard at the edge of range keeps
// being heard (RSSI trend, closing alarm) instead of 1 dwell in 4.
#define FY_FOCUS_MS      1200
#define FY_FOCUS_GAP_MS  4000   // don't let one parked router pin the hopper
static uint8_t       fyFocusCh    = 0;
static unsigned long fyFocusUntil = 0;
static unsigned long fyFocusAt    = 0;

static void fyFocusChannel(uint8_t ch) {
#if FY_ENABLE_WIFI && CHANNEL_MODE != CHANNEL_MODE_SINGLE
  if (ch < 1 || ch > 13) return;
  const unsigned long now = millis();
  if (fyFocusAt && now - fyFocusAt < FY_FOCUS_GAP_MS) return;
  fyFocusAt    = now;
  fyFocusCh    = ch;
  fyFocusUntil = now + FY_FOCUS_MS;
  if (currentChannel != ch) {
    currentChannel = ch;
    esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
  }
  lastHop = now;
#else
  (void)ch;
#endif
}

static void updateChannelMode() {
  if (sniffingStopped) return;
  if (fyFocusCh) {
    if ((long)(millis() - fyFocusUntil) < 0) return;
    fyFocusCh = 0;
  }
#if CHANNEL_MODE == CHANNEL_MODE_SINGLE
  if (currentChannel != SINGLE_CHANNEL) {
    currentChannel = SINGLE_CHANNEL;
    esp_wifi_set_channel(currentChannel, WIFI_SECOND_CHAN_NONE);
  }
  return;
#else
  if (millis() - lastHop < CHANNEL_DWELL_MS) return;
  #if CHANNEL_MODE == CHANNEL_MODE_CUSTOM
    customChannelIndex = (customChannelIndex + 1) % (customChannelCount + (FY_HOP_INTERLEAVE ? 1 : 0));
    if (customChannelIndex == customChannelCount) {
      currentChannel = extraChannels[extraChannelIndex];
      extraChannelIndex = (extraChannelIndex + 1) % extraChannelCount;
    } else {
      currentChannel = customChannels[customChannelIndex];
    }
  #else
    fullHopIndex = (fullHopIndex + 1) % fullHopChannelCount;
    currentChannel = fullHopChannels[fullHopIndex];
  #endif
  esp_wifi_set_channel(currentChannel, WIFI_SECOND_CHAN_NONE);
  lastHop = millis();
#endif
}

static void printHeartbeat() {
  if (millis() - lastHeartbeat >= HEARTBEAT_MS) {
#if FY_ENABLE_BLE_SCAN
    dualPrintf("[flockyou] BLE: %lu adverts heard, %lu matched in the last %us\n",
               (unsigned long)fyBleAdvCount, (unsigned long)fyBleHitCount,
               (unsigned)(HEARTBEAT_MS / 1000));
    fyBleAdvCount = 0;
    fyBleHitCount = 0;
#endif
#if !FY_ENABLE_WIFI
    dualPrintf("[flockyou] Wi-Fi off (BLE-only board) det=%d\n", fyDetCount);
#else
    // HEARTBEAT_MS is a multiple of the hop cycle, so the instantaneous channel
    // here is nearly always the same one; report the hop set instead.
#if CHANNEL_MODE == CHANNEL_MODE_SINGLE
    dualPrintf("[flockyou] scanning (ch=%u mode=%s det=%d)\n",
                  currentChannel, channelModeName(), fyDetCount);
#elif CHANNEL_MODE == CHANNEL_MODE_CUSTOM
    char hopList[48];
    size_t n = 0;
    for (size_t i = 0; i < customChannelCount && n < sizeof(hopList); i++)
      n += snprintf(hopList + n, sizeof(hopList) - n, i ? ",%u" : "%u",
                    (unsigned)customChannels[i]);
    dualPrintf("[flockyou] scanning (hop=%s%s dwell=%ums mode=%s det=%d)\n",
                  hopList, FY_HOP_INTERLEAVE ? "+interleave" : "", (unsigned)CHANNEL_DWELL_MS,
                  channelModeName(), fyDetCount);
#else
    dualPrintf("[flockyou] scanning (hop=1-11 dwell=%ums mode=%s det=%d)\n",
                  (unsigned)CHANNEL_DWELL_MS, channelModeName(), fyDetCount);
#endif
#endif  // FY_ENABLE_WIFI
    // (the phone gets its own 2 s JSON heartbeat — rwHeartbeatTick)
    lastHeartbeat = millis();
    if (!dongleDisplayInAlert(millis())) {
      dongleDisplayShowIdle(currentChannel, fyDetCount);
    }
  }
}

// ============================================================
// DETECTION TABLE OPS
// ============================================================

static const char* alertTypeToMethod(AlertType t) {
  switch (t) {
    case ALERT_OUI_ADDR2:      return "oui_addr2";
    case ALERT_OUI_ADDR1:      return "oui_addr1";
    case ALERT_OUI_ADDR3:      return "oui_addr3";
    case ALERT_SSID:                   return "ssid";
    case ALERT_WILDCARD_PROBE_IE_SIG:  return "wildcard_probe_ie_sig";
    case ALERT_WILDCARD_PROBE:         return "wildcard_probe";
    // Bare method names — the "ble_" protocol prefix is added at emit time.
    case ALERT_BLE_NAME:               return "name";
    case ALERT_BLE_MFG:                return "mfg";
    case ALERT_BLE_GATT:               return "gatt_svc";
    case ALERT_BLE_MAC:                return "mac";
    case ALERT_BLE_OUI:                return "oui";
    case ALERT_BLE_AXON_CID:           return "axon_cid";
    case ALERT_BLE_AXON_UUID:          return "axon_uuid";
    case ALERT_SSID_ROAD:              return "ssid_road";
    case ALERT_BLE_ROADNAME:           return "name_road";
    default:                           return "unknown";
  }
}

// Returns index of entry (new or updated), or -1 if table is full.
// Returns index, and sets *outChirpWorthy = true when the caller should fire
// the ascending new-discovery chirp. Chirp-worthy means either (a) MAC is
// brand new to this session, or (b) MAC is known but hasn't been seen in
// REDISCOVER_MS — i.e. it left RF range and came back.
static int fyAddDetection(const char* mac, const char* method, uint8_t tier,
                          int8_t rssi, uint8_t ch, const char* ssid,
                          bool* outChirpWorthy) {
  uint32_t now = millis();
  for (int i = 0; i < fyDetCount; i++) {
    if (strcasecmp(fyDet[i].mac, mac) == 0) {
      bool rediscover = (now - fyDet[i].lastSeen) > REDISCOVER_MS;
      if (fyDet[i].count < 0xFFFF) fyDet[i].count++;
      fyDet[i].lastSeen = now;
      fyDet[i].rssi     = rssi;
      fyDet[i].channel  = ch;
      // Method/tier are best-ever, not last-seen: a MAC first caught by a
      // broad addr1 echo and later confirmed by the IE fingerprint should
      // read as the fingerprint from then on. Previously method[] was
      // write-once, so the weaker label stuck in SPIFFS forever.
      bool upgrade = tier > fyDet[i].tier;
      if (upgrade) {
        fyDet[i].tier = tier;
        strlcpy(fyDet[i].method, method ? method : "", sizeof(fyDet[i].method));
      }
      if (ssid && ssid[0] && !fyDet[i].ssid[0]) {
        strlcpy(fyDet[i].ssid, ssid, sizeof(fyDet[i].ssid));
      }
      fyDirty = true;
      // Chirp on a confidence upgrade too — hearing a known MAC get promoted
      // to a confirmed fingerprint is worth the same attention as a new one.
      if (outChirpWorthy) *outChirpWorthy = rediscover || upgrade;
      return i;
    }
  }
  // Table full: recycle the longest-silent entry. Refusing new MACs here meant
  // that after ~200 cameras/doorbells a new device (e.g. a passing police car)
  // never chirped or flashed.
  int slot = fyDetCount;
  if (fyDetCount >= MAX_DETECTIONS) {
    slot = 0;
    for (int i = 1; i < fyDetCount; i++)
      if (now - fyDet[i].lastSeen > now - fyDet[slot].lastSeen) slot = i;
  }
  FYDetection& d = fyDet[slot];
  strlcpy(d.mac,    mac,                       sizeof(d.mac));
  strlcpy(d.method, method ? method : "",      sizeof(d.method));
  d.tier      = tier;
  d.rssi      = rssi;
  d.channel   = ch;
  d.firstSeen = now;
  d.lastSeen  = now;
  d.count     = 1;
  if (ssid && ssid[0]) strlcpy(d.ssid, ssid, sizeof(d.ssid));
  else                 d.ssid[0] = '\0';
  if (slot == fyDetCount) fyDetCount++;
  fyDirty = true;
  if (outChirpWorthy) *outChirpWorthy = true;
  return slot;
}

// ============================================================
// JSON ESCAPE  — only needed for SSIDs (user-controlled bytes)
// ============================================================

static size_t jsonEscape(char* dst, size_t cap, const char* src) {
  size_t o = 0;
  if (cap == 0) return 0;
  for (size_t i = 0; src[i]; i++) {
    char c = src[i];
    if (c == '"' || c == '\\') {
      if (o + 2 >= cap) break;
      dst[o++] = '\\'; dst[o++] = c;
    } else if ((unsigned char)c < 0x20) {
      if (o + 6 >= cap) break;
      int n = snprintf(dst + o, cap - o, "\\u%04x", (unsigned)(unsigned char)c);
      if (n <= 0 || (size_t)n >= cap - o) break;
      o += (size_t)n;
    } else {
      if (o + 1 >= cap) break;
      dst[o++] = c;
    }
  }
  dst[o] = '\0';
  return o;
}

// ============================================================
// CRC32  (zlib / SPIFFS-tool compatible polynomial 0xEDB88320)
// ============================================================

static uint32_t fyCRC32Update(uint32_t crc, const uint8_t* data, size_t len) {
  crc = ~crc;
  for (size_t i = 0; i < len; i++) {
    crc ^= data[i];
    for (int k = 0; k < 8; k++)
      crc = (crc >> 1) ^ (0xEDB88320u & -(int32_t)(crc & 1));
  }
  return ~crc;
}

// ============================================================
// SPIFFS SESSION PERSISTENCE  — bulletproof envelope format
// ============================================================
//
// Wire format on disk:
//   Line 1: {"v":1,"count":N,"bytes":B,"crc":"0xXXXXXXXX"}\n
//   Line 2+: [{"mac":...},...]     (exactly B bytes, CRC32 == X)
//
// Atomic write procedure:
//   1. Compute payload size + CRC (pass 1)
//   2. Write envelope + payload to /session.tmp (pass 2)
//   3. Re-validate /session.tmp from disk
//   4. Remove /session.json, rename tmp → main (with copy+delete fallback)
//
// Boot-time recovery:
//   - Try /session.json. If missing or CRC-invalid, try /session.tmp.
//   - Copy whichever validates to /prev_session.json, then delete both.

static size_t fySerializeDet(const FYDetection& d, char* dst, size_t cap) {
  char ssidEsc[sizeof(d.ssid) * 6 + 1];
  jsonEscape(ssidEsc, sizeof(ssidEsc), d.ssid);
  int n = snprintf(dst, cap,
      "{\"mac\":\"%s\",\"method\":\"%s\",\"tier\":%u,\"rssi\":%d,\"channel\":%u,"
      "\"first\":%lu,\"last\":%lu,\"count\":%u,\"ssid\":\"%s\"}",
      d.mac, d.method, (unsigned)d.tier, d.rssi, (unsigned)d.channel,
      (unsigned long)d.firstSeen, (unsigned long)d.lastSeen, (unsigned)d.count,
      ssidEsc);
  return (n > 0 && (size_t)n < cap) ? (size_t)n : 0;
}

static uint32_t fyComputePayloadCRC(size_t& outBytes) {
  char line[384];
  uint32_t crc = 0;
  outBytes = 0;
  crc = fyCRC32Update(crc, (const uint8_t*)"[", 1); outBytes += 1;
  for (int i = 0; i < fyDetCount; i++) {
    if (i > 0) { crc = fyCRC32Update(crc, (const uint8_t*)",", 1); outBytes += 1; }
    size_t n = fySerializeDet(fyDet[i], line, sizeof(line));
    if (n == 0) continue;
    crc = fyCRC32Update(crc, (const uint8_t*)line, n);
    outBytes += n;
  }
  crc = fyCRC32Update(crc, (const uint8_t*)"]", 1); outBytes += 1;
  return crc;
}

// Minimal envelope parser: pulls bytes + crc fields by substring search.
// Robust to field reordering; rejects anything without both required keys.
static bool fyParseEnvelope(const char* hdr, size_t& outBytes, uint32_t& outCrc) {
  const char* b = strstr(hdr, "\"bytes\":");
  const char* c = strstr(hdr, "\"crc\":\"0x");
  if (!b || !c) return false;
  b += 8;
  long long bv = 0;
  if (sscanf(b, "%lld", &bv) != 1 || bv < 0) return false;
  c += 9;
  unsigned cv = 0;
  if (sscanf(c, "%x", &cv) != 1) return false;
  outBytes = (size_t)bv;
  outCrc   = (uint32_t)cv;
  return true;
}

static bool fyValidateSessionFile(const char* path) {
  if (!SPIFFS.exists(path)) return false;
  File f = SPIFFS.open(path, "r");
  if (!f) return false;

  String hdr = f.readStringUntil('\n');
  if (hdr.length() < 10 || hdr[0] != '{') { f.close(); return false; }

  size_t   expectedBytes = 0;
  uint32_t expectedCRC   = 0;
  if (!fyParseEnvelope(hdr.c_str(), expectedBytes, expectedCRC)) {
    f.close(); return false;
  }

  size_t bodyOffset = hdr.length() + 1;
  size_t fileSize   = f.size();
  if (fileSize < bodyOffset + expectedBytes) { f.close(); return false; }
  if ((fileSize - bodyOffset) != expectedBytes) { f.close(); return false; }

  uint8_t buf[256];
  uint32_t crc = 0;
  size_t remaining = expectedBytes;
  while (remaining > 0) {
    int n = f.read(buf, remaining < sizeof(buf) ? remaining : sizeof(buf));
    if (n <= 0) break;
    crc = fyCRC32Update(crc, buf, (size_t)n);
    remaining -= (size_t)n;
  }
  f.close();
  return (remaining == 0 && crc == expectedCRC);
}

static bool fySpiffsCopy(const char* src, const char* dst) {
  File s = SPIFFS.open(src, "r");
  if (!s) return false;
  File d = SPIFFS.open(dst, "w");
  if (!d) { s.close(); return false; }
  uint8_t buf[256];
  int n;
  bool ok = true;
  while ((n = s.read(buf, sizeof(buf))) > 0) {
    if (d.write(buf, (size_t)n) != (size_t)n) { ok = false; break; }
  }
  s.close();
  d.close();
  return ok;
}

static bool fyAtomicPromote(const char* src, const char* dst) {
  if (SPIFFS.rename(src, dst)) return true;
  if (!fySpiffsCopy(src, dst)) return false;
  SPIFFS.remove(src);
  return true;
}

static void fySaveSession() {
  if (!fySpiffsReady) return;
  if (!fyDirty && fyDetCount == fyLastSaveCount) return;

  size_t   payloadBytes = 0;
  uint32_t crc          = fyComputePayloadCRC(payloadBytes);
  int      savedCount   = fyDetCount;

  File f = SPIFFS.open(FY_SESSION_TMP, "w");
  if (!f) {
    dualPrintf("[flockyou] save failed: cannot open %s\n", FY_SESSION_TMP);
    return;
  }
  f.printf("{\"v\":1,\"count\":%d,\"bytes\":%u,\"crc\":\"0x%08lX\"}\n",
           savedCount, (unsigned)payloadBytes, (unsigned long)crc);

  char line[384];
  size_t wrote = 0;
  f.write((uint8_t*)"[", 1); wrote++;
  for (int i = 0; i < fyDetCount; i++) {
    if (i > 0) { f.write((uint8_t*)",", 1); wrote++; }
    size_t n = fySerializeDet(fyDet[i], line, sizeof(line));
    if (n == 0) continue;
    f.write((uint8_t*)line, n);
    wrote += n;
  }
  f.write((uint8_t*)"]", 1); wrote++;
  f.close();

  if (wrote != payloadBytes) {
    dualPrintf("[flockyou] save WARNING: wrote %u expected %u — aborting\n",
               (unsigned)wrote, (unsigned)payloadBytes);
    return;
  }

  if (!fyValidateSessionFile(FY_SESSION_TMP)) {
    dualPrintf("[flockyou] save verify FAILED — old session preserved\n");
    return;
  }

  SPIFFS.remove(FY_SESSION_FILE);
  if (!fyAtomicPromote(FY_SESSION_TMP, FY_SESSION_FILE)) {
    dualPrintf("[flockyou] promote FAILED — data in %s for recovery\n", FY_SESSION_TMP);
    return;
  }

  fyLastSaveAt    = millis();
  fyLastSaveCount = savedCount;
  fyDirty         = false;
  dualPrintf("[flockyou] session saved: %d det, %u bytes, crc=0x%08lX\n",
             savedCount, (unsigned)payloadBytes, (unsigned long)crc);
}

// Promote any valid session file from last boot into /prev_session.json, then
// start this boot with a fresh empty table. Preserves history across power cycles.
static void fyPromotePrevSession() {
  if (!fySpiffsReady) return;

  const char* source = nullptr;
  if      (fyValidateSessionFile(FY_SESSION_FILE)) source = FY_SESSION_FILE;
  else if (fyValidateSessionFile(FY_SESSION_TMP))  source = FY_SESSION_TMP;

  if (!source) {
    if (SPIFFS.exists(FY_SESSION_FILE)) SPIFFS.remove(FY_SESSION_FILE);
    if (SPIFFS.exists(FY_SESSION_TMP))  SPIFFS.remove(FY_SESSION_TMP);
    dualPrintln("[flockyou] no valid prior session to promote");
    return;
  }

  if (!fySpiffsCopy(source, FY_PREV_FILE)) {
    dualPrintf("[flockyou] failed to promote %s → %s\n", source, FY_PREV_FILE);
    return;
  }
  if (SPIFFS.exists(FY_SESSION_FILE)) SPIFFS.remove(FY_SESSION_FILE);
  if (SPIFFS.exists(FY_SESSION_TMP))  SPIFFS.remove(FY_SESSION_TMP);

  File v = SPIFFS.open(FY_PREV_FILE, "r");
  size_t sz = v ? v.size() : 0;
  if (v) v.close();
  dualPrintf("[flockyou] prior session promoted from %s (%u bytes)\n",
             source, (unsigned)sz);
}

// ============================================================
// BLE UART  (Nordic UART Service — JSON lines to the RoadWatch
// dashboard in Bluefy, and the A<->B board link; see rw_link.h)
// ============================================================
#define FY_NUS_SVC_UUID "6e400001-b5a3-f393-e0a9-e50e24dcca9e"
#define FY_NUS_RX_UUID  "6e400002-b5a3-f393-e0a9-e50e24dcca9e"  // peer → device
#define FY_NUS_TX_UUID  "6e400003-b5a3-f393-e0a9-e50e24dcca9e"  // device → peer
#define FY_NUS_MTU      185   // dashboard lines are < 180 bytes: one notify each
// Slave latency a peer board (B / C) asks RoadWatch-A for; see onConnect.
#ifndef RW_PEER_LATENCY
#define RW_PEER_LATENCY 0
#endif

static NimBLECharacteristic* fyNusTx        = nullptr;
// A count, not a flag: RoadWatch-B can have board A and a phone at once.
static volatile uint8_t      fyNusConnected = 0;
static volatile uint16_t     fyNusMtu       = 23;

class FYNusServerCallbacks : public NimBLEServerCallbacks {
  // iOS connects at a 15-30 ms interval; the controller gives connection
  // events priority over scanning, so at that rate they eat nearly every
  // 30 ms scan window and BLE detection goes quiet. Ask for 100-120 ms with
  // latency 4 (idle link wakes every ~600 ms) — fine for a text log, and
  // within Apple's accessory rules (max*(lat+1) <= 2 s, 3x that < timeout).
  void onConnect(NimBLEServer* srv, ble_gap_conn_desc* desc) override {
    fyNusMtu = 23;
    fyNusConnected++;
#if defined(RW_LINK_CENTRAL) && RW_LINK_CENTRAL
    srv->updateConnParams(desc->conn_handle, 80, 96, 4, 400);  // 1.25 ms / 10 ms units
#else
    // B / C: the one connecting is RoadWatch-A.
    // B: A writes hits for B's buzzer. With slave latency 4 a peripheral may
    // sleep through 4 events, so a write could wait (4+1) x 120 ms = 600 ms
    // before B even heard it. Latency 0 at 30-50 ms: a hit reaches B within
    // ~50 ms, at a cost of a few percent of B's scan time.
    // C: only sends. Slave latency never delays a peripheral's own
    // notifications (it wakes for any event when it has data), so C skips
    // idle events (RW_PEER_LATENCY=4 in its env) and gives that airtime back
    // to the Wi-Fi sniffer. (Inside Apple's rules either way: min >= 15 ms,
    // min + 15 <= max, max x (latency + 1) <= 2 s.)
    srv->updateConnParams(desc->conn_handle, 24, 40, RW_PEER_LATENCY, 400);
#endif
  }
  void onDisconnect(NimBLEServer*) override {
    if (fyNusConnected) fyNusConnected--;
    NimBLEDevice::startAdvertising();  // re-advertise so the peer can reconnect
  }
  void onMTUChange(uint16_t mtu, ble_gap_conn_desc*) override { fyNusMtu = mtu; }
};
static FYNusServerCallbacks fyNusCb;

// One text line per call; split to the negotiated MTU because a notify
// longer than MTU-3 is silently truncated.
//
// NimBLE drops a notification without telling anyone when its mbuf pool is
// empty (notify() returns void), and a burst of survey lines empties it. So
// check the pool first and send the whole line or nothing: `reserve` is how
// many buffers must stay free afterwards — small for detections, larger for
// survey/bulk lines so they never starve a detection. Returns false when the
// line was not sent and is worth retrying (rw_link.h's outbox does).
static bool fyNusSend(const char* line, int reserve = 1) {
  if (!fyNusConnected || !fyNusTx) return true;   // nobody listening: nothing to retry
  char buf[300];   // survey lines run longer than the phone's (< 180)
  int n = snprintf(buf, sizeof(buf), "%s\n", line);
  if (n <= 0) return true;
  if (n >= (int)sizeof(buf)) n = sizeof(buf) - 1;
  const int chunk = (fyNusMtu > 3) ? fyNusMtu - 3 : 20;
  const int chunks = (n + chunk - 1) / chunk;
  if (os_msys_num_free() < chunks + reserve) return false;
  for (int off = 0; off < n; off += chunk) {
    int len = (n - off < chunk) ? n - off : chunk;
    fyNusTx->setValue((uint8_t*)buf + off, len);
    fyNusTx->notify();
  }
  return true;
}

// ============================================================
// FLASK-COMPATIBLE JSON EMISSION
// ============================================================
//
// The Flask app (flock-you/api/flockyou.py) reads one JSON object per line
// from the USB CDC serial port. It filters by presence of `detection_method`
// and extracts these fields:  mac_address, rssi, channel, frequency, ssid,
// device_name, gps.latitude, gps.longitude, gps.accuracy.
//
// GPS is handled Flask-side via its own USB NMEA puck or browser geolocation;
// we don't embed GPS here because there's no on-device AP / phone link.

static void emitDetectionJSON(const char* proto, const char* mac, const char* method,
                              uint8_t tier, int8_t rssi, uint8_t ch,
                              const char* ssid, const char* devName) {
  char ssidEsc[sizeof(((FYDetection*)0)->ssid) * 6 + 1];
  jsonEscape(ssidEsc, sizeof(ssidEsc), ssid ? ssid : "");
  char nameEsc[sizeof(((FYDetection*)0)->ssid) * 6 + 1];
  jsonEscape(nameEsc, sizeof(nameEsc), devName ? devName : "");
  char oui[9];
  uint8_t mbytes[6] = {0};
  sscanf(mac, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx",
         &mbytes[0], &mbytes[1], &mbytes[2], &mbytes[3], &mbytes[4], &mbytes[5]);
  ouiFromMac(mbytes, oui, sizeof(oui));

  const int   sidx     = survOuiIndex(mbytes);
  const char* vendor   = (sidx >= 0) ? surv_oui_meta[sidx].vendor : "";
  const char* category = fyCategoryName(fyCategory(method, mbytes));

  // proto is "wifi" or "ble"; the "protocol" field keeps its historical
  // "wifi_2_4ghz" value for WiFi hits. BLE adverts have no WiFi channel, so
  // channel arrives as 0xFF and frequency reports 0.
  const char* protocol = (strcmp(proto, "wifi") == 0) ? "wifi_2_4ghz" : "ble";
  char jsonBuf[512];
  snprintf(jsonBuf, sizeof(jsonBuf),
      "{\"event\":\"detection\","
      "\"detection_method\":\"%s_%s\","
      "\"detection_tier\":%u,"
      "\"protocol\":\"%s\","
      "\"mac_address\":\"%s\","
      "\"oui\":\"%s\","
      "\"device_name\":\"%s\","
      "\"rssi\":%d,"
      "\"channel\":%u,"
      "\"frequency\":%u,"
      "\"ssid\":\"%s\","
      "\"category\":\"%s\","
      "\"vendor\":\"%s\"}",
      proto, method, (unsigned)tier, protocol, mac, oui, nameEsc, rssi,
      (unsigned)ch, (unsigned)channelFreqMhz(ch), ssidEsc, category, vendor);
  dualPrintf("%s\n", jsonBuf);

  char catUpper[16];
  size_t ci = 0;
  for (; category[ci] && ci < sizeof(catUpper) - 1; ci++)
    catUpper[ci] = (char)toupper((unsigned char)category[ci]);
  catUpper[ci] = '\0';

  char line[160];
  if (strcmp(proto, "wifi") == 0) {
    snprintf(line, sizeof(line), "%s %s T%u %ddBm ch%u %s %s%s%s",
             catUpper, vendor, (unsigned)tier, rssi, (unsigned)ch, mac, method,
             (ssid && *ssid) ? " ssid=" : "", (ssid && *ssid) ? ssid : "");
  } else {
    snprintf(line, sizeof(line), "%s %s T%u %ddBm BLE %s %s%s%s",
             catUpper, vendor, (unsigned)tier, rssi, mac, method,
             (devName && *devName) ? " name=" : "", (devName && *devName) ? devName : "");
  }
  // Human-readable debug line: USB serial only. NUS carries the dashboard's
  // JSON protocol (rw_link.h), which ignores non-JSON lines.
  dualPrintf("%s\n", line);
}

// ============================================================
// HOST COMMAND CHANNEL  (Flask dashboard → device, over USB CDC)
// ============================================================
//
// The dashboard needs to mute individual detection tiers without a reflash —
// on a long drive the tier-1 echo blips are useful data but you don't always
// want to hear them. Commands arrive as one JSON object per line on the same
// USB CDC link the detections go out on; the device answers with an
// `event:"config"` line, which Flask ignores for detection purposes because
// it filters on `detection_method`.
//
//   {"cmd":"get_config"}
//   {"cmd":"set_beep","tier":1,"on":0}
//   {"cmd":"set_beep_mask","mask":29}
//
// Parsed with substring + sscanf rather than a JSON library: the grammar is
// three fixed shapes and pulling in ArduinoJson for it isn't worth the flash.

static Preferences fyPrefs;
static const char* FY_NVS_NS   = "flockyou";
static const char* FY_NVS_BEEP = "beepmask";

#define CMD_BUF_LEN 128
static char   cmdBuf[CMD_BUF_LEN];
static size_t cmdLen = 0;

// Canonical label per tier — what the dashboard shows on its toggles.
static const char* tierLabel(uint8_t tier) {
  switch (tier) {
    case TIER_IE_SIG: return "wildcard_probe_ie_sig";
    case TIER_PROBE:  return "wildcard_probe";
    case TIER_OUI:    return "oui_addr2";
    case TIER_ECHO:   return "oui_addr1_addr3";
    case TIER_SSID:   return "ssid";
    default:          return "unknown";
  }
}

static void fyLoadBeepMask() {
  if (!fyPrefs.begin(FY_NVS_NS, /*readOnly=*/true)) {
    fyBeepMask = BEEP_MASK_DEFAULT;
    return;
  }
  fyBeepMask = fyPrefs.getUChar(FY_NVS_BEEP, BEEP_MASK_DEFAULT);
  fyPrefs.end();
}

static void fySaveBeepMask() {
  if (!fyPrefs.begin(FY_NVS_NS, /*readOnly=*/false)) {
    dualPrintln("[flockyou] NVS open failed — beep mask not persisted");
    return;
  }
  fyPrefs.putUChar(FY_NVS_BEEP, (uint8_t)fyBeepMask);
  fyPrefs.end();
}

static void emitConfigJSON() {
  char tiers[320];
  size_t o = 0;
  o += snprintf(tiers + o, sizeof(tiers) - o, "[");
  for (uint8_t t = 0; t < TIER_COUNT; t++) {
    o += snprintf(tiers + o, sizeof(tiers) - o,
                  "%s{\"tier\":%u,\"method\":\"wifi_%s\",\"beep\":%u}",
                  (t == 0) ? "" : ",", (unsigned)t, tierLabel(t),
                  tierAudible(t) ? 1u : 0u);
    if (o >= sizeof(tiers)) break;
  }
  snprintf(tiers + o, sizeof(tiers) - o, "]");

  dualPrintf("{\"event\":\"config\",\"beep_mask\":%u,\"oui_count\":%u,"
             "\"tiers\":%s}\n",
             (unsigned)fyBeepMask, (unsigned)OUI_COUNT, tiers);
}

static void rwHandleCommand(const char* line);   // rw_link.h

static void handleCommandLine(const char* line) {
  if (!strstr(line, "\"cmd\"")) return;

  if (strstr(line, "\"get_config\"")) {
    emitConfigJSON();
    return;
  }

  if (strstr(line, "\"set_beep_mask\"")) {
    const char* m = strstr(line, "\"mask\"");
    unsigned v = 0;
    if (m && sscanf(m + 6, " : %u", &v) == 1) {
      fyBeepMask = (uint8_t)(v & 0x1F);
      fySaveBeepMask();
    }
    emitConfigJSON();
    return;
  }

  if (strstr(line, "\"set_beep\"")) {
    const char* tp = strstr(line, "\"tier\"");
    const char* op = strstr(line, "\"on\"");
    unsigned tier = 0, on = 0;
    if (tp && op &&
        sscanf(tp + 6, " : %u", &tier) == 1 &&
        sscanf(op + 4, " : %u", &on)   == 1 &&
        tier < TIER_COUNT) {
      if (on) fyBeepMask |=  (uint8_t)(1u << tier);
      else    fyBeepMask &= (uint8_t)~(1u << tier);
      fySaveBeepMask();
    }
    emitConfigJSON();
    return;
  }

  // Anything else: the phone's NUS commands ({"cmd":"bz","p":3}, mark, sv),
  // so they can be sent over USB on the bench too. On A, "bz" goes on to B.
  rwHandleCommand(line);
}

// Non-blocking line reader. Called every loop() pass; a partial line just
// stays in the buffer until the rest arrives. Over-long lines are dropped
// rather than truncated-and-parsed, so a garbled write can't half-apply.
static void pollHostCommands() {
  while (Serial.available() > 0) {
    int c = Serial.read();
    if (c < 0) break;
    if (c == '\n' || c == '\r') {
      if (cmdLen > 0) {
        cmdBuf[cmdLen] = '\0';
        handleCommandLine(cmdBuf);
        cmdLen = 0;
      }
      continue;
    }
    if (cmdLen < CMD_BUF_LEN - 1) {
      cmdBuf[cmdLen++] = (char)c;
    } else {
      cmdLen = 0;   // overflow — discard the whole line
    }
  }
}

// ============================================================
// PROMISCUOUS CALLBACK  — keep it fast, no Serial, no malloc
// ============================================================

static bool IRAM_ATTR extractSsidFromMgmtBody(const uint8_t* body, int len,
                                     char* outSsid, size_t outLen) {
  if (!body || len <= 0 || !outSsid || outLen == 0) return false;
  while (len >= 2) {
    uint8_t id = body[0], elen = body[1];
    if ((int)elen + 2 > len) break;
    if (id == 0) {
      size_t n = (elen < (outLen - 1)) ? elen : (outLen - 1);
      memcpy(outSsid, body + 2, n);
      outSsid[n] = '\0';
      return true;
    }
    body += elen + 2; len -= elen + 2;
  }
  return false;
}

// Returns:
//   1  = wildcard SSID IE found (tag 0, length 0)  → Flock-style probe
//   0  = SSID IE found, non-zero length            → directed probe, not ours
//  -1  = no SSID IE found at all                   → caller should retry with
//                                                    FCS-stripped length, then bail
static int IRAM_ATTR isWildcardProbeIE(const uint8_t* body, int len) {
  if (!body || len < 2) return -1;
  while (len >= 2) {
    uint8_t id   = body[0];
    uint8_t elen = body[1];
    if ((int)elen + 2 > len) break;
    if (id == 0) return (elen == 0) ? 1 : 0;
    body += elen + 2;
    len  -= elen + 2;
  }
  return -1;
}

// --- IE fingerprint: community/LiteON-derived (restored as union half) ---
//
// PACK method 2 PoC: Flock probe IE signature (primary allowlist only). This
// fingerprint came from community drive-test captures (@NitekryDPaul /
// DeFlockJoplin), not from our Flock firmware dump — it stays in the
// signature union because it remains the highest-precision WiFi signature
// fielded against LiteON-built cameras. If a live QCA9377 probe burst yields
// a firmware-derived fingerprint, add it as a second allowlist entry rather
// than replacing this one.

static const char FLOCK_PROBE_IE_SIG_PRIMARY[] =
    "2,12,127,221:506f9a16030103,45,191,221:0050f208000000";
static const char FLOCK_LITEON_IE_SIG_PREFIX[] = "221:506f9a16030103";

#define FY_IE_SSID    0
#define FY_IE_VENDOR  221
#define FY_PHANTOM_SKIP_CAP 16
#define FY_TLV_RESYNC_MAX   64

// Encode n raw bytes as lowercase hex pairs (no separator) for vendor IE tokens.
static void IRAM_ATTR fyHexNibbles(char* dst, const uint8_t* b, int n) {
  static const char hd[] = "0123456789abcdef";
  for (int i = 0; i < n; i++) {
    dst[i * 2]     = hd[b[i] >> 4];
    dst[i * 2 + 1] = hd[b[i] & 0x0f];
  }
}
// True when ies[pos] starts vendor IE 221 with OUI 50:6f:9a (LiteON / Flock stack).
// Used to spot real IE boundaries inside corrupted/overflow TLV runs.
static bool IRAM_ATTR fyLiteonVendorAt(const uint8_t* ies, int len, int pos) {
  return pos + 9 <= len && ies[pos] == FY_IE_VENDOR && ies[pos + 1] == 7
      && ies[pos + 2] == 0x50 && ies[pos + 3] == 0x6f && ies[pos + 4] == 0x9a;
}
// Scan up to 32 bytes past a bogus TLV header for a real LiteON vendor IE —
// signals a phantom overflow (driver length/FCS skew) rather than end of frame.
static bool IRAM_ATTR fyPhantomLiteonAhead(const uint8_t* ies, int len, int pos) {
  int end = pos + 2 + 32;
  if (end > len - 1) end = len - 1;
  for (int j = pos + 2; j < end; j++) {
    if (fyLiteonVendorAt(ies, len, j)) return true;
  }
  return false;
}
// True when declared IE length extends past the buffer but looks like a phantom
// tag-64/len-128 overflow with LiteON payload still present ahead in the buffer.
static bool IRAM_ATTR fyIsPhantomOverflow(const uint8_t* ies, int len,
                                          uint8_t id, int elen, int i) {
  if (i + 2 + elen <= len) return false;
  if (elen > 200) return true;
  return id == 64 && elen == 128 && fyPhantomLiteonAhead(ies, len, i);
}
// After a TLV parse failure, slide forward up to FY_TLV_RESYNC_MAX bytes to find
// the next plausible IE header (id + len that fits in the buffer).
static int IRAM_ATTR fyTlvResync(const uint8_t* ies, int len, int start) {
  int end = start + FY_TLV_RESYNC_MAX;
  if (end > len - 1) end = len - 1;
  for (int j = start; j < end; j++) {
    int elen = (int)ies[j + 1];
    if (elen <= 200 && j + 2 + elen <= len) return j;
  }
  return -1;
}
// Append a comma-separated fragment to the growing IE signature string; fails if cap exceeded.
static bool IRAM_ATTR fySigAppend(char* out, size_t cap, size_t* pos, const char* part) {
  size_t plen = strlen(part);
  if (*pos != 0) {
    if (*pos + 1 >= cap) return false;
    out[(*pos)++] = ',';
  }
  if (*pos + plen >= cap) return false;
  memcpy(out + *pos, part, plen);
  *pos += plen;
  out[*pos] = '\0';
  return true;
}
// Append a non-vendor IE as its decimal tag id (e.g. "12", "127", "45").
static bool IRAM_ATTR fySigAppendTag(char* out, size_t cap, size_t* pos, uint8_t id) {
  char buf[8];
  snprintf(buf, sizeof(buf), "%u", (unsigned)id);
  return fySigAppend(out, cap, pos, buf);
}
// Append vendor IE as "221:" + up to 8 payload bytes hex (matches PACK sig format).
static bool IRAM_ATTR fySigAppendVendor(char* out, size_t cap, size_t* pos,
                                        const uint8_t* body, int elen) {
  char buf[24];
  int take = elen < 8 ? elen : 8;
  buf[0] = '2'; buf[1] = '2'; buf[2] = '1'; buf[3] = ':';
  fyHexNibbles(buf + 4, body, take);
  buf[4 + take * 2] = '\0';
  return fySigAppend(out, cap, pos, buf);
}

// Walk 802.11 IE TLVs and build comma-separated fingerprint: skip SSID (tag 0),
// encode vendor 221 payloads, otherwise record tag numbers. Handles phantom
// overflows and resync. Sets *complete when every byte was consumed.
static bool IRAM_ATTR fyBuildFlockIeSigFromIes(const uint8_t* ies, int len,
                                               char* out, size_t cap, bool* complete) {
  if (!ies || len < 2 || !out || cap < 2) return false;
  size_t pos = 0;
  out[0] = '\0';
  int i = 0;
  uint8_t phantomSkips = 0;
  while (i + 2 <= len) {
    uint8_t id = ies[i];
    int elen = (int)ies[i + 1];
    if (i + 2 + elen > len) {
      if (phantomSkips < FY_PHANTOM_SKIP_CAP
          && fyIsPhantomOverflow(ies, len, id, elen, i)) {
        phantomSkips++;
        i += 2;
        continue;
      }
      int j = fyTlvResync(ies, len, i);
      if (j > i) {
        i = j;
        continue;
      }
      return false;
    }
    i += 2;
    if (id == FY_IE_SSID) {
      if (elen == 0) {
        while (i + 2 <= len && ies[i] == 0 && ies[i + 1] == 0) i += 2;
      } else {
        i += elen;
      }
      continue;
    }
    if (id == FY_IE_VENDOR && elen >= 4) {
      if (!fySigAppendVendor(out, cap, &pos, ies + i, elen)) return false;
    } else {
      if (!fySigAppendTag(out, cap, &pos, id)) return false;
    }
    i += elen;
  }
  if (complete) *complete = (i == len);
  return pos > 0;
}
// Normalize signature to "2,12,127,<rest from LiteON anchor>" when the LiteON
// vendor prefix is present but leading tags were truncated by parse skew.
static void IRAM_ATTR fyCanonicalizeFlockIeSig(char* sig, size_t cap) {
  if (!sig || cap < 8) return;
  if (strncmp(sig, "2,12,127,", 9) == 0
      && strstr(sig, FLOCK_LITEON_IE_SIG_PREFIX) != nullptr) {
    return;
  }
  const char* anchor = strstr(sig, FLOCK_LITEON_IE_SIG_PREFIX);
  if (!anchor) return;
  char tmp[128];
  int n = snprintf(tmp, sizeof(tmp), "2,12,127,%s", anchor);
  if (n > 0 && (size_t)n < cap) memcpy(sig, tmp, (size_t)n + 1);
}
// Normalize signature to "2,12,127,<rest from LiteON anchor>" when the LiteON
// vendor prefix is present but leading tags were truncated by parse skew.
static bool IRAM_ATTR fyPickBetterSig(const char* a, bool aComplete,
                                      const char* b, bool bComplete,
                                      char* out, size_t cap) {
  if (!a[0] && !b[0]) return false;
  if (a[0] && !b[0]) {
    strncpy(out, a, cap - 1);
    out[cap - 1] = '\0';
    return true;
  }
  if (!a[0] && b[0]) {
    strncpy(out, b, cap - 1);
    out[cap - 1] = '\0';
    return true;
  }
  const char* pick = a;
  if (aComplete && !bComplete) pick = a;
  else if (!aComplete && bComplete) pick = b;
  else if (strlen(b) > strlen(a)) pick = b;
  strncpy(out, pick, cap - 1);
  out[cap - 1] = '\0';
  return true;
}
// Build fingerprint from full body and from body+2 (skip leading empty SSID IE pair);
// merge, canonicalize, write to out.
static bool IRAM_ATTR fyBuildFlockIeSigFromProbeBody(const uint8_t* body, int bodyLen,
                                                     char* out, size_t cap) {
  if (!body || bodyLen < 2 || !out || cap < 16) return false;
  char sigA[128] = {0};
  char sigB[128] = {0};
  bool completeA = false, completeB = false;
  bool okA = fyBuildFlockIeSigFromIes(body, bodyLen, sigA, sizeof(sigA), &completeA);
  bool okB = false;
  if (bodyLen >= 2 && body[0] == 0 && body[1] == 0) {
    okB = fyBuildFlockIeSigFromIes(body + 2, bodyLen - 2, sigB, sizeof(sigB), &completeB);
  }
  char merged[128] = {0};
  if (!fyPickBetterSig(okA ? sigA : "", completeA, okB ? sigB : "", completeB,
                       merged, sizeof(merged))) {
    return false;
  }
  fyCanonicalizeFlockIeSig(merged, sizeof(merged));
  strncpy(out, merged, cap - 1);
  out[cap - 1] = '\0';
  return out[0] != '\0';
}
// True when sig exactly matches FLOCK_PROBE_IE_SIG_PRIMARY (drive-tested allowlist entry).
static bool IRAM_ATTR fyFlockIeSigIsPrimary(const char* sig) {
  return sig && strcmp(sig, FLOCK_PROBE_IE_SIG_PRIMARY) == 0;
}

static bool IRAM_ATTR fyProbeBodyFlockIeSigPrimary(const uint8_t* body, int bodyLen) {
  char ieSig[128];
  int len = bodyLen;
  if (fyBuildFlockIeSigFromProbeBody(body, len, ieSig, sizeof(ieSig))
      && fyFlockIeSigIsPrimary(ieSig)) {
    return true;
  }
  if (len > 4 && fyBuildFlockIeSigFromProbeBody(body, len - 4, ieSig, sizeof(ieSig))
      && fyFlockIeSigIsPrimary(ieSig)) {
    return true;
  }
  return false;
}

// Road SSID rules (rw_roadsig.h): beacons, probe responses and probe requests
// with a non-empty SSID that matches a rule are queued as ALERT_SSID_ROAD
// (transmitter address). The loop classifies again from the queued SSID;
// that's cheaper than widening the queue entry.
static void fyRoadSsidCheck(const wifi_promiscuous_pkt_t* pkt,
                            const wifi_ieee80211_mac_hdr_t* hdr,
                            int8_t rssi, uint8_t ch) {
  const uint8_t fc0     = hdr->frame_ctrl & 0xFF;
  const uint8_t ftype   = (fc0 >> 2) & 0x03;
  const uint8_t subtype = (fc0 >> 4) & 0x0F;
  if (ftype != 0) return;

  int off;
  const char* kind;
  if (subtype == 8)      { off = sizeof(wifi_ieee80211_mac_hdr_t) + 12; kind = "beacon"; }
  else if (subtype == 5) { off = sizeof(wifi_ieee80211_mac_hdr_t) + 12; kind = "probe_resp"; }
  else if (subtype == 4) { off = sizeof(wifi_ieee80211_mac_hdr_t);      kind = "probe_req"; }
  else return;

  const int sigLen = (int)pkt->rx_ctrl.sig_len - 4;   // strip FCS
  if (sigLen <= off) return;

  char ssid[33] = {0};
  if (!extractSsidFromMgmtBody(pkt->payload + off, sigLen - off, ssid, sizeof(ssid))) return;
  if (rwRoadSsidRule(ssid, subtype == 4, rwIsFleetish(hdr->addr2)) < 0) return;
  enqueueAlert(ALERT_SSID_ROAD, hdr->addr2, rssi, ch, ssid, kind);
}

#if RW_SURVEY
static void IRAM_ATTR svWifiCapture(const wifi_promiscuous_pkt_t* pkt,
                                    const wifi_ieee80211_mac_hdr_t* hdr,
                                    wifi_promiscuous_pkt_type_t type,
                                    int8_t rssi, uint8_t ch);   // rw_survey.h
#endif

static void IRAM_ATTR wifiSniffer(void* buf, wifi_promiscuous_pkt_type_t type) {
  if (!buf || sniffingStopped) return;

#if PROCESS_MGMT_FRAMES && PROCESS_DATA_FRAMES
  if (type != WIFI_PKT_MGMT && type != WIFI_PKT_DATA) return;
#elif PROCESS_MGMT_FRAMES
  if (type != WIFI_PKT_MGMT) return;
#elif PROCESS_DATA_FRAMES
  if (type != WIFI_PKT_DATA) return;
#else
  return;  // nothing configured to process
#endif

  wifi_promiscuous_pkt_t*      pkt = (wifi_promiscuous_pkt_t*)buf;
  if (pkt->rx_ctrl.sig_len < sizeof(wifi_ieee80211_mac_hdr_t)) return;
  wifi_ieee80211_mac_hdr_t*    hdr = (wifi_ieee80211_mac_hdr_t*)pkt->payload;
  int8_t rssi = pkt->rx_ctrl.rssi;

  if (rssi < RSSI_MIN) return;

  uint8_t ch = (uint8_t)pkt->rx_ctrl.channel;  // actual rx channel from driver

  fyWifiFrameTotal++;
#if RW_SURVEY
  svWifiCapture(pkt, hdr, type, rssi, ch);   // everything heard, for the survey log
#endif

  // --- OUI check: addr2 (transmitter/source) ---
  //
  // All paths run. Each enqueues at its own tier and the downstream dedupe
  // keeps the best one per MAC, so the broad OUI matches act as a recall net
  // (they catch stations the IE path misses) without downgrading the label on
  // a camera the fingerprint has already confirmed.
  //
  // Ordering matters only for which sound plays first inside a cooldown
  // window; correctness does not depend on it, since a later higher-tier hit
  // is allowed to preempt.
  if (matchOuiRaw(hdr->addr2)) {
    bool fingerprinted = false;

    if (type == WIFI_PKT_MGMT) {
      uint8_t fc0     = hdr->frame_ctrl & 0xFF;
      uint8_t ftype   = (fc0 >> 2) & 0x03;
      uint8_t subtype = (fc0 >> 4) & 0x0F;
      if (ftype == 0 && subtype == 4) {                        // Probe Request
        int sigLen  = (int)pkt->rx_ctrl.sig_len;
        int bodyLen = sigLen - (int)sizeof(wifi_ieee80211_mac_hdr_t);
        const uint8_t* body = pkt->payload + sizeof(wifi_ieee80211_mac_hdr_t);
        int r = (bodyLen > 0) ? isWildcardProbeIE(body, bodyLen) : -1;
        // FCS-trailer retry: only when the first parse found no SSID IE AT
        // ALL (-1). A found-but-nonzero (0) means legit directed probe; do
        // not retry — it would mis-classify.
        if (r == -1 && bodyLen > 4) r = isWildcardProbeIE(body, bodyLen - 4);
        if (r == 1) {
          if (fyProbeBodyFlockIeSigPrimary(body, bodyLen)) {
            // Tier 4 — DeFlockJoplin: OUI + wildcard + IE fingerprint.
            enqueueAlert(ALERT_WILDCARD_PROBE_IE_SIG, hdr->addr2, rssi, ch,
                         nullptr, "probe_req");
          } else {
            // Tier 3 — wildcard probe from a Flock OUI whose IE fields did
            // not match. Either a camera on firmware we haven't fingerprinted
            // or an unrelated device sharing the OUI; worth hearing, worth
            // distinguishing.
            enqueueAlert(ALERT_WILDCARD_PROBE, hdr->addr2, rssi, ch,
                         nullptr, "probe_req");
          }
          fingerprinted = true;
        }
      }
    }

    // Tier 2 — @NitekryDPaul: broad transmitter OUI on any other frame.
    // Skipped when a probe path already fired for this frame, so one frame
    // never produces two queue entries.
    if (!fingerprinted) {
      enqueueAlert(ALERT_OUI_ADDR2, hdr->addr2, rssi, ch, nullptr, "addr2");
    }
  }

  // --- wifi_oui_addr1 (receiver / addr1) — tier 1 ---
  //
  // @NitekryDPaul's addr1 insight. Flock cameras channel-hop and send wildcard
  // probe requests (addr2 = camera). Nearby APs that hear those probes reply
  // with probe responses where addr1 = camera MAC and addr2 = AP. So this path
  // asks "is anyone sending *to* a Flock OUI?" rather than "is a Flock OUI
  // transmitting?".
  //
  // 802.11 MAC header roles (infrastructure / mgmt):
  //   addr1 = receiver (DA)   addr2 = transmitter (SA)   addr3 = BSSID
  // On a camera probe request:  addr2=camera, addr1 often broadcast.
  // On an AP probe response:    addr1=camera, addr2=AP, addr3=AP BSSID.
  //
  // These are second-hand echoes and noisier than the uplink paths — hence
  // tier 1 — but they surface stations that stay silent through our whole
  // dwell window, which the transmitter-only paths cannot see at all.
#if CHECK_ADDR1
  if (!isMulticast(hdr->addr1) && matchOuiRaw(hdr->addr1)) {
    enqueueAlert(ALERT_OUI_ADDR1, hdr->addr1, rssi, ch, nullptr, "addr1");
  }
#endif

  // --- wifi_oui_addr3 (BSSID / addr3) — tier 1 ---
  //
  // Broad OUI filter on addr3 (BSSID) of management frames — catches a real
  // OUI in addr3 when addr2 is randomised. No probe/IE behavioural check, so
  // it shares tier 1 with addr1 and the same false-positive caveat.
#if CHECK_ADDR3
  if (type == WIFI_PKT_MGMT && matchOuiRaw(hdr->addr3)) {
    enqueueAlert(ALERT_OUI_ADDR3, hdr->addr3, rssi, ch, nullptr, "addr3");
  }
#endif

#if ENABLE_SSID_MATCH
  if (type == WIFI_PKT_MGMT) {
    uint8_t fc0     = hdr->frame_ctrl & 0xFF;
    uint8_t subtype = (fc0 >> 4) & 0x0F;
    uint8_t ftype   = (fc0 >> 2) & 0x03;

    if (ftype == 0) {
      int sigLen = pkt->rx_ctrl.sig_len - 4;  // strip 4-byte FCS
      if (sigLen < (int)sizeof(wifi_ieee80211_mac_hdr_t)) return;

      const uint8_t* mgmtBody    = nullptr;
      int            mgmtBodyLen = 0;
      const char*    frameKind   = nullptr;

      if (subtype == 8 || subtype == 5) {
        // Beacon / Probe Response: fixed params = 12 bytes after MAC hdr
        int off = sizeof(wifi_ieee80211_mac_hdr_t) + 12;
        if (sigLen > off) {
          frameKind   = (subtype == 8) ? "beacon" : "probe_resp";
          mgmtBody    = pkt->payload + off;
          mgmtBodyLen = sigLen - off;
        }
      } else if (subtype == 4) {
        // Probe Request: IEs follow directly after MAC hdr
        int off = sizeof(wifi_ieee80211_mac_hdr_t);
        if (sigLen > off) {
          frameKind   = "probe_req";
          mgmtBody    = pkt->payload + off;
          mgmtBodyLen = sigLen - off;
        }
      }

      if (mgmtBody && mgmtBodyLen > 0) {
        char ssid[33] = {0};
        if (extractSsidFromMgmtBody(mgmtBody, mgmtBodyLen, ssid, sizeof(ssid))) {
          if (matchSsidKeyword(ssid)) {
            enqueueAlert(ALERT_SSID, hdr->addr2, rssi, ch, ssid, frameKind);
          }
        }
      }
    }
  }
#endif

#if RW_ROAD_SSID
  if (type == WIFI_PKT_MGMT) fyRoadSsidCheck(pkt, hdr, rssi, ch);
#endif
}

#include "rw_link.h"      // phone JSON protocol, tracker, alerts, board link, SD log
#include "rw_display.h"   // WaveShare LCD (no-op elsewhere)
#include "rw_survey.h"    // log everything heard (RW_SURVEY)

// ============================================================
// DRAIN QUEUE — called from loop(), safe to Serial.print here
// ============================================================

static void drainAlertQueue() {
  while (true) {
    portENTER_CRITICAL(&queueMux);
    if (alertTail == alertHead) { portEXIT_CRITICAL(&queueMux); break; }
    AlertEntry e;
    memcpy(&e, (const void*)&alertQueue[alertTail], sizeof(AlertEntry));
    alertTail = (alertTail + 1) % ALERT_QUEUE_SIZE;
    portEXIT_CRITICAL(&queueMux);

    char macStr[18];
    macToStr(e.mac, macStr, sizeof(macStr));
    const char* method = alertTypeToMethod(e.type);

    // Always update the on-device detection table (survives reboot via SPIFFS).
    // chirpWorthy = true for brand-new MACs AND for MACs rediscovered after
    // REDISCOVER_MS of silence (drove away and came back).
    bool chirpWorthy = false;
    const uint8_t tier = alertTypeToTier(e.type);
    const bool    isBle = alertTypeIsBle(e.type);
    const bool    isSsid = (e.type == ALERT_SSID || e.type == ALERT_SSID_ROAD);
    // Road SSID hits: which rule (police / fleet / transit) — see rw_roadsig.h.
    const bool isRoad = (e.type == ALERT_SSID_ROAD || e.type == ALERT_BLE_ROADNAME);
    const int road = (e.type == ALERT_SSID_ROAD)
        ? rwRoadSsidRule(e.ssid, strcmp(e.frameKind, "probe_req") == 0, rwIsFleetish(e.mac))
        : (e.type == ALERT_BLE_ROADNAME) ? rwRoadSsidRule(e.ssid, true, false) : -1;
    if (isRoad && road < 0) continue;
    // BLE hits reuse the ssid[] slot to carry the advertised device name.
    int idx = fyAddDetection(macStr, method, tier, e.rssi, e.channel,
                             (isSsid || isBle) ? e.ssid : nullptr,
                             &chirpWorthy);

    // Before the cooldown check, so the LED holds while it's in range.
    const LedCat ledCat = (road >= 0) ? rwLedCat(road_ssid_rules[road].cat)
                                      : fyLedCat(fyCategory(method, e.mac));
    ledNoteCategory(ledCat, e.rssi);

    // Phone / board-link / buzzer / screen path. Also before the cooldown:
    // it smooths RSSI over every hit and rate-limits per device itself.
    rwTrackHit(e.type, e.mac, e.rssi, (isSsid || isBle) ? e.ssid : nullptr, road,
               isBle ? 0 : e.channel);

    // Police / fleet heard on Wi-Fi: stay on that channel a moment to collect
    // more frames (a weak first beacon becomes a tracked signal). Only for
    // freshly found devices the tracker kept (rwWantsFocus): not ignored
    // sites, demoted buses or a router that's been next to us for a while.
    if (!isBle && (ledCat == LC_POLICE || ledCat == LC_FLEET) && rwWantsFocus(e.mac))
      fyFocusChannel(e.channel);

    // Serial-rate-limit: suppress emit/beep/flash within ALERT_COOLDOWN_MS.
    // A higher-tier hit is allowed through mid-cooldown (see the function).
    if (shouldSuppressDuplicate(macStr, tier)) continue;

    // Human-readable line (for serial terminal / mirror).
    char oui[9];
    ouiFromMac(e.mac, oui, sizeof(oui));
    if (isBle) {
      dualPrintf("[flockyou] DETECT-BLE method=ble_%s mac=%s name=\"%s\" rssi=%d count=%d\n",
                 method, macStr, e.ssid, e.rssi,
                 (idx >= 0) ? (int)fyDet[idx].count : 0);
    } else if (isSsid) {
      dualPrintf("[flockyou] DETECT-SSID type=%s mac=%s ssid=\"%s\" rssi=%d ch=%u count=%d\n",
                 e.frameKind, macStr, e.ssid, e.rssi, e.channel,
                 (idx >= 0) ? (int)fyDet[idx].count : 0);
    } else {
      dualPrintf("[flockyou] DETECT-OUI mac=%s oui=%s rssi=%d ch=%u addr=%s count=%d\n",
                 macStr, oui, e.rssi, e.channel,
                 e.frameKind[0] ? e.frameKind : "addr2",
                 (idx >= 0) ? (int)fyDet[idx].count : 0);
    }

    // Flask-compatible JSON line (parsed by api/flockyou.py over USB CDC).
    emitDetectionJSON(isBle ? "ble" : "wifi", macStr, method, tier, e.rssi,
                      e.channel, isSsid ? e.ssid : "",
                      isBle ? e.ssid : "");

    // White pop on a new or upgraded MAC. Low-priority Ring/CCTV/probable stay
    // dim, so no pop for them. (Sound is per category, from rwTrackHit.)
    if (chirpWorthy && ledIsImportant(ledCat)) ledFlash(LED_FLASH_MS);

    char methodLine[40];
    snprintf(methodLine, sizeof(methodLine), "%s_%s", isBle ? "ble" : "wifi", method);
    dongleDisplayShowAlert(methodLine, macStr, e.rssi, e.channel, ALERT_COOLDOWN_MS);

#if STOP_ON_OUI_HIT
    if (!isSsid) stopSniffing("OUI hit");
#endif
#if STOP_ON_SSID_HIT
    if (e.type == ALERT_SSID) stopSniffing("SSID hit");
#endif
  }
}

// ============================================================
// AUTOSAVE
// ============================================================

static void autosaveTick() {
  if (!fySpiffsReady || !fyDirty) return;
  if (millis() - fyLastSaveAt < AUTOSAVE_INTERVAL_MS) return;
  fySaveSession();
}

// ============================================================
// BLE DETECTION  — firmware-derived Flock BLE signatures
// ============================================================
//
// Extracted from the same Flock camera firmware dump (2026-09-16). Penguin
// battery packs and Raven cameras advertise BLE; any of these on the air
// means a camera (or its battery) is physically nearby:
//
//   name      "Penguin-" + 10 digits, a bare 10-digit serial, or
//             "FS Ext Battery" (battery packs — strong camera-presence signal)
//   mfg data  manufacturer-specific AD structure with company ID 0x09C8
//             (XUNTONG — Penguin battery)
//   GATT svc  advertised 128-bit UUID e8ccbb38-9532-46a8-9fe5-1814df172e6f
//             (Flock accessory service), or any 16-bit service UUID in
//             0x3100-0x3500 (Raven camera GATT services)
//
// Generic names like "msm8953_32" / "Android" are deliberately NOT matched —
// too common to mean anything on their own.
//
// Radio coexistence: WiFi promiscuous RX and the BLE scan share the 2.4 GHz
// radio. Same pattern as mode 6 (blesniff): passive scan (no SCAN_REQ ever
// transmitted), short window inside a longer interval — 30 ms every 300 ms
// (~10% duty) — so the WiFi sniffer keeps ~90% of the airtime. Flock adverts
// repeat continuously, so a low duty cycle still catches them within seconds.

#if FY_ENABLE_WIFI
#define FY_BLE_SCAN_WINDOW_MS    30
#define FY_BLE_SCAN_INTERVAL_MS  300
#else
// BLE-only role: no sniffer to share with, so scan ~90% of the time. The gap
// leaves the controller room for the phone's NUS connection events.
#define FY_BLE_SCAN_WINDOW_MS    90
#define FY_BLE_SCAN_INTERVAL_MS  100
#endif
#define FY_BLE_MFG_XUNTONG       0x09C8
// Axon body cams / tasers (same signatures as Mode 1's AXON preset).
#define FY_BLE_MFG_AXON          0x034D   // TASER International
#define FY_BLE_SVC_AXON          0xFC81
#define FY_BLE_RAVEN_SVC_MIN     0x3100
#define FY_BLE_RAVEN_SVC_MAX     0x3500

static NimBLEUUID fyFlockGattUuid("e8ccbb38-9532-46a8-9fe5-1814df172e6f");
// Nordic legacy DFU service — Penguin battery advertises this (and the name
// "DfuTarg") while receiving a firmware update (system.img bundles
// no.nordicsemi.android.dfu + heated_battery_fw.bin).
static NimBLEUUID fyNordicDfuUuid("00001530-1212-efde-1523-785feabcd123");

// "Penguin-" + exactly 10 digits (case-insensitive prefix).
static bool fyBleNameIsPenguinSerial(const char* n) {
  if (strncasecmp(n, "penguin-", 8) != 0) return false;
  for (int i = 8; i < 18; i++) if (!isdigit((unsigned char)n[i])) return false;
  return n[18] == '\0';
}
// Exactly 10 digits, nothing else.
static bool fyBleNameIsBareSerial(const char* n) {
  for (int i = 0; i < 10; i++) if (!isdigit((unsigned char)n[i])) return false;
  return n[10] == '\0';
}

// Evaluate one advert against the Flock BLE signature set and enqueue the
// highest-signal match (name > mfg > GATT). Runs on the NimBLE host task;
// enqueueAlert's critical-section ring is safe from task context (same
// pattern as blesniff's ring_push).
static void fyBleCheckDevice(NimBLEAdvertisedDevice* dev) {
  int rssi = dev->getRSSI();
  if (rssi < RSSI_MIN) return;

  AlertType hit     = ALERT_BLE_GATT;  // placeholder; set when matched
  char      name[33] = {0};
  bool      matched  = false;

  if (dev->haveName()) {
    std::string n = dev->getName();
    strlcpy(name, n.c_str(), sizeof(name));
    if (fyBleNameIsPenguinSerial(name) || fyBleNameIsBareSerial(name) ||
        strcasecmp(name, "fs ext battery") == 0 ||
        strcasecmp(name, "dfutarg") == 0) {
      hit = ALERT_BLE_NAME;
      matched = true;
    }
  }

  if (!matched && dev->haveManufacturerData()) {
    std::string md = dev->getManufacturerData();
    if (md.size() >= 2) {
      uint16_t cid = (uint16_t)(uint8_t)md[0] | ((uint16_t)(uint8_t)md[1] << 8);
      if (cid == FY_BLE_MFG_XUNTONG) { hit = ALERT_BLE_MFG; matched = true; }
      else if (cid == FY_BLE_MFG_AXON) { hit = ALERT_BLE_AXON_CID; matched = true; }
    }
  }

  if (!matched) {
    int svcCount = (int)dev->getServiceUUIDCount();
    for (int i = 0; i < svcCount; i++) {
      NimBLEUUID u = dev->getServiceUUID(i);
      if (u.bitSize() == 128) {
        if (u.equals(fyFlockGattUuid) || u.equals(fyNordicDfuUuid)) { hit = ALERT_BLE_GATT; matched = true; break; }
      } else if (u.bitSize() == 16) {
        uint16_t u16 = u.getNative()->u16.value;
        if (u16 == FY_BLE_SVC_AXON) { hit = ALERT_BLE_AXON_UUID; matched = true; break; }
        if (u16 >= FY_BLE_RAVEN_SVC_MIN && u16 <= FY_BLE_RAVEN_SVC_MAX) {
          hit = ALERT_BLE_GATT; matched = true; break;
        }
      }
    }
  }

  // NimBLE stores the address LSB-first; flip to display (MSB-first) order.
  // getAddress() returns by value — keep the copy alive while reading it.
  const NimBLEAddress addr = dev->getAddress();
  const uint8_t* nat = addr.getNative();
  uint8_t mac[6];
  for (int i = 0; i < 6; i++) mac[i] = nat[5 - i];

  // Police words in the advertised name ("Axon Body 4", "TASER 10", ...).
  if (!matched && name[0] && rwRoadSsidRule(name, true, false) >= 0) {
    hit = ALERT_BLE_ROADNAME; matched = true;
  }
  if (!matched && matchTargetMac(mac)) { hit = ALERT_BLE_MAC; matched = true; }
  // Random (private) BLE addresses usually have meaningless OUI bytes, but
  // police gear often advertises its vendor-OUI address flagged as random, so
  // police prefixes match regardless of address type.
  if (!matched && matchOuiRaw(mac)) {
    const int si = survOuiIndex(mac);
    if (addr.getType() == BLE_ADDR_PUBLIC ||
        (si >= 0 && surv_oui_meta[si].cat == SC_POLICE)) {
      hit = ALERT_BLE_OUI; matched = true;
    }
  }
  if (!matched) return;

  fyBleHitCount++;
  enqueueAlert(hit, mac, (int8_t)rssi, 0xFF, name[0] ? name : nullptr, "ble_adv");
}

class FYBleCallbacks : public NimBLEAdvertisedDeviceCallbacks {
  void onResult(NimBLEAdvertisedDevice* dev) override {
    fyBleAdvCount++;
    fyBleAdvTotal++;
    if (!dev) return;
    fyBleCheckDevice(dev);
    svBleCapture(dev);   // everything heard, for the survey log
  }
};
static FYBleCallbacks fyBleCb;

// Scan duration. Passive: continuous (0). Active: rounds of 30 s — NimBLE
// holds each scannable advertiser until its scan response arrives, and ones
// that never answer (weak, passing) would pile up in RAM for the life of a
// continuous scan. Ending the round flushes them; the watchdog restarts it.
#define FY_BLE_ROUND_S     (FY_BLE_ACTIVE ? 30 : 0)

// The scan also ends on its own now and then (host reset, connection churn
// when RoadWatch-A links in), and an active scan ends every round. Restart it
// whenever it isn't running. isScanning() is a flag read, so checking every
// 20 ms costs nothing and leaves no blind gap (500 ms here was up to half a
// second deaf every 30 s round).
#define FY_BLE_WATCHDOG_MS 20
static unsigned long fyBleWatchAt = 0;
static void fyBleWatchdog() {
  if (millis() - fyBleWatchAt < FY_BLE_WATCHDOG_MS) return;
  fyBleWatchAt = millis();
  NimBLEScan* s = NimBLEDevice::getScan();
  if (s->isScanning()) return;
  if (!FY_BLE_ACTIVE) dualPrintln("[flockyou] BLE scan had stopped — restarting");
  s->start(FY_BLE_ROUND_S, nullptr, false);
}

static void fyBleStart() {
  if (!NimBLEDevice::getInitialized()) NimBLEDevice::init(FY_NUS_NAME);
  NimBLEScan* s = NimBLEDevice::getScan();
  s->setActiveScan(FY_BLE_ACTIVE);     // passive unless FY_BLE_ACTIVE
  s->setInterval(FY_BLE_SCAN_INTERVAL_MS);
  s->setWindow(FY_BLE_SCAN_WINDOW_MS);
  s->setDuplicateFilter(false);
  // Report every advert (not just first sighting per boot) so a device seen
  // earlier still alerts when it comes back, and keep no result list — with
  // start(0) it would otherwise grow for the life of the session.
  s->setMaxResults(0);
  s->setAdvertisedDeviceCallbacks(&fyBleCb, /*wantDuplicates=*/true);
  s->start(FY_BLE_ROUND_S, nullptr, false);
  dualPrintf("[flockyou] BLE scan started (%s, win=%ums int=%ums)\n",
             FY_BLE_ACTIVE ? "active" : "passive",
             (unsigned)FY_BLE_SCAN_WINDOW_MS, (unsigned)FY_BLE_SCAN_INTERVAL_MS);
}

static void fyGattStart() {
  if (!NimBLEDevice::getInitialized()) NimBLEDevice::init(FY_NUS_NAME);
  NimBLEDevice::setMTU(FY_NUS_MTU);
  NimBLEServer* srv = NimBLEDevice::createServer();
  srv->setCallbacks(&fyNusCb);

  NimBLEService* svc = srv->createService(FY_NUS_SVC_UUID);
  fyNusTx = svc->createCharacteristic(FY_NUS_TX_UUID, NIMBLE_PROPERTY::NOTIFY);
  NimBLECharacteristic* rx = svc->createCharacteristic(
      FY_NUS_RX_UUID, NIMBLE_PROPERTY::WRITE | NIMBLE_PROPERTY::WRITE_NR);
  rx->setCallbacks(&rwRxCb);   // RoadWatch-A writes its detections here
  svc->start();
  srv->start();

  NimBLEAdvertising* adv = NimBLEDevice::getAdvertising();
  adv->addServiceUUID(FY_NUS_SVC_UUID);
  adv->setScanResponse(true);
  NimBLEDevice::startAdvertising();
  dualPrintf("[flockyou] BLE UART (NUS) started — advertising as %s\n", FY_NUS_NAME);
}

// ============================================================
// SETUP / LOOP
// ============================================================

// Longest loop() may stall before the board restarts. The slowest normal
// step is a SPIFFS session save (well under a second); 15 s is far past it.
#ifndef FY_LOOP_WDT_S
#define FY_LOOP_WDT_S 15
#endif

void setup() {
  Serial.begin(115200);
  // Crucial for USB-optional operation: without this, Serial.write() will
  // block indefinitely on an ESP32-S3 USB-CDC port when no host is attached.
  // (A classic ESP32's UART bridge never blocks, and has no such call.)
#if ARDUINO_USB_CDC_ON_BOOT
  Serial.setTxTimeoutMs(0);
#endif
  delay(300);

#ifdef BOARD_LILYGO_T_DONGLE_S3
  dongleDisplayInit();
#endif
  rwDisplayBegin();

#if MIRROR_SERIAL
  Serial1.begin(MIRROR_BAUD, SERIAL_8N1, -1, MIRROR_TX_PIN);  // TX-only on GPIO43
#endif

#if USE_BUZZER
  pinMode(BUZZER_PIN, OUTPUT);
  digitalWrite(BUZZER_PIN, LOW);
  // The piezo hangs straight off the pin at 3.3 V (rated 3-24 V): give it the
  // pin's full drive (~40 mA) instead of the default ~20 mA, for volume.
  gpio_set_drive_capability((gpio_num_t)BUZZER_PIN, GPIO_DRIVE_CAP_3);
#endif

#if USE_LED
#if defined(USE_APA102_LED)
  apa102Init();
#elif defined(USE_GPIO_LED)
  pinMode(LED_PIN, OUTPUT);
  digitalWrite(LED_PIN, LOW);
#else
  fyPixel.begin();
  fyPixel.setBrightness(160);
  fyPixel.show();
  ledSet(false);
#endif
#endif

  startupBeep();
#if USE_LED
  ledFlash(200);
#endif

  precompileOuis();
  memset(dedupeTable, 0, sizeof(dedupeTable));

  // Restore the per-tier beep mask chosen from the dashboard last session.
  fyLoadBeepMask();

  // SPIFFS — format on first boot if missing. Non-fatal if it fails.
  // fySpiffsReady stays false without it, which turns every save into a no-op.
#if FY_SESSION_PERSIST
  if (SPIFFS.begin(true)) {
    fySpiffsReady = true;
    dualPrintln("[flockyou] SPIFFS ready");
    fyPromotePrevSession();
  } else {
    dualPrintln("[flockyou] SPIFFS init FAILED — running without persistence");
  }
#else
  dualPrintln("[flockyou] session persistence off (FY_SESSION_PERSIST=0)");
#endif

#if FY_ENABLE_WIFI
  WiFi.mode(WIFI_MODE_NULL);
  wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
  esp_wifi_init(&cfg);
  esp_wifi_set_storage(WIFI_STORAGE_RAM);
  esp_wifi_set_mode(WIFI_MODE_NULL);
  esp_wifi_start();

  applyInitialChannel();

  wifi_promiscuous_filter_t filt = {
    .filter_mask = 0
#if PROCESS_MGMT_FRAMES
        | WIFI_PROMIS_FILTER_MASK_MGMT
#endif
#if PROCESS_DATA_FRAMES
        | WIFI_PROMIS_FILTER_MASK_DATA
#endif
  };
  esp_wifi_set_promiscuous_filter(&filt);
  esp_wifi_set_promiscuous_rx_cb(&wifiSniffer);
  esp_wifi_set_promiscuous(true);
#endif

  // BLE side of the union — passive NimBLE scan sharing the radio with
  // promiscuous WiFi RX (low duty cycle; see the BLE section above).
  // GATT must be registered before scanning: NimBLE rejects GATT changes
  // (EBUSY -> assert in ble_svc_gap_init) while any GAP procedure is active.
  fyGattStart();
#if FY_ENABLE_BLE_SCAN
  fyBleStart();
#endif
  rwBegin();   // SD log, and on RoadWatch-A the link task that finds board B
  svBegin();   // survey table + BOOT-button marks

  dualPrintf("[flockyou] detector started as %s (wifi=%d ble_scan=%d)\n",
             FY_NUS_NAME, FY_ENABLE_WIFI, FY_ENABLE_BLE_SCAN);
  dualPrintf("[flockyou] mode=%s dwell_ms=%u start_channel=%u rssi_min=%d spiffs=%d\n",
                channelModeName(), CHANNEL_DWELL_MS, currentChannel,
                RSSI_MIN, fySpiffsReady ? 1 : 0);

  // Announce the tier config on boot so a dashboard that was already
  // listening picks up the current mute state without having to ask.
  emitConfigJSON();

  lastHeartbeat = millis();
  fyLastSaveAt  = millis();

  // Loop watchdog: if loop() stops for FY_LOOP_WDT_S (a BLE stack lockup, a
  // wedged SD card), restart the board instead of sitting dead for the rest
  // of the drive. A restart takes ~2 s and A relinks on its own. Reconfigures
  // the core's task watchdog (idle-task only, no reset, by default).
  esp_task_wdt_init(FY_LOOP_WDT_S, true);
  esp_task_wdt_add(nullptr);
  dualPrintf("[flockyou] last reset: %s (%d); loop watchdog %ds\n",
             rwResetName((int)esp_reset_reason()), (int)esp_reset_reason(), FY_LOOP_WDT_S);

#ifdef BOARD_LILYGO_T_DONGLE_S3
  dongleDisplayShowIdle(currentChannel, fyDetCount);
#endif
}

void loop() {
  esp_task_wdt_reset();
#if FY_ENABLE_WIFI
  updateChannelMode();
#endif
#if FY_ENABLE_BLE_SCAN
  fyBleWatchdog();     // restart the BLE scan if it ever stops
#endif
  pollHostCommands();  // dashboard → device (per-tier beep mute)
  drainAlertQueue();   // Serial.printf happens here, not in callback
  autosaveTick();      // periodic SPIFFS write if dirty
  rwTick();            // board-link input, category beeps, JSON heartbeat, SD flush
  svTick();            // survey: aggregate, sweep, BOOT-button marks
  ledTick();           // turn off LED after LED_FLASH_MS
  rwDisplayTick();
  dongleDisplayTick(millis(), currentChannel, fyDetCount);
  printHeartbeat();
  delay(1);
}
