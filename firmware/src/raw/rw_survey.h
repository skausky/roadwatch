// ============================================================
// ROADWATCH SURVEY  — log everything each board hears
// ============================================================
//
// Runs alongside normal alerting. Every Wi-Fi transmitter (addr2 of every
// management/data frame) and every BLE advertiser is aggregated per address:
// signal (last/best), hit count, channels, frame kinds, SSIDs, BLE name,
// company ID, manufacturer bytes, service UUIDs. Output is one JSON line per
// device event, never per frame:
//
// Wi-Fi clients also carry "bs" = the BSSID (access point) they're talking to,
// taken from the frame's address fields, so the dashboard can show which
// network a device is on (an SSID only travels in beacons / probes).
//
//   {"sv":"new", ...}   first time heard
//   {"sv":"sum", ...}   still around, every SV_SUM_MS
//   {"sv":"gone",...}   unheard for SV_GONE_MS (or evicted from the table)
//   {"sv":"mark","k":3} BOOT pressed on a board ("I'm next to the thing")
//   {"sv":"at", ...}    snapshot of what was heard around a mark
//
// Every line carries "t" = the emitting board's uptime in seconds, so
// tools/survey_report.py can put both boards on one clock.
//
// Where it goes: USB serial on every board; the SD card on RoadWatch-A.
// RoadWatch-B also sends its lines to A over the board link, so A's card
// holds both. Survey lines have no "m" key, so the phone dashboard ignores
// them, and A never relays them to the phone.
//
// Included after rw_link.h and rw_display.h, inside the same namespace.

#ifndef RW_SURVEY
#define RW_SURVEY 0
#endif

#if RW_SURVEY

#define SV_QUEUE        96        // raw captures, internal RAM (sniffer-safe)
#define SV_SLOTS_PSRAM  1024      // device table with PSRAM (WaveShare)
#define SV_SLOTS_SMALL  160       // ...without (Inland)
#define SV_PROBE        8         // hash probe window
#define SV_GONE_MS      20000
#define SV_SUM_MS       60000
#define SV_SWEEP_MS     1000
#define SV_DRAIN_MAX    64        // raw captures handled per loop pass
#define SV_MARK_TOP     40        // devices snapshotted per mark
#define SV_MARK_WIN_MS  60000     // ...heard within this long before the press
                                  // (you often notice a camera after passing it)
#define SV_BTN_PIN      0         // BOOT on both boards
#define SV_BTN_DEBOUNCE 250

// Wi-Fi frame kinds (bitmask)
#define SV_K_BCN  0x01   // beacon
#define SV_K_PRQ  0x02   // directed probe request
#define SV_K_PRW  0x04   // wildcard probe request (the Flock-style one)
#define SV_K_PRS  0x08   // probe response
#define SV_K_MGT  0x10   // other management
#define SV_K_DAT  0x20   // data

struct SvRaw {
  uint8_t  mac[6];
  int8_t   rssi;
  uint8_t  ch;          // Wi-Fi channel, 0 for BLE
  uint8_t  kind;        // SV_K_* (Wi-Fi)
  uint8_t  atype;       // BLE address type
  char     src;         // 'w' / 'b'
  uint8_t  nu16;
  uint8_t  n128;
  uint8_t  mdLen;
  uint16_t cid;         // 0xFFFF = no manufacturer data
  uint16_t u16[3];
  uint8_t  md[6];       // manufacturer bytes after the company ID
  char     name[33];    // SSID (Wi-Fi) or advertised name (BLE)
  bool     hasBss;
  uint8_t  bss[6];      // access point this Wi-Fi client is talking to
};

struct SvDev {
  bool     used;
  uint8_t  mac[6];
  char     src;
  uint8_t  atype;
  int8_t   best;
  int8_t   last;
  uint8_t  kinds;
  uint16_t chans;       // bit n = channel n
  uint16_t cid;
  uint16_t u16[3];
  uint8_t  nu16;
  uint8_t  n128;
  uint8_t  md[6];
  uint8_t  mdLen;
  uint32_t first;
  uint32_t seen;
  uint32_t lastSum;
  uint32_t count;
  char     name[33];    // first SSID / name
  char     name2[33];   // a second, different SSID (probe history)
  bool     hasBss;
  uint8_t  bss[6];      // latest access point it talked to (Wi-Fi clients)
};

// BSSID of the network this frame's transmitter (addr2) belongs to, when the
// transmitter is a client rather than the AP itself. From the 802.11 address
// rules: data to the AP (ToDS) -> addr1; data with neither DS bit (ad hoc,
// TDLS) and non-probe management frames -> addr3. AP-sent frames (FromDS,
// beacons, probe responses) and probe requests (addr3 broadcast) have none.
static bool IRAM_ATTR svClientBssid(const wifi_ieee80211_mac_hdr_t* hdr,
                                    wifi_promiscuous_pkt_type_t type, uint8_t kind,
                                    const uint8_t** out) {
  const uint8_t flags = (uint8_t)(hdr->frame_ctrl >> 8);
  const bool toDs = flags & 0x01, fromDs = flags & 0x02;
  const uint8_t* b = nullptr;
  if (type == WIFI_PKT_DATA) {
    if (toDs && !fromDs)       b = hdr->addr1;
    else if (!toDs && !fromDs) b = hdr->addr3;
  } else if (kind == SV_K_MGT) {
    b = hdr->addr3;
  }
  if (!b || (b[0] & 0x01) || memcmp(b, hdr->addr2, 6) == 0) return false;
  *out = b;
  return true;
}

// Raw ring: filled from the Wi-Fi task and the NimBLE host task, drained by
// loop(). Allocated in internal RAM so the IRAM sniffer can touch it even
// while flash (SPIFFS) writes have the cache off.
static SvRaw*           svRing  = nullptr;
static volatile size_t  svHead  = 0;
static volatile size_t  svTail  = 0;
static volatile uint32_t svDrops = 0;
static portMUX_TYPE     svMux   = portMUX_INITIALIZER_UNLOCKED;

static SvDev*   svTab   = nullptr;
static uint16_t svCap   = 0;
static uint32_t svSweepAt = 0;
static uint16_t svMarkN = 0;
static bool     svBtnDown = false;
static uint32_t svBtnAt = 0;

static inline SvRaw* IRAM_ATTR svClaim() {
  if (!svRing) return nullptr;
  const size_t next = (svHead + 1) % SV_QUEUE;
  if (next == svTail) { svDrops++; return nullptr; }
  return &svRing[svHead];
}

// Called from wifiSniffer for every accepted frame.
static void IRAM_ATTR svWifiCapture(const wifi_promiscuous_pkt_t* pkt,
                                    const wifi_ieee80211_mac_hdr_t* hdr,
                                    wifi_promiscuous_pkt_type_t type,
                                    int8_t rssi, uint8_t ch) {
  if (hdr->addr2[0] & 0x01) return;   // multicast/broadcast isn't a transmitter
  uint8_t kind = SV_K_DAT;
  const uint8_t* body = nullptr;
  int bodyLen = 0;
  if (type == WIFI_PKT_MGMT) {
    const uint8_t fc0     = hdr->frame_ctrl & 0xFF;
    const uint8_t subtype = (fc0 >> 4) & 0x0F;
    const int     sigLen  = (int)pkt->rx_ctrl.sig_len - 4;   // strip FCS
    const int     hlen    = (int)sizeof(wifi_ieee80211_mac_hdr_t);
    if (subtype == 8 || subtype == 5) {                       // beacon / probe resp
      kind = (subtype == 8) ? SV_K_BCN : SV_K_PRS;
      if (sigLen > hlen + 12) { body = pkt->payload + hlen + 12; bodyLen = sigLen - hlen - 12; }
    } else if (subtype == 4) {                                // probe request
      kind = SV_K_PRQ;
      if (sigLen > hlen) { body = pkt->payload + hlen; bodyLen = sigLen - hlen; }
    } else {
      kind = SV_K_MGT;
    }
  }

  portENTER_CRITICAL_ISR(&svMux);
  SvRaw* r = svClaim();
  if (r) {
    memcpy(r->mac, hdr->addr2, 6);
    r->rssi  = rssi;
    r->ch    = ch;
    r->src   = 'w';
    r->atype = 0;
    r->nu16  = 0;
    r->n128  = 0;
    r->mdLen = 0;
    r->cid   = 0xFFFF;
    r->name[0] = '\0';
    if (body && bodyLen > 0) extractSsidFromMgmtBody(body, bodyLen, r->name, sizeof(r->name));
    if (kind == SV_K_PRQ && r->name[0] == '\0') kind = SV_K_PRW;
    r->kind = kind;
    const uint8_t* bss;
    r->hasBss = svClientBssid(hdr, type, kind, &bss);
    if (r->hasBss) memcpy(r->bss, bss, 6);
    svHead = (svHead + 1) % SV_QUEUE;
  }
  portEXIT_CRITICAL_ISR(&svMux);
}

// Called from the BLE scan callback (NimBLE host task) for every advert.
static void svBleCapture(NimBLEAdvertisedDevice* dev) {
  SvRaw tmp;
  memset(&tmp, 0, sizeof(tmp));
  const NimBLEAddress addr = dev->getAddress();
  const uint8_t* nat = addr.getNative();
  for (int i = 0; i < 6; i++) tmp.mac[i] = nat[5 - i];
  tmp.src   = 'b';
  tmp.rssi  = (int8_t)constrain(dev->getRSSI(), -127, 0);
  tmp.atype = addr.getType();
  tmp.cid   = 0xFFFF;
  if (dev->haveName()) strlcpy(tmp.name, dev->getName().c_str(), sizeof(tmp.name));
  if (dev->haveManufacturerData()) {
    std::string md = dev->getManufacturerData();
    if (md.size() >= 2) {
      tmp.cid = (uint16_t)(uint8_t)md[0] | ((uint16_t)(uint8_t)md[1] << 8);
      const size_t rest = md.size() - 2;
      tmp.mdLen = (uint8_t)(rest < sizeof(tmp.md) ? rest : sizeof(tmp.md));
      memcpy(tmp.md, md.data() + 2, tmp.mdLen);
    }
  }
  const int nsvc = (int)dev->getServiceUUIDCount();
  for (int i = 0; i < nsvc; i++) {
    NimBLEUUID u = dev->getServiceUUID(i);
    if (u.bitSize() == 16) {
      if (tmp.nu16 < 3) tmp.u16[tmp.nu16++] = u.getNative()->u16.value;
    } else if (tmp.n128 < 255) {
      tmp.n128++;
    }
  }
  portENTER_CRITICAL(&svMux);
  SvRaw* r = svClaim();
  if (r) {
    *r = tmp;
    svHead = (svHead + 1) % SV_QUEUE;
  }
  portEXIT_CRITICAL(&svMux);
}

// ------------------------------------------------------------
// Output
// ------------------------------------------------------------

// Survey lines: serial everywhere, SD on A, from B over the link to A, and
// from A to the phone when the dashboard's Devices view asks for them.
static void svEmit(const char* line) {
  dualPrintf("%s\n", line);
  rwLogLine(line);
#if RW_LINK_CENTRAL
  rwPhoneSurveyOut(line);
#else
  rwSendBulk(line);   // to A; never ahead of a detection
#endif
}

static void svFormat(const SvDev& d, const char* tag, char* out, size_t cap) {
  char mac[18];
  macToStr(d.mac, mac, sizeof(mac));
  const int si = survOuiIndex(d.mac);
  char nm[21], nm2[21];
  rwSanitize(nm, sizeof(nm), d.name);
  rwSanitize(nm2, sizeof(nm2), d.name2);

  int n = snprintf(out, cap,
      "{\"sv\":\"%s\",\"b\":\"%s\",\"t\":%lu,\"s\":\"%c\",\"a\":\"%s\",\"r\":%d,\"br\":%d,"
      "\"n\":%lu,\"t0\":%lu,\"t1\":%lu",
      tag, FY_BOARD_ID, millis() / 1000UL, d.src, mac, d.last, d.best,
      (unsigned long)d.count, (unsigned long)(d.first / 1000), (unsigned long)(d.seen / 1000));
  if (si >= 0 && n < (int)cap)
    n += snprintf(out + n, cap - n, ",\"v\":\"%s\"", surv_oui_meta[si].vendor);

  if (d.src == 'w') {
    char chs[40] = "";
    size_t o = 0;
    for (int c = 1; c <= 14 && o < sizeof(chs) - 4; c++)
      if (d.chans & (1u << c)) o += snprintf(chs + o, sizeof(chs) - o, o ? ",%d" : "%d", c);
    char ks[32] = "";
    o = 0;
    static const struct { uint8_t bit; const char* s; } K[] = {
      {SV_K_BCN, "bcn"}, {SV_K_PRQ, "prq"}, {SV_K_PRW, "prw"},
      {SV_K_PRS, "prs"}, {SV_K_MGT, "mgt"}, {SV_K_DAT, "dat"}};
    for (auto& k : K)
      if (d.kinds & k.bit) o += snprintf(ks + o, sizeof(ks) - o, o ? ",%s" : "%s", k.s);
    if (n < (int)cap)
      n += snprintf(out + n, cap - n, ",\"la\":%d,\"ch\":\"%s\",\"k\":\"%s\"",
                    (d.mac[0] & 0x02) ? 1 : 0, chs, ks);
    if (nm[0] && n < (int)cap)  n += snprintf(out + n, cap - n, ",\"ss\":\"%s\"", nm);
    if (nm2[0] && n < (int)cap) n += snprintf(out + n, cap - n, ",\"ss2\":\"%s\"", nm2);
    if (d.hasBss && n < (int)cap) {
      char bs[18];
      macToStr(d.bss, bs, sizeof(bs));
      n += snprintf(out + n, cap - n, ",\"bs\":\"%s\"", bs);
    }
  } else {
    if (n < (int)cap) n += snprintf(out + n, cap - n, ",\"at\":%u", (unsigned)d.atype);
    if (nm[0] && n < (int)cap) n += snprintf(out + n, cap - n, ",\"nm\":\"%s\"", nm);
    if (d.cid != 0xFFFF && n < (int)cap) {
      char hex[13] = "";
      for (int i = 0; i < d.mdLen; i++) snprintf(hex + i * 2, 3, "%02x", d.md[i]);
      n += snprintf(out + n, cap - n, ",\"cid\":\"%04x\",\"md\":\"%s\"", d.cid, hex);
    }
    if (d.nu16 && n < (int)cap) {
      char us[20] = "";
      size_t o = 0;
      for (int i = 0; i < d.nu16; i++)
        o += snprintf(us + o, sizeof(us) - o, i ? ",%04x" : "%04x", d.u16[i]);
      n += snprintf(out + n, cap - n, ",\"u\":\"%s\"", us);
    }
    if (d.n128 && n < (int)cap) n += snprintf(out + n, cap - n, ",\"u128\":%u", (unsigned)d.n128);
  }
  if (n < (int)cap - 1) snprintf(out + n, cap - n, "}");
  else { out[cap - 2] = '}'; out[cap - 1] = '\0'; }
}

static void svEmitDev(SvDev& d, const char* tag) {
  char line[RW_LINE_MAX];
  svFormat(d, tag, line, sizeof(line));
  svEmit(line);
}

// ------------------------------------------------------------
// Aggregation (loop only)
// ------------------------------------------------------------

static uint32_t svHash(const uint8_t* m) {
  uint32_t h = 2166136261u;
  for (int i = 0; i < 6; i++) h = (h ^ m[i]) * 16777619u;
  return h;
}

static void svApply(const SvRaw& r) {
  const uint32_t now = millis();
  const uint32_t h = svHash(r.mac);
  int slot = -1, freeSlot = -1, oldest = -1;
  for (int p = 0; p < SV_PROBE; p++) {
    const int i = (int)((h + p) % svCap);
    SvDev& e = svTab[i];
    if (!e.used) { if (freeSlot < 0) freeSlot = i; continue; }
    if (memcmp(e.mac, r.mac, 6) == 0) { slot = i; break; }
    if (oldest < 0 || now - e.seen > now - svTab[oldest].seen) oldest = i;
  }
  bool isNew = false;
  if (slot < 0) {
    slot = (freeSlot >= 0) ? freeSlot : oldest;
    if (svTab[slot].used) svEmitDev(svTab[slot], "gone");   // evicted: close it out
    SvDev& d = svTab[slot];
    memset(&d, 0, sizeof(d));
    d.used = true;
    memcpy(d.mac, r.mac, 6);
    d.src   = r.src;
    d.atype = r.atype;
    d.best  = r.rssi;
    d.cid   = 0xFFFF;
    d.first = d.lastSum = now;
    isNew = true;
  }
  SvDev& d = svTab[slot];
  d.last = r.rssi;
  if (r.rssi > d.best) d.best = r.rssi;
  d.count++;
  d.seen = now;
  d.kinds |= r.kind;
  if (r.ch >= 1 && r.ch <= 14) d.chans |= (uint16_t)(1u << r.ch);
  // First time we learn (or a change of) the network a client is on: say so
  // now rather than at the next 60 s summary.
  const bool bssNews = r.hasBss && (!d.hasBss || memcmp(d.bss, r.bss, 6) != 0);
  if (r.hasBss) { d.hasBss = true; memcpy(d.bss, r.bss, 6); }
  if (r.name[0]) {
    if (!d.name[0])                                    strlcpy(d.name, r.name, sizeof(d.name));
    else if (!d.name2[0] && strcmp(d.name, r.name) != 0) strlcpy(d.name2, r.name, sizeof(d.name2));
  }
  // BLE devices rotate what each advert carries; keep the first of each.
  if (r.cid != 0xFFFF && d.cid == 0xFFFF) {
    d.cid = r.cid;
    d.mdLen = r.mdLen;
    memcpy(d.md, r.md, r.mdLen);
  }
  if (r.nu16 && !d.nu16) { d.nu16 = r.nu16; memcpy(d.u16, r.u16, sizeof(d.u16)); }
  if (r.n128 > d.n128) d.n128 = r.n128;

  if (isNew) svEmitDev(d, "new");
  else if (bssNews) { svEmitDev(d, "sum"); d.lastSum = now; }
}

static void svDrain() {
  for (int i = 0; i < SV_DRAIN_MAX; i++) {
    portENTER_CRITICAL(&svMux);
    if (svTail == svHead) { portEXIT_CRITICAL(&svMux); break; }
    SvRaw r = svRing[svTail];
    svTail = (svTail + 1) % SV_QUEUE;
    portEXIT_CRITICAL(&svMux);
    svApply(r);
  }
}

static void svSweep() {
  const uint32_t now = millis();
  if (now - svSweepAt < SV_SWEEP_MS) return;
  svSweepAt = now;
  for (int i = 0; i < svCap; i++) {
    SvDev& d = svTab[i];
    if (!d.used) continue;
    if (now - d.seen > SV_GONE_MS) {
      svEmitDev(d, "gone");
      d.used = false;
    } else if (now - d.lastSum > SV_SUM_MS) {
      svEmitDev(d, "sum");
      d.lastSum = now;
    }
  }
  if (svDrops) {
    char line[96];
    snprintf(line, sizeof(line), "{\"sv\":\"drops\",\"b\":\"%s\",\"t\":%lu,\"n\":%lu}",
             FY_BOARD_ID, now / 1000UL, (unsigned long)svDrops);
    svDrops = 0;
    svEmit(line);
  }
}

// ------------------------------------------------------------
// Mark (BOOT button)
// ------------------------------------------------------------

static void svMark() {
  const uint32_t now = millis();
  svMarkN++;
  char line[96];
  snprintf(line, sizeof(line), "{\"sv\":\"mark\",\"b\":\"%s\",\"t\":%lu,\"k\":%u}",
           FY_BOARD_ID, now / 1000UL, (unsigned)svMarkN);
  svEmit(line);

  // Snapshot: the strongest devices heard in the last SV_MARK_WIN_MS.
  bool taken[SV_SLOTS_SMALL];   // svCap <= SV_SLOTS_SMALL on Inland; PSRAM boards use heap below
  bool* takenPtr = taken;
  bool* heapTaken = nullptr;
  if (svCap > SV_SLOTS_SMALL) {
    heapTaken = (bool*)calloc(svCap, sizeof(bool));
    takenPtr  = heapTaken ? heapTaken : taken;
  } else {
    memset(taken, 0, sizeof(bool) * svCap);
  }
  for (int k = 0; k < SV_MARK_TOP; k++) {
    int pick = -1;
    for (int i = 0; i < svCap; i++) {
      const SvDev& d = svTab[i];
      if (!d.used || takenPtr[i] || now - d.seen > SV_MARK_WIN_MS) continue;
      if (pick < 0 || d.last > svTab[pick].last) pick = i;
    }
    if (pick < 0) break;
    takenPtr[pick] = true;
    svEmitDev(svTab[pick], "at");
  }
  free(heapTaken);

  ledFlash(400);
  rwPlay(RW_PAT_PING, 0);
  rwDisplayMark(FY_BOARD_ID[0], svMarkN);
}

static void svButtonTick() {
  const bool down = digitalRead(SV_BTN_PIN) == LOW;
  if (down && !svBtnDown && millis() - svBtnAt > SV_BTN_DEBOUNCE) {
    svBtnAt = millis();
    svMark();
  }
  svBtnDown = down;
}

// A survey line that arrived from the other board (A only in practice).
static bool rwSurveyRemote(const char* line) {
  if (!rwJsonFind(line, "sv")) return false;
  dualPrintf("%s\n", line);
  rwLogLine(line);
  rwPhoneSurveyOut(line);
  char tag[8];
  int k;
  if (rwJsonStr(line, "sv", tag, sizeof(tag)) && strcmp(tag, "mark") == 0 &&
      rwJsonInt(line, "k", &k)) {
    char b[4] = "?";
    rwJsonStr(line, "b", b, sizeof(b));
    rwDisplayMark(b[0], k);
    ledFlash(400);
  }
  return true;
}

// Mark requested from the phone dashboard.
static void rwSurveyMark() {
  if (svTab) svMark();
}

static void svBegin() {
  svRing =(SvRaw*)heap_caps_malloc(sizeof(SvRaw) * SV_QUEUE,
                                    MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
  const bool big = psramFound();
  svCap = big ? SV_SLOTS_PSRAM : SV_SLOTS_SMALL;
  svTab = (SvDev*)(big ? ps_calloc(svCap, sizeof(SvDev)) : calloc(svCap, sizeof(SvDev)));
  if (!svRing || !svTab) {
    dualPrintln("[survey] no memory — survey off");
    free(svRing);
    free(svTab);
    svRing = nullptr;
    svTab = nullptr;
    svCap = 0;
    return;
  }
  pinMode(SV_BTN_PIN, INPUT_PULLUP);
  dualPrintf("[survey] on: %u-device table (%s), press BOOT to mark\n",
             (unsigned)svCap, big ? "PSRAM" : "RAM");
}

static void svTick() {
  if (!svTab) return;
  svDrain();
  svSweep();
  svButtonTick();
}

#else  // !RW_SURVEY
static inline void svBegin() {}
static inline void svTick() {}
static inline void svBleCapture(NimBLEAdvertisedDevice*) {}
static inline bool rwSurveyRemote(const char*) { return false; }
static inline void rwSurveyMark() {}
#endif
